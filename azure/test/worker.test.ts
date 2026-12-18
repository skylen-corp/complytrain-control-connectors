import { strict as assert } from 'node:assert';
import { describe, it } from 'node:test';
import { startComplyTrainStandIn, type ComplyTrainStandIn } from '../../core/test/support/complytrain-stand-in.ts';
import type { PendingSet } from '../src/state.ts';
import { invocation, parseWorkerAction, runWorker } from '../src/worker.ts';
import { ReplayHandler } from './support/replay.ts';
import { ASSESSMENT_KEY, OTHER_SUBSCRIPTION, SUBSCRIPTION, assessmentRows, graph, messagePut, policy, table, vault, withStatus } from './support/setup.ts';
import { ENROLLMENT_TOKEN, PRODUCER, SIGNING_SECRET, enrolled, occurrence, recheck, workerDeps } from './support/worker-setup.ts';

const DEFENDER_ONLY = `AZ-${ASSESSMENT_KEY}`;
const POLICY_BACKED = 'AZ-POLICY-BACKED';
const VMSS1 = `/subscriptions/${SUBSCRIPTION}/resourcegroups/myrg/providers/microsoft.compute/virtualmachinescalesets/vmss1`;

async function withStandIn(work: Parameters<typeof startComplyTrainStandIn>[0]['work'], test: (standIn: ComplyTrainStandIn) => Promise<void>): Promise<void> {
    const standIn = await startComplyTrainStandIn({ producerCode: PRODUCER, secret: SIGNING_SECRET, ...(work ? { work } : {}) });
    try {
        await test(standIn);
    } finally {
        await standIn.close();
    }
}

/** The replies every run starts with: the lease is free, and the vault holds the spent token and the credentials. */
function startOfRun(handler: ReplayHandler, options: { tick?: boolean; pending?: PendingSet[] } = {}): ReplayHandler {
    handler
        .reply('GetEntity', table.notFound())
        .reply('InsertEntity', table.inserted())
        .reply('GetSecret', vault.secret(ENROLLMENT_TOKEN), vault.secret(enrolled()));
    // A tick first deletes expired trigger nonces; then every pass reads the pending re-checks.
    if (options.tick) handler.reply('QueryEntities', table.query([]));
    handler.reply('QueryEntities', table.query((options.pending ?? []).map(pendingRow)));
    return handler;
}

/** The lease as the run itself holds it, when it lets go. */
function leaseHeld(holder: string, rerun = false, etag = 'W/"0x9"') {
    return table.entity('connector', 'lease', { holder, expiresAt: Date.now() + 600_000, rerun }, etag);
}

function pendingRow(set: PendingSet): Record<string, unknown> {
    const { id, ...rest } = set;
    return { PartitionKey: 'pending-recheck', RowKey: id, 'odata.etag': 'W/"0x5"', value: JSON.stringify(rest) };
}

/** The pending re-check sets the worker wrote. */
function pendingWritten(handler: ReplayHandler): PendingSet[] {
    return handler.calls('InsertOrReplaceEntity').map(r => ({ id: String(r.json?.['RowKey']), ...JSON.parse(String(r.json?.['value'])) }) as PendingSet);
}

/** The documented policy states page, carrying only the compliant state. */
function compliantStates() {
    const page = policy.managementGroupStates();
    const body = page.body as { value: Array<Record<string, unknown>> };
    return { ...page, body: { ...body, value: body.value.filter(s => s['complianceState'] === 'Compliant') } };
}

describe('worker: poll mode', () => {
    it('lists the work, reads each control from Defender for Cloud and reports it', async () => {
        const inSubscription = occurrence(DEFENDER_ONLY, { azure_subscription: SUBSCRIPTION });
        const everywhere = occurrence(DEFENDER_ONLY, {});
        await withStandIn([inSubscription, everywhere], async standIn => {
            // Arrange
            const [healthy, notApplicable] = assessmentRows();
            const unhealthy = withStatus(healthy!, { code: 'Unhealthy', cause: 'NoEndpointProtection', description: 'No endpoint protection solution is installed.' });
            const handler = startOfRun(new ReplayHandler(), { tick: true })
                .reply('Resources', graph.subscriptions(SUBSCRIPTION, OTHER_SUBSCRIPTION), graph.page([unhealthy, notApplicable!]), graph.page(assessmentRows()))
                .reply('GetEntity', leaseHeld('run-1'))
                .reply('DeleteEntity', table.deleted());
            const deps = workerDeps(handler, standIn.url);

            // Act
            const result = await runWorker('tick', invocation('run-1'), deps);

            // Assert
            assert.equal(result.status, 'done');
            assert.deepEqual(standIn.reports.map(r => r.bindingId), [inSubscription.bindingId, everywhere.bindingId]);
            assert.deepEqual(standIn.reports[0]?.report, {
                idempotencyKey: `occurrence:${inSubscription.occurrenceId}`,
                periodEnd: new Date().toISOString().slice(0, 10),
                examined: 1,
                passed: 0,
                findings: [{ resource: VMSS1, check: ASSESSMENT_KEY, detail: 'No endpoint protection solution is installed. (NoEndpointProtection)' }],
                occurrenceId: inSubscription.occurrenceId
            });
            assert.equal(standIn.reports[1]?.report.examined, 1);
            assert.equal(standIn.reports[1]?.report.passed, 1);
            assert.equal(standIn.work.length, 0);

            // The first target names a subscription: it is read alone. The second reads the whole management group.
            const queries = handler.calls('Resources').map(r => r.json as { subscriptions?: string[]; managementGroups?: string[] });
            assert.deepEqual(queries[1]?.subscriptions, [SUBSCRIPTION]);
            assert.deepEqual(queries[2]?.managementGroups, ['myManagementGroup']);

            // The run let go of its lease; an idle run writes no re-check state and queues nothing.
            assert.equal(handler.calls('DeleteEntity')[0]?.headers['if-match'], 'W/"0x9"');
            assert.equal(handler.calls('InsertOrReplaceEntity').length, 0);
            assert.equal(handler.calls('PutMessage').length, 0);
            assert.deepEqual(handler.unused(), {});
        });
    });

    it('does nothing on a tick while another run holds the lease', async () => {
        await withStandIn([occurrence(DEFENDER_ONLY, {})], async standIn => {
            // Arrange
            const handler = new ReplayHandler().reply('GetEntity', leaseHeld('run-0'));

            // Act
            const result = await runWorker('tick', invocation('run-1'), workerDeps(handler, standIn.url));

            // Assert
            assert.deepEqual(result, { status: 'busy' });
            assert.equal(standIn.workListRequests, 0);
            assert.equal(handler.requests.length, 1);
        });
    });

    it('asks the running worker to run once more when a trigger arrives during its run', async () => {
        await withStandIn([], async standIn => {
            // Arrange
            const handler = new ReplayHandler()
                .reply('GetEntity', leaseHeld('run-0'), leaseHeld('run-0', false, 'W/"0x7"'))
                .reply('UpdateEntity', table.updated());

            // Act
            const result = await runWorker('trigger', invocation('run-1'), workerDeps(handler, standIn.url));

            // Assert
            assert.deepEqual(result, { status: 'busy' });
            const update = handler.calls('UpdateEntity')[0]!;
            assert.equal(update.json?.['rerun'], true);
            assert.equal(update.json?.['holder'], 'run-0');
            assert.equal(update.headers['if-match'], 'W/"0x7"');
            assert.deepEqual(handler.unused(), {});
        });
    });

    it('runs again before letting go of the lease when a rerun was asked for', async () => {
        await withStandIn([], async standIn => {
            // Arrange: the first release finds a rerun request.
            const handler = startOfRun(new ReplayHandler(), { tick: true })
                .reply('GetEntity', leaseHeld('run-1', true, 'W/"0xa"'), leaseHeld('run-1', false, 'W/"0xb"'))
                .reply('UpdateEntity', table.updated())
                .reply('QueryEntities', table.query([]))
                .reply('DeleteEntity', table.deleted());

            // Act
            const result = await runWorker('tick', invocation('run-1'), workerDeps(handler, standIn.url));

            // Assert
            assert.equal(result.status === 'done' ? result.passes : 0, 2);
            assert.equal(standIn.workListRequests, 2);
            assert.equal(handler.calls('UpdateEntity')[0]?.json?.['rerun'], false);
            assert.deepEqual(handler.unused(), {});
        });
    });

    it('keeps listing the work for the next tick when ComplyTrain cannot be reached, and frees the lease', async () => {
        await withStandIn([], async standIn => {
            // Arrange
            standIn.failWorkList(10);
            const handler = startOfRun(new ReplayHandler(), { tick: true })
                .reply('GetEntity', leaseHeld('run-1'))
                .reply('DeleteEntity', table.deleted());

            // Act / Assert
            await assert.rejects(runWorker('tick', invocation('run-1'), workerDeps(handler, standIn.url)), /HTTP 503/);
            assert.equal(handler.calls('DeleteEntity').length, 1);
            assert.deepEqual(handler.unused(), {});
        });
    });

    it('queues the rest of the work when the execution is about to end', async () => {
        await withStandIn([occurrence(DEFENDER_ONLY, {})], async standIn => {
            // Arrange: too little time left for a pass.
            const handler = new ReplayHandler()
                .reply('GetEntity', table.notFound())
                .reply('InsertEntity', table.inserted())
                .reply('GetSecret', vault.secret(ENROLLMENT_TOKEN), vault.secret(enrolled()))
                .reply('GetEntity', leaseHeld('run-1'))
                .reply('DeleteEntity', table.deleted())
                .reply('PutMessage', messagePut());

            // Act
            const result = await runWorker('wake', invocation('run-1', 40_000), workerDeps(handler, standIn.url));

            // Assert
            assert.deepEqual(result, { status: 'done', passes: 0, outcomes: [] });
            assert.equal(standIn.workListRequests, 0);
            assert.match(handler.calls('PutMessage')[0]?.body ?? '', /<MessageText>eyJhY3Rpb24iOiJ3YWtlIiwicmVhc29uIjoicmVydW4ifQ==<\/MessageText>/);
            assert.deepEqual(handler.unused(), {});
        });
    });

    it('reports nothing and keeps the lease free when the connector is not enrolled', async () => {
        await withStandIn([occurrence(DEFENDER_ONLY, {})], async standIn => {
            // Arrange
            const handler = new ReplayHandler()
                .reply('GetEntity', table.notFound(), leaseHeld('run-1'))
                .reply('InsertEntity', table.inserted())
                .reply('GetSecret', vault.notFound('enrollment-token'), vault.notFound('connector-credentials'))
                .reply('DeleteEntity', table.deleted());
            const deps = workerDeps(handler, standIn.url);

            // Act
            const result = await runWorker('tick', invocation('run-1'), deps);

            // Assert
            assert.equal(result.status, 'not_enrolled');
            assert.equal(standIn.workListRequests, 0);
            assert.equal(deps.logger.lines.find(l => l.level === 'error')?.message, 'The connector is not enrolled with ComplyTrain');
            assert.deepEqual(handler.unused(), {});
        });
    });
});

describe('worker: re-evaluate now', () => {
    it('starts an Azure Policy evaluation scan, records the re-check and queues its read after the wait', async () => {
        const item = recheck(POLICY_BACKED, { azure_subscription: SUBSCRIPTION });
        await withStandIn([item], async standIn => {
            // Arrange
            const handler = startOfRun(new ReplayHandler())
                .reply('Resources', graph.subscriptions(SUBSCRIPTION))
                .reply('PolicyStates_TriggerSubscriptionEvaluation', policy.triggered())
                .reply('InsertOrReplaceEntity', table.updated())
                .reply('PutMessage', messagePut())
                .reply('GetEntity', leaseHeld('run-1'))
                .reply('DeleteEntity', table.deleted());
            const before = Date.now();

            // Act
            const result = await runWorker('trigger', invocation('run-1'), workerDeps(handler, standIn.url));

            // Assert: nothing reported yet.
            assert.deepEqual(result.status === 'done' ? result.outcomes.map(o => o.status) : [], ['deferred']);
            assert.equal(standIn.reports.length, 0);
            assert.equal(handler.calls('PolicyStates_TriggerSubscriptionEvaluation')[0]?.url.pathname,
                `/subscriptions/${SUBSCRIPTION}/providers/Microsoft.PolicyInsights/policyStates/latest/triggerEvaluation`);

            const [pending] = pendingWritten(handler);
            assert.deepEqual(pending?.recheckRequestIds, [item.recheckRequestId]);
            assert.equal(pending?.expiresAt, item.expiresAt);
            assert.match(pending?.id ?? '', /^[0-9a-f-]{36}$/);
            const readAfter = Date.parse(pending?.readAfter ?? '');
            assert.ok(readAfter >= before + 900_000 && readAfter <= Date.now() + 900_000);

            // The wake-up stays invisible in the queue until the read is due.
            const put = handler.calls('PutMessage')[0]!;
            const delay = Number(put.url.searchParams.get('visibilitytimeout'));
            assert.ok(delay >= 899 && delay <= 901, `visibility timeout ${delay}`);
            assert.equal(Number(put.url.searchParams.get('messagettl')), delay + 86_400);
            assert.match(put.body, /<MessageText>eyJhY3Rpb24iOiJ3YWtlIiwicmVhc29uIjoicmVjaGVjayJ9<\/MessageText>/);
            assert.deepEqual(handler.unused(), {});
        });
    });

    it('waits no longer than ComplyTrain waits for the answer', async () => {
        // Arrange: the re-check expires in five minutes; the configured wait is fifteen.
        const item = recheck(POLICY_BACKED, { azure_subscription: SUBSCRIPTION }, 300_000);
        await withStandIn([item], async standIn => {
            const handler = startOfRun(new ReplayHandler())
                .reply('Resources', graph.subscriptions(SUBSCRIPTION))
                .reply('PolicyStates_TriggerSubscriptionEvaluation', policy.triggered())
                .reply('InsertOrReplaceEntity', table.updated())
                .reply('PutMessage', messagePut())
                .reply('GetEntity', leaseHeld('run-1'))
                .reply('DeleteEntity', table.deleted());

            // Act
            await runWorker('trigger', invocation('run-1'), workerDeps(handler, standIn.url));

            // Assert: read a minute before the re-check expires.
            assert.equal(Date.parse(pendingWritten(handler)[0]?.readAfter ?? ''), Date.parse(item.expiresAt) - 60_000);
        });
    });

    it('leaves a waiting re-check alone on the ticks before its read', async () => {
        const item = recheck(POLICY_BACKED, { azure_subscription: SUBSCRIPTION });
        await withStandIn([item], async standIn => {
            // Arrange
            const waiting: PendingSet = {
                id: '0f8fad5b-d9cb-469f-a165-70867728950e', recheckRequestIds: [item.recheckRequestId], notBefore: new Date().toISOString(),
                readAfter: new Date(Date.now() + 840_000).toISOString(), expiresAt: item.expiresAt
            };
            const handler = startOfRun(new ReplayHandler(), { tick: true, pending: [waiting] })
                .reply('GetEntity', leaseHeld('run-1'))
                .reply('DeleteEntity', table.deleted());

            // Act
            const result = await runWorker('tick', invocation('run-1'), workerDeps(handler, standIn.url));

            // Assert: no new evaluation, nothing read, nothing reported, state unchanged.
            assert.deepEqual(result.status === 'done' ? result.outcomes.map(o => o.status) : [], ['deferred']);
            assert.equal(handler.calls('Resources').length, 0);
            assert.equal(handler.calls('PolicyStates_TriggerSubscriptionEvaluation').length, 0);
            assert.equal(standIn.reports.length, 0);
            assert.equal(handler.calls('InsertOrReplaceEntity').length, 0);
            assert.deepEqual(handler.unused(), {});
        });
    });

    it('reads both checks and reports the re-check once the wait is over', async () => {
        const item = recheck(POLICY_BACKED, {});
        await withStandIn([item], async standIn => {
            // Arrange: the state as the first run wrote it, fifteen minutes on.
            const due: PendingSet = {
                id: '7c9e6679-7425-40de-944b-e07fc1f90ae7', recheckRequestIds: [item.recheckRequestId],
                notBefore: '2019-10-09T17:00:00.000Z', readAfter: new Date(Date.now() - 1_000).toISOString(), expiresAt: item.expiresAt
            };
            const handler = startOfRun(new ReplayHandler(), { pending: [due] })
                .reply('Resources', graph.page(assessmentRows()))
                .reply('PolicyStates_ListQueryResults', compliantStates())
                .reply('DeleteEntity', table.deleted(), table.deleted())
                .reply('GetEntity', leaseHeld('run-1'));

            // Act
            const result = await runWorker('wake', invocation('run-1'), workerDeps(handler, standIn.url));

            // Assert
            assert.deepEqual(result.status === 'done' ? result.outcomes.map(o => o.status) : [], ['reported']);
            assert.equal(handler.calls('PolicyStates_TriggerSubscriptionEvaluation').length, 0);
            const report = standIn.reports[0]?.report;
            assert.equal(report?.recheckRequestId, item.recheckRequestId);
            assert.equal(report?.idempotencyKey, `recheck:${item.recheckRequestId}`);
            assert.equal(report?.examined, 2);
            assert.equal(report?.passed, 2);
            // Nothing is waiting any more: the pending set's row and then the lease are deleted.
            const deleted = handler.calls('DeleteEntity').map(r => decodeURIComponent(r.url.pathname));
            assert.deepEqual(deleted, [
                "/connectorstate(PartitionKey='pending-recheck',RowKey='7c9e6679-7425-40de-944b-e07fc1f90ae7')",
                "/connectorstate(PartitionKey='connector',RowKey='lease')"
            ]);
            assert.deepEqual(handler.unused(), {});
        });
    });

    it('reports at once what Defender for Cloud has, since it cannot be asked to evaluate again', async () => {
        const item = recheck(DEFENDER_ONLY, {});
        await withStandIn([item], async standIn => {
            // Arrange
            const handler = startOfRun(new ReplayHandler())
                .reply('Resources', graph.page(assessmentRows()))
                .reply('GetEntity', leaseHeld('run-1'))
                .reply('DeleteEntity', table.deleted());

            // Act
            const result = await runWorker('trigger', invocation('run-1'), workerDeps(handler, standIn.url));

            // Assert
            assert.deepEqual(result.status === 'done' ? result.outcomes.map(o => o.status) : [], ['reported']);
            assert.equal(handler.calls('PutMessage').length, 0);
            assert.equal(standIn.reports[0]?.report.recheckRequestId, item.recheckRequestId);
            assert.equal(standIn.reports[0]?.report.passed, 1);
            assert.deepEqual(handler.unused(), {});
        });
    });

    it('reports at once when the install did not grant the right to start policy scans', async () => {
        const item = recheck(POLICY_BACKED, {});
        await withStandIn([item], async standIn => {
            // Arrange
            const handler = startOfRun(new ReplayHandler())
                .reply('Resources', graph.page(assessmentRows()))
                .reply('PolicyStates_ListQueryResults', compliantStates())
                .reply('GetEntity', leaseHeld('run-1'))
                .reply('DeleteEntity', table.deleted());

            // Act
            const result = await runWorker('trigger', invocation('run-1'), workerDeps(handler, standIn.url, { policyEvaluation: false }));

            // Assert
            assert.deepEqual(result.status === 'done' ? result.outcomes.map(o => o.status) : [], ['reported']);
            assert.equal(handler.calls('PolicyStates_TriggerSubscriptionEvaluation').length, 0);
            assert.deepEqual(handler.unused(), {});
        });
    });

    it('claims no evaluation time for a control that reads Defender for Cloud as well as Azure Policy', async () => {
        // Azure Policy says when it evaluated; Defender for Cloud does not. The combined report
        // must not carry the policy's time, which would make the Defender part look as fresh.
        const item = occurrence(POLICY_BACKED, {});
        await withStandIn([item], async standIn => {
            // Arrange
            const handler = startOfRun(new ReplayHandler(), { tick: true })
                .reply('Resources', graph.page(assessmentRows()))
                .reply('PolicyStates_ListQueryResults', compliantStates())
                .reply('GetEntity', leaseHeld('run-1'))
                .reply('DeleteEntity', table.deleted());

            // Act
            const result = await runWorker('tick', invocation('run-1'), workerDeps(handler, standIn.url));

            // Assert
            assert.deepEqual(result.status === 'done' ? result.outcomes.map(o => o.status) : [], ['reported']);
            const report = standIn.reports[0]?.report;
            assert.ok((report?.examined ?? 0) > 0, 'both checks were read');
            assert.equal(report?.sourceEvaluatedAt, undefined);
            assert.deepEqual(handler.unused(), {});
        });
    });

    it('reports a control with no Defender for Cloud data as not assessed, never as passed', async () => {
        const item = occurrence(DEFENDER_ONLY, {});
        await withStandIn([item], async standIn => {
            // Arrange
            const handler = startOfRun(new ReplayHandler(), { tick: true })
                .reply('Resources', graph.page([]))
                .reply('GetEntity', leaseHeld('run-1'))
                .reply('DeleteEntity', table.deleted());

            // Act
            const result = await runWorker('tick', invocation('run-1'), workerDeps(handler, standIn.url));

            // Assert
            assert.deepEqual(result.status === 'done' ? result.outcomes.map(o => o.status) : [], ['not_assessed']);
            const report = standIn.reports[0]?.report;
            assert.equal(report?.examined, 0);
            assert.equal(report?.passed, 0);
            assert.equal(report?.sourceEvaluatedAt, undefined);
            assert.match(String(report?.conclusion), /^Not assessed\. Defender for Cloud has no assessment of recommendation 21300918-b2e3-0346-785f-c77ff57d243b in every subscription in management group myManagementGroup/);
        });
    });
});

describe('worker messages', () => {
    it('accepts the queue message parsed or as text', () => {
        assert.equal(parseWorkerAction({ action: 'trigger' }), 'trigger');
        assert.equal(parseWorkerAction('{"action":"wake","reason":"recheck"}'), 'wake');
    });

    it('refuses a message it does not know, naming it', () => {
        assert.throws(() => parseWorkerAction('{"action":"tick"}'), /does not know the message "\{\\"action\\":\\"tick\\"\}"/);
        assert.throws(() => parseWorkerAction('not json'), /does not know the message/);
    });
});
