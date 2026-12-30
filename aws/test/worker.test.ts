import { strict as assert } from 'node:assert';
import { describe, it } from 'node:test';
import { startComplyTrainStandIn, type ComplyTrainStandIn } from '../../core/test/support/complytrain-stand-in.ts';
import type { PendingSet } from '../src/state.ts';
import { runWorker } from '../src/worker.ts';
import { ReplayHandler } from './support/replay.ts';
import { HOME_ACCOUNT, SCHEDULER_ROLE_ARN, WORKER_ARN, dynamo, finding, findingsPage, lambdaContext, secretValue } from './support/setup.ts';
import { PRODUCER, SIGNING_SECRET, enrolled, occurrence, recheck, workerDeps } from './support/worker-setup.ts';

async function withStandIn(work: Parameters<typeof startComplyTrainStandIn>[0]['work'], test: (standIn: ComplyTrainStandIn) => Promise<void>): Promise<void> {
    const standIn = await startComplyTrainStandIn({ producerCode: PRODUCER, secret: SIGNING_SECRET, ...(work ? { work } : {}) });
    try {
        await test(standIn);
    } finally {
        await standIn.close();
    }
}

function pendingItem(sets: PendingSet[]): Record<string, unknown> {
    return { pk: { S: 'pending-rechecks' }, sets: { S: JSON.stringify(sets) }, expiresAt: { N: String(Math.floor(Date.now() / 1000) + 3600) } };
}

/** What the worker wrote as its pending re-checks. */
function pendingWritten(handler: ReplayHandler): PendingSet[] | null {
    const put = handler.calls('PutItem').find(r => (r.json as { Item: { pk: { S: string } } }).Item.pk.S === 'pending-rechecks');
    return put ? JSON.parse((put.json as { Item: { sets: { S: string } } }).Item.sets.S) as PendingSet[] : null;
}

describe('worker: poll mode', () => {
    it('lists the work, reads each control from Security Hub and reports it', async () => {
        const trail = occurrence('AWS-CLOUDTRAIL-2', { aws_account: HOME_ACCOUNT });
        const root = occurrence('AWS-IAM-4', {});
        await withStandIn([trail, root], async standIn => {
            // Arrange
            const handler = new ReplayHandler()
                .reply('PutItem', dynamo.written())
                .reply('GetSecretValue', secretValue(enrolled()))
                .reply('GetItem', dynamo.noItem())
                .reply('GetFindings',
                    findingsPage([finding('01-securityhub-control-failed-consolidated-cloudtrail2.json')]),
                    findingsPage([finding('01-securityhub-control-passed-consolidated-iam4.json')]))
                .reply('DeleteItem', dynamo.deleted());
            const deps = workerDeps(handler, standIn.url);

            // Act
            const result = await runWorker('tick', lambdaContext(), deps);

            // Assert
            assert.equal(result.status, 'done');
            assert.deepEqual(standIn.reports.map(r => r.bindingId), [trail.bindingId, root.bindingId]);
            assert.deepEqual(standIn.reports[0]?.report, {
                idempotencyKey: `occurrence:${trail.occurrenceId}`,
                periodEnd: new Date().toISOString().slice(0, 10),
                examined: 1,
                passed: 0,
                findings: [{
                    resource: 'arn:aws:cloudtrail:us-east-1:123456789012:trail/TestTrail-DO-NOT-DELETE',
                    check: 'CloudTrail.2',
                    detail: 'CloudTrail should have encryption at-rest enabled'
                }],
                occurrenceId: trail.occurrenceId,
                sourceEvaluatedAt: '2025-05-30T03:30:17.407Z'
            });
            assert.equal(standIn.reports[1]?.report.examined, 1);
            assert.equal(standIn.reports[1]?.report.passed, 1);
            assert.equal(standIn.work.length, 0);

            // The CloudTrail.2 route is scoped by account; IAM.4's is not.
            const filters = handler.calls('GetFindings').map(r => (r.json as { Filters: Record<string, unknown> }).Filters);
            assert.deepEqual(filters[0]?.['AwsAccountId'], [{ Comparison: 'EQUALS', Value: HOME_ACCOUNT }]);
            assert.equal(filters[1]?.['AwsAccountId'], undefined);

            // The run held the lease and let it go; an idle run writes no re-check state.
            const lease = handler.calls('PutItem')[0]?.json as { ConditionExpression: string; Item: Record<string, unknown> };
            assert.equal(lease.ConditionExpression, 'attribute_not_exists(pk) OR expiresAt < :now');
            assert.deepEqual(lease.Item['pk'], { S: 'lease' });
            assert.equal((handler.calls('DeleteItem')[0]?.json as { ConditionExpression: string }).ConditionExpression, 'holder = :me AND rerun = :false');
            assert.equal(pendingWritten(handler), null);
            assert.deepEqual(handler.unused(), {});
        });
    });

    it('does nothing on a tick while another run holds the lease', async () => {
        await withStandIn([occurrence('AWS-IAM-4', {})], async standIn => {
            // Arrange
            const handler = new ReplayHandler().reply('PutItem', dynamo.conditionFailed());

            // Act
            const result = await runWorker('tick', lambdaContext(), workerDeps(handler, standIn.url));

            // Assert
            assert.deepEqual(result, { status: 'busy' });
            assert.equal(standIn.workListRequests, 0);
            assert.equal(handler.requests.length, 1);
        });
    });

    it('asks the running worker to run once more when a trigger arrives during its run', async () => {
        await withStandIn([], async standIn => {
            // Arrange
            const handler = new ReplayHandler().reply('PutItem', dynamo.conditionFailed()).reply('UpdateItem', dynamo.updated());

            // Act
            const result = await runWorker('trigger', lambdaContext(), workerDeps(handler, standIn.url));

            // Assert
            assert.deepEqual(result, { status: 'busy' });
            const update = handler.calls('UpdateItem')[0]?.json as { UpdateExpression: string; ConditionExpression: string };
            assert.equal(update.UpdateExpression, 'SET rerun = :true');
            assert.equal(update.ConditionExpression, 'attribute_exists(pk) AND expiresAt >= :now');
        });
    });

    it('runs again before letting go of the lease when a rerun was asked for', async () => {
        await withStandIn([], async standIn => {
            // Arrange: the first release finds a rerun request.
            const handler = new ReplayHandler()
                .reply('PutItem', dynamo.written())
                .reply('GetSecretValue', secretValue(enrolled()))
                .reply('GetItem', dynamo.noItem(), dynamo.noItem())
                .reply('DeleteItem', dynamo.conditionFailed(), dynamo.deleted())
                .reply('UpdateItem', dynamo.updated());

            // Act
            const result = await runWorker('tick', lambdaContext(), workerDeps(handler, standIn.url));

            // Assert
            assert.equal(result.status === 'done' ? result.passes : 0, 2);
            assert.equal(standIn.workListRequests, 2);
            assert.equal((handler.calls('UpdateItem')[0]?.json as { UpdateExpression: string }).UpdateExpression, 'SET rerun = :false');
            assert.deepEqual(handler.unused(), {});
        });
    });

    it('keeps listing the work for the next tick when ComplyTrain cannot be reached, and frees the lease', async () => {
        await withStandIn([], async standIn => {
            // Arrange
            standIn.failWorkList(10);
            const handler = new ReplayHandler()
                .reply('PutItem', dynamo.written())
                .reply('GetSecretValue', secretValue(enrolled()))
                .reply('GetItem', dynamo.noItem())
                .reply('DeleteItem', dynamo.deleted());

            // Act + Assert
            await assert.rejects(runWorker('tick', lambdaContext(), workerDeps(handler, standIn.url)), /HTTP 503/);
            assert.equal((handler.calls('DeleteItem')[0]?.json as { ConditionExpression: string }).ConditionExpression, 'holder = :me');
        });
    });
});

describe('worker: re-evaluate now', () => {
    it('asks AWS Config to evaluate again, records the re-check and schedules its read after the wait', async () => {
        const item = recheck('AWS-CLOUDTRAIL-2', { aws_account: HOME_ACCOUNT });
        await withStandIn([item], async standIn => {
            // Arrange
            const handler = new ReplayHandler()
                .reply('PutItem', dynamo.written(), dynamo.written())
                .reply('GetSecretValue', secretValue(enrolled()))
                .reply('GetItem', dynamo.noItem())
                .reply('GetFindings', findingsPage([finding('01-securityhub-control-failed-consolidated-cloudtrail2.json')]))
                .reply('StartConfigRulesEvaluation', { status: 200 })
                .reply('CreateSchedule', { status: 200, body: { ScheduleArn: `arn:aws:scheduler:us-east-1:${HOME_ACCOUNT}:schedule/group/recheck` } })
                .reply('DeleteItem', dynamo.deleted());
            const before = Date.now();

            // Act
            const result = await runWorker('trigger', lambdaContext(), workerDeps(handler, standIn.url));

            // Assert: nothing reported yet.
            assert.deepEqual(result.status === 'done' ? result.outcomes.map(o => o.status) : [], ['deferred']);
            assert.equal(standIn.reports.length, 0);
            assert.deepEqual((handler.calls('StartConfigRulesEvaluation')[0]?.json as { ConfigRuleNames: string[] }).ConfigRuleNames,
                ['securityhub-cloud-trail-encryption-enabled-01a2b345']);

            const pending = pendingWritten(handler);
            assert.equal(pending?.length, 1);
            assert.deepEqual(pending?.[0]?.recheckRequestIds, [item.recheckRequestId]);
            assert.equal(pending?.[0]?.expiresAt, item.expiresAt);
            const readAfter = Date.parse(pending?.[0]?.readAfter ?? '');
            assert.ok(readAfter >= before + 600_000 && readAfter <= Date.now() + 600_000);

            const schedule = handler.calls('CreateSchedule')[0];
            const body = schedule?.json as Record<string, unknown> & { Target: Record<string, unknown> };
            assert.match(schedule?.path ?? '', /^\/schedules\/recheck-\d{14}-[0-9a-f]{8}$/);
            assert.equal(body['ScheduleExpression'], `at(${new Date(Math.ceil(readAfter / 1000) * 1000).toISOString().slice(0, 19)})`);
            assert.equal(body['ScheduleExpressionTimezone'], 'UTC');
            assert.equal(body['ActionAfterCompletion'], 'DELETE');
            assert.equal(body['GroupName'], 'ComplyTrainControlConnector-ScheduleGroup-EXAMPLE');
            assert.deepEqual(body['FlexibleTimeWindow'], { Mode: 'OFF' });
            assert.equal(body.Target['Arn'], WORKER_ARN);
            assert.equal(body.Target['RoleArn'], SCHEDULER_ROLE_ARN);
            assert.equal(body.Target['Input'], '{"action":"wake","reason":"recheck"}');
            assert.deepEqual(handler.unused(), {});
        });
    });

    it('waits no longer than ComplyTrain waits for the answer', async () => {
        // Arrange: the re-check expires in five minutes; the configured wait is ten.
        const item = recheck('AWS-CLOUDTRAIL-2', { aws_account: HOME_ACCOUNT }, 300_000);
        await withStandIn([item], async standIn => {
            const handler = new ReplayHandler()
                .reply('PutItem', dynamo.written(), dynamo.written())
                .reply('GetSecretValue', secretValue(enrolled()))
                .reply('GetItem', dynamo.noItem())
                .reply('GetFindings', findingsPage([finding('01-securityhub-control-failed-consolidated-cloudtrail2.json')]))
                .reply('StartConfigRulesEvaluation', { status: 200 })
                .reply('CreateSchedule', { status: 200, body: { ScheduleArn: 'arn:aws:scheduler:us-east-1:123456789012:schedule/group/recheck' } })
                .reply('DeleteItem', dynamo.deleted());

            // Act
            await runWorker('trigger', lambdaContext(), workerDeps(handler, standIn.url));

            // Assert: read a minute before the re-check expires.
            const readAfter = Date.parse(pendingWritten(handler)?.[0]?.readAfter ?? '');
            assert.equal(readAfter, Date.parse(item.expiresAt) - 60_000);
        });
    });

    it('leaves a waiting re-check alone on the ticks before its read', async () => {
        const item = recheck('AWS-CLOUDTRAIL-2', { aws_account: HOME_ACCOUNT });
        await withStandIn([item], async standIn => {
            // Arrange
            const waiting: PendingSet = {
                recheckRequestIds: [item.recheckRequestId], notBefore: new Date().toISOString(),
                readAfter: new Date(Date.now() + 540_000).toISOString(), expiresAt: item.expiresAt
            };
            const handler = new ReplayHandler()
                .reply('PutItem', dynamo.written())
                .reply('GetSecretValue', secretValue(enrolled()))
                .reply('GetItem', dynamo.item(pendingItem([waiting])))
                .reply('DeleteItem', dynamo.deleted());

            // Act
            const result = await runWorker('tick', lambdaContext(), workerDeps(handler, standIn.url));

            // Assert: no new evaluation requested, nothing read, nothing reported, state unchanged.
            assert.deepEqual(result.status === 'done' ? result.outcomes.map(o => o.status) : [], ['deferred']);
            assert.equal(handler.calls('GetFindings').length, 0);
            assert.equal(handler.calls('StartConfigRulesEvaluation').length, 0);
            assert.equal(standIn.reports.length, 0);
            assert.equal(pendingWritten(handler), null);
            assert.deepEqual(handler.unused(), {});
        });
    });

    it('reads and reports the re-check once the wait is over', async () => {
        const item = recheck('AWS-CLOUDTRAIL-2', { aws_account: HOME_ACCOUNT });
        await withStandIn([item], async standIn => {
            // Arrange: the state as the first run wrote it, ten minutes on.
            const due: PendingSet = {
                recheckRequestIds: [item.recheckRequestId], notBefore: new Date(Date.now() - 600_000).toISOString(),
                readAfter: new Date(Date.now() - 1_000).toISOString(), expiresAt: item.expiresAt
            };
            const handler = new ReplayHandler()
                .reply('PutItem', dynamo.written())
                .reply('GetSecretValue', secretValue(enrolled()))
                .reply('GetItem', dynamo.item(pendingItem([due])))
                .reply('GetFindings', findingsPage([finding('01-securityhub-control-failed-consolidated-cloudtrail2.json')]))
                .reply('DeleteItem', dynamo.deleted(), dynamo.deleted());

            // Act
            const result = await runWorker('wake', lambdaContext(), workerDeps(handler, standIn.url));

            // Assert
            assert.deepEqual(result.status === 'done' ? result.outcomes.map(o => o.status) : [], ['reported']);
            assert.equal(handler.calls('StartConfigRulesEvaluation').length, 0);
            assert.equal(standIn.reports.length, 1);
            assert.equal(standIn.reports[0]?.report.recheckRequestId, item.recheckRequestId);
            assert.equal(standIn.reports[0]?.report.idempotencyKey, `recheck:${item.recheckRequestId}`);
            assert.equal(standIn.reports[0]?.report.sourceEvaluatedAt, '2025-05-30T03:30:17.407Z');
            // Nothing is waiting any more.
            const keys = handler.calls('DeleteItem').map(r => (r.json as { Key: { pk: { S: string } } }).Key.pk.S);
            assert.deepEqual(keys, ['pending-rechecks', 'lease']);
            assert.deepEqual(handler.unused(), {});
        });
    });

    it('reports at once what Security Hub has when AWS cannot be asked to evaluate again', async () => {
        const item = recheck('AWS-IAM-4', { aws_account: '111122223333' });
        await withStandIn([item], async standIn => {
            // Arrange: the target is a member account; its Config rules are not this account's.
            const handler = new ReplayHandler()
                .reply('PutItem', dynamo.written())
                .reply('GetSecretValue', secretValue(enrolled()))
                .reply('GetItem', dynamo.noItem())
                .reply('GetFindings', findingsPage([finding('01-securityhub-control-passed-consolidated-iam4.json')]))
                .reply('DeleteItem', dynamo.deleted());
            const route = { implementationCode: 'AWS-IAM-4', checks: [{ engine: 'security-hub', checkId: 'IAM.4' }], targetKinds: ['aws'], scopeDimensions: ['aws_account'] };
            const deps = workerDeps(handler, standIn.url);
            deps.catalogues = [{ ...deps.catalogues[0]!, routes: [route] }];

            // Act
            const result = await runWorker('trigger', lambdaContext(), deps);

            // Assert
            assert.deepEqual(result.status === 'done' ? result.outcomes.map(o => o.status) : [], ['reported']);
            assert.equal(handler.calls('StartConfigRulesEvaluation').length, 0);
            assert.equal(handler.calls('CreateSchedule').length, 0);
            assert.equal(standIn.reports[0]?.report.recheckRequestId, item.recheckRequestId);
            assert.equal(standIn.reports[0]?.report.passed, 1);
        });
    });

    it('reports a control with no Security Hub data as not assessed, never as passed', async () => {
        const item = occurrence('AWS-IAM-4', {});
        await withStandIn([item], async standIn => {
            // Arrange
            const handler = new ReplayHandler()
                .reply('PutItem', dynamo.written())
                .reply('GetSecretValue', secretValue(enrolled()))
                .reply('GetItem', dynamo.noItem())
                .reply('GetFindings', findingsPage([]))
                .reply('BatchGetSecurityControls', { status: 200, body: { SecurityControls: [{ SecurityControlId: 'IAM.4', SecurityControlStatus: 'DISABLED' }] } })
                .reply('DeleteItem', dynamo.deleted());

            // Act
            const result = await runWorker('tick', lambdaContext(), workerDeps(handler, standIn.url));

            // Assert
            assert.deepEqual(result.status === 'done' ? result.outcomes.map(o => o.status) : [], ['not_assessed']);
            const report = standIn.reports[0]?.report;
            assert.equal(report?.examined, 0);
            assert.equal(report?.passed, 0);
            assert.equal(report?.sourceEvaluatedAt, undefined);
            assert.equal(report?.conclusion, 'Not assessed. Control IAM.4 is disabled in Security Hub, so it has no findings in every account in every aggregated region.');
        });
    });
});
