import { strict as assert } from 'node:assert';
import { after, before, beforeEach, describe, it } from 'node:test';
import { startComplyTrainStandIn, type ComplyTrainStandIn } from '../../core/test/support/complytrain-stand-in.ts';
import { runWorker } from '../src/worker.ts';
import { GoogleReplay } from './support/replay.ts';
import {
    DATABASE, ORGANIZATION, WORKER_JOB, asset, assetsPage, finding, findingResult, findingsPage, firestore, jobStarted, secretValue, shaService
} from './support/setup.ts';

const PROJECT = '//cloudresourcemanager.googleapis.com/projects/1032183397765';
const projectAsset = asset(PROJECT, 'cloudresourcemanager.googleapis.com/Project', { project: '1032183397765' });
import { PRODUCER, SIGNING_SECRET, enrolled, occurrence, recheck, runContext, workerDeps } from './support/worker-setup.ts';

let replay: GoogleReplay;

before(async () => {
    replay = await new GoogleReplay().start();
});

after(async () => {
    await replay.close();
});

beforeEach(() => {
    replay.requests.length = 0;
    replay.unanswered.length = 0;
});

async function withStandIn(work: Parameters<typeof startComplyTrainStandIn>[0]['work'], test: (standIn: ComplyTrainStandIn) => Promise<void>): Promise<void> {
    const standIn = await startComplyTrainStandIn({ producerCode: PRODUCER, secret: SIGNING_SECRET, ...(work ? { work } : {}) });
    try {
        await test(standIn);
    } finally {
        await standIn.close();
    }
}

/** The writes of each Commit the worker sent. */
function commits(): Array<Array<Record<string, unknown>>> {
    return replay.calls('Commit').map(r => (r.json as { writes: Array<Record<string, unknown>> }).writes);
}

describe('worker: poll mode', () => {
    it('lists the work, reads each control from Security Command Center and reports it', async () => {
        const keys = occurrence('GCP-API_KEY_APIS_UNRESTRICTED', {});
        const admin = occurrence('GCP-ADMIN_SERVICE_ACCOUNT', { gcp_project: 'eventapps-27705' });
        await withStandIn([keys, admin], async standIn => {
            // Arrange
            const context = runContext();
            replay
                .reply('GetDocument', firestore.missing(), firestore.lease(context.holder, new Date(context.endsAt)))
                .reply('Commit', firestore.committed(), firestore.committed())
                .reply('AccessSecretVersion', secretValue(enrolled()))
                .reply('GetSecurityCenterService', shaService({ API_KEY_APIS_UNRESTRICTED: 'ENABLED' }), shaService())
                .reply('ListFindings', findingsPage([findingResult(finding('scc-finding-sha-api-key-apis-unrestricted.json'), undefined, '1032183397765')]), findingsPage([]))
                .reply('SearchAllResources', assetsPage([projectAsset]), assetsPage([projectAsset]));
            const deps = workerDeps(replay, standIn.url);

            // Act
            const result = await runWorker('tick', context, deps);

            // Assert
            assert.equal(result.status, 'done');
            assert.deepEqual(standIn.reports.map(r => r.bindingId), [keys.bindingId, admin.bindingId]);
            assert.deepEqual(standIn.reports[0]?.report, {
                idempotencyKey: `occurrence:${keys.occurrenceId}`,
                periodEnd: new Date().toISOString().slice(0, 10),
                examined: 1,
                passed: 0,
                findings: [{
                    resource: PROJECT,
                    check: 'API_KEY_APIS_UNRESTRICTED',
                    detail: finding('scc-finding-sha-api-key-apis-unrestricted.json')['description']
                }],
                occurrenceId: keys.occurrenceId,
                sourceEvaluatedAt: '2022-12-01T14:35:42.317Z'
            });
            assert.deepEqual([standIn.reports[1]?.report.examined, standIn.reports[1]?.report.passed], [1, 1]);
            assert.equal(standIn.work.length, 0);

            // The organisation-wide control reads the organisation; the project's control, the project.
            assert.deepEqual(replay.calls('ListFindings').map(r => r.path), [
                `/v2/organizations/${ORGANIZATION}/sources/-/locations/global/findings`,
                '/v2/projects/eventapps-27705/sources/-/locations/global/findings'
            ]);
            assert.deepEqual(replay.calls('SearchAllResources').map(r => r.path), [
                `/v1/organizations/${ORGANIZATION}:searchAllResources`,
                '/v1/projects/eventapps-27705:searchAllResources'
            ]);

            // The run took the lease (the document must not exist) and let it go (unchanged since read).
            const [acquire, release] = commits();
            assert.deepEqual(acquire?.[0]?.['currentDocument'], { exists: false });
            const lease = acquire?.[0]?.['update'] as { name: string; fields: Record<string, Record<string, unknown>> };
            assert.equal(lease.name, `${DATABASE}/documents/connector/lease`);
            assert.deepEqual(lease.fields['holder'], { stringValue: context.holder });
            assert.deepEqual(lease.fields['rerun'], { booleanValue: false });
            assert.equal(Date.parse(lease.fields['expiresAt']?.['timestampValue'] as string), context.endsAt + 5_000);
            assert.equal(release?.[0]?.['delete'], `${DATABASE}/documents/connector/lease`);
            assert.deepEqual(release?.[0]?.['currentDocument'], { updateTime: '2026-12-17T08:00:00.123456Z' });
            assert.deepEqual(replay.unused(), {});
            assert.deepEqual(replay.unanswered, []);
        });
    });

    it('answers a re-check at once with the latest findings, because no scan can be requested', async () => {
        const item = recheck('GCP-API_KEY_APIS_UNRESTRICTED', {});
        await withStandIn([item], async standIn => {
            // Arrange
            const context = runContext();
            replay
                .reply('GetDocument', firestore.missing(), firestore.lease(context.holder, new Date(context.endsAt)))
                .reply('Commit', firestore.committed(), firestore.committed())
                .reply('AccessSecretVersion', secretValue(enrolled()))
                .reply('GetSecurityCenterService', shaService({ API_KEY_APIS_UNRESTRICTED: 'ENABLED' }))
                .reply('ListFindings', findingsPage([findingResult(finding('scc-finding-sha-api-key-apis-unrestricted.json'), undefined, '1032183397765')]))
                .reply('SearchAllResources', assetsPage([projectAsset]));

            // Act
            const result = await runWorker('tick', context, workerDeps(replay, standIn.url));

            // Assert
            assert.deepEqual(result.status === 'done' ? result.outcomes.map(o => o.status) : [], ['reported']);
            assert.equal(standIn.reports[0]?.report.recheckRequestId, item.recheckRequestId);
            assert.equal(standIn.reports[0]?.report.sourceEvaluatedAt, '2022-12-01T14:35:42.317Z');
            assert.deepEqual(replay.unused(), {});
        });
    });

    it('does nothing on a tick while another run holds the lease', async () => {
        await withStandIn([occurrence('GCP-OPEN_FIREWALL', {})], async standIn => {
            // Arrange
            replay.reply('GetDocument', firestore.lease('complytrain-worker-1a2b3c-other/0', new Date(Date.now() + 60_000)));

            // Act
            const result = await runWorker('tick', runContext(), workerDeps(replay, standIn.url));

            // Assert
            assert.deepEqual(result, { status: 'busy' });
            assert.equal(standIn.workListRequests, 0);
            assert.equal(replay.requests.length, 1);
        });
    });

    it('takes over a lease that expired', async () => {
        await withStandIn([], async standIn => {
            // Arrange
            const context = runContext();
            replay
                .reply('GetDocument', firestore.lease('complytrain-worker-1a2b3c-crashed/0', new Date(Date.now() - 1_000), false, '2026-12-17T07:00:00Z'),
                    firestore.lease(context.holder, new Date(context.endsAt)))
                .reply('Commit', firestore.committed(), firestore.committed())
                .reply('AccessSecretVersion', secretValue(enrolled()));

            // Act
            const result = await runWorker('tick', context, workerDeps(replay, standIn.url));

            // Assert
            assert.equal(result.status, 'done');
            assert.deepEqual(commits()[0]?.[0]?.['currentDocument'], { updateTime: '2026-12-17T07:00:00.000Z' });
        });
    });

    it('loses the lease to a run that took it first, and does nothing', async () => {
        await withStandIn([], async standIn => {
            // Arrange
            replay.reply('GetDocument', firestore.missing()).reply('Commit', firestore.alreadyExists());

            // Act
            const result = await runWorker('tick', runContext(), workerDeps(replay, standIn.url));

            // Assert
            assert.deepEqual(result, { status: 'busy' });
            assert.equal(standIn.workListRequests, 0);
        });
    });

    it('asks the running worker to run once more when a trigger arrives during its run', async () => {
        await withStandIn([], async standIn => {
            // Arrange
            const held = firestore.lease('complytrain-worker-1a2b3c-other/0', new Date(Date.now() + 60_000));
            replay.reply('GetDocument', held, held).reply('Commit', firestore.committed());

            // Act
            const result = await runWorker('trigger', runContext(), workerDeps(replay, standIn.url));

            // Assert
            assert.deepEqual(result, { status: 'busy' });
            const write = commits()[0]?.[0] as { update: { fields: unknown }; updateMask: unknown; currentDocument: unknown };
            assert.deepEqual(write.update.fields, { rerun: { booleanValue: true } });
            assert.deepEqual(write.updateMask, { fieldPaths: ['rerun'] });
            assert.deepEqual(write.currentDocument, { updateTime: '2026-12-17T08:00:00.123456Z' });
        });
    });

    it('takes the lease itself when the holder let go while a trigger asked it to run again', async () => {
        await withStandIn([], async standIn => {
            // Arrange: held when first read, gone when asked to rerun.
            const context = runContext();
            replay
                .reply('GetDocument',
                    firestore.lease('complytrain-worker-1a2b3c-other/0', new Date(Date.now() + 60_000)),
                    firestore.missing(), firestore.missing(),
                    firestore.lease(context.holder, new Date(context.endsAt)))
                .reply('Commit', firestore.committed(), firestore.committed())
                .reply('AccessSecretVersion', secretValue(enrolled()));

            // Act
            const result = await runWorker('trigger', context, workerDeps(replay, standIn.url));

            // Assert
            assert.equal(result.status, 'done');
            assert.equal(standIn.workListRequests, 1);
            assert.deepEqual(replay.unused(), {});
        });
    });

    it('runs again before letting go of the lease when a rerun was asked for', async () => {
        await withStandIn([], async standIn => {
            // Arrange: the first release finds a rerun request.
            const context = runContext();
            replay
                .reply('GetDocument', firestore.missing(),
                    firestore.lease(context.holder, new Date(context.endsAt), true),
                    firestore.lease(context.holder, new Date(context.endsAt), false, '2026-12-17T08:00:01Z'))
                .reply('Commit', firestore.committed(), firestore.committed(), firestore.committed())
                .reply('AccessSecretVersion', secretValue(enrolled()));

            // Act
            const result = await runWorker('tick', context, workerDeps(replay, standIn.url));

            // Assert
            assert.equal(result.status === 'done' ? result.passes : 0, 2);
            assert.equal(standIn.workListRequests, 2);
            const [, taken, released] = commits();
            assert.deepEqual((taken?.[0] as { update: { fields: unknown } }).update.fields, { rerun: { booleanValue: false } });
            assert.deepEqual(released?.[0]?.['currentDocument'], { updateTime: '2026-12-17T08:00:01.000Z' });
            assert.deepEqual(replay.unused(), {});
        });
    });

    it('starts another execution for work it had no time for, and lets go of the lease', async () => {
        await withStandIn([occurrence('GCP-OPEN_FIREWALL', {})], async standIn => {
            // Arrange: less time left than a pass needs.
            const context = runContext(40_000);
            replay
                .reply('GetDocument', firestore.missing(), firestore.lease(context.holder, new Date(context.endsAt)))
                .reply('Commit', firestore.committed(), firestore.committed())
                .reply('AccessSecretVersion', secretValue(enrolled()))
                .reply('RunJob', jobStarted());

            // Act
            const result = await runWorker('tick', context, workerDeps(replay, standIn.url));

            // Assert
            assert.deepEqual(result.status === 'done' ? result.passes : -1, 0);
            assert.equal(standIn.workListRequests, 0);
            const run = replay.calls('RunJob')[0];
            assert.equal(run?.path, `/v2/${WORKER_JOB}:run`);
            // The job's name is in the path; the body carries only the overrides.
            assert.deepEqual(run?.json, { overrides: { containerOverrides: [{ args: ['worker', 'rerun'] }] } });
            assert.equal(commits()[1]?.[0]?.['delete'], `${DATABASE}/documents/connector/lease`);
            assert.deepEqual(replay.unused(), {});
        });
    });

    it('keeps the work for the next tick when ComplyTrain cannot be reached, and frees the lease', async () => {
        await withStandIn([], async standIn => {
            // Arrange
            standIn.failWorkList(10);
            const context = runContext();
            replay
                .reply('GetDocument', firestore.missing(), firestore.lease(context.holder, new Date(context.endsAt)))
                .reply('Commit', firestore.committed(), firestore.committed())
                .reply('AccessSecretVersion', secretValue(enrolled()));

            // Act / Assert
            await assert.rejects(runWorker('tick', context, workerDeps(replay, standIn.url)));
            assert.equal(commits()[1]?.[0]?.['delete'], `${DATABASE}/documents/connector/lease`);
            assert.deepEqual(replay.unused(), {});
        });
    });

    it('logs it when the installed trigger mode differs from the enrolled one, and keeps polling', async () => {
        await withStandIn([], async standIn => {
            // Arrange
            const context = runContext();
            replay
                .reply('GetDocument', firestore.missing(), firestore.lease(context.holder, new Date(context.endsAt)))
                .reply('Commit', firestore.committed(), firestore.committed())
                .reply('AccessSecretVersion', secretValue(enrolled()));
            const deps = workerDeps(replay, standIn.url, { triggerMode: 'webhook', triggerUrl: 'https://complytrain-receiver-1a2b3c-uc.a.run.app' });

            // Act
            const result = await runWorker('tick', context, deps);

            // Assert
            assert.equal(result.status, 'done');
            const line = deps.logger.lines.find(l => l.level === 'error');
            assert.match(line?.message ?? '', /trigger_mode differs from the mode ComplyTrain registered at enrollment; polling continues/);
            assert.match(line?.message ?? '', /set the module's enrollment_token to it and trigger_mode to the new mode together, then run terraform apply/);
        });
    });

    it('reports that it is not enrolled, without reading anything', async () => {
        await withStandIn([occurrence('GCP-OPEN_FIREWALL', {})], async standIn => {
            // Arrange: the token was refused before.
            const context = runContext();
            const refused = { enrollmentToken: 'ctet_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA', refused: { status: 410, code: 'CONTROL_ENROLLMENT_TOKEN_USED', message: 'Used.', at: '2026-12-17T08:00:00.000Z' } };
            replay
                .reply('GetDocument', firestore.missing(), firestore.lease(context.holder, new Date(context.endsAt)))
                .reply('Commit', firestore.committed(), firestore.committed())
                .reply('AccessSecretVersion', secretValue(JSON.stringify(refused)));

            // Act
            const result = await runWorker('tick', context, workerDeps(replay, standIn.url));

            // Assert
            assert.equal(result.status, 'not_enrolled');
            assert.match(result.status === 'not_enrolled' ? result.message : '', /CONTROL_ENROLLMENT_TOKEN_USED/);
            assert.equal(standIn.workListRequests, 0);
            assert.equal(replay.calls('ListFindings').length, 0);
        });
    });
});
