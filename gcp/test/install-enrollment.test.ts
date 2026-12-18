import { strict as assert } from 'node:assert';
import { after, before, beforeEach, describe, it } from 'node:test';
import { fingerprintSecret } from '@complytrain/control-connector-core';
import { startComplyTrainStandIn, type ComplyTrainStandIn } from '../../core/test/support/complytrain-stand-in.ts';
import { runInstallStep } from '../src/install-enrollment.ts';
import { parseInstallScope } from '../src/scope.ts';
import { GoogleReplay, googleError } from './support/replay.ts';
import {
    DATABASE, ORGANIZATION, SECRET_NAME, WORKER_JOB, assetsPage, findingsPage, firestore, heldPermissions, jobStarted, permissionDenied,
    secretValue, secretVersionAdded, shaService
} from './support/setup.ts';
import { ENROLLMENT_TOKEN, INSTALL_KEY, PRODUCER, SIGNING_SECRET, enrolled, runContext, workerDeps } from './support/worker-setup.ts';

const tokenOnly = JSON.stringify({ enrollmentToken: ENROLLMENT_TOKEN });
const BOTH = ['secretmanager.versions.access', 'secretmanager.versions.add'];
const FAST = { permissionRetryMs: 1 };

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

async function withStandIn(test: (standIn: ComplyTrainStandIn) => Promise<void>, enrollmentToken = ENROLLMENT_TOKEN): Promise<void> {
    const standIn = await startComplyTrainStandIn({ producerCode: PRODUCER, secret: SIGNING_SECRET, enrollmentToken });
    try {
        await test(standIn);
    } finally {
        await standIn.close();
    }
}

/** The install record the step wrote: the last commit, as plain strings. */
function recorded(): Record<string, string> {
    const commit = replay.calls('Commit').at(-1)?.json as { writes: Array<{ update: { name: string; fields: Record<string, { stringValue: string }> } }> };
    const update = commit.writes[0]?.update;
    assert.equal(update?.name, `${DATABASE}/documents/connector/install`);
    return Object.fromEntries(Object.entries(update?.fields ?? {}).map(([k, v]) => [k, v.stringValue]));
}

/** The replies of a step that gets as far as enrolling: lease, secret permissions, the organisation readable and searchable. */
function readyToEnroll(context: { holder: string; endsAt: number }) {
    return replay
        .reply('GetDocument', firestore.missing(), firestore.lease(context.holder, new Date(context.endsAt)))
        .reply('Commit', firestore.committed(), firestore.committed(), firestore.committed())
        .reply('TestIamPermissions', heldPermissions(BOTH))
        .reply('ListFindings', findingsPage([]))
        .reply('GetSecurityCenterService', shaService())
        .reply('SearchAllResources', assetsPage([]));
}

describe('the install\'s enrollment step', () => {
    it('enrolls, and records the producer and the secret\'s fingerprint for the Terraform module', async () => {
        await withStandIn(async standIn => {
            // Arrange
            const context = runContext();
            readyToEnroll(context)
                .reply('AccessSecretVersion', secretValue(tokenOnly), secretValue(tokenOnly))
                .reply('AddSecretVersion', secretVersionAdded());

            // Act
            const record = await runInstallStep(context, workerDeps(replay, standIn.url), FAST);

            // Assert
            assert.equal(record.status, 'enrolled');
            const fields = recorded();
            assert.equal(fields['installKey'], INSTALL_KEY);
            assert.equal(fields['status'], 'enrolled');
            assert.equal(fields['reason'], '');
            assert.equal(fields['producerCode'], PRODUCER);
            assert.equal(fields['secretFingerprint'], fingerprintSecret(SIGNING_SECRET));
            assert.equal(fields['triggerMode'], 'poll');
            assert.equal(standIn.enrollments.length, 1);

            // It checked what it needs before it spent the token.
            assert.deepEqual(replay.calls('TestIamPermissions')[0]?.json, { permissions: BOTH });
            assert.equal(replay.calls('TestIamPermissions')[0]?.path, `/v1/${SECRET_NAME}:testIamPermissions`);
            const probe = replay.calls('ListFindings')[0];
            assert.equal(probe?.path, `/v2/organizations/${ORGANIZATION}/sources/-/locations/global/findings`);
            assert.equal(probe?.query['pageSize'], '1');
            assert.equal(replay.calls('GetSecurityCenterService')[0]?.path, `/v1/organizations/${ORGANIZATION}/locations/global/securityCenterServices/security-health-analytics`);
            const search = replay.calls('SearchAllResources')[0];
            assert.equal(search?.path, `/v1/organizations/${ORGANIZATION}:searchAllResources`);
            assert.deepEqual(search?.queryLists['assetTypes'], ['cloudresourcemanager.googleapis.com/Project']);
            assert.equal(search?.query['pageSize'], '1');
            assert.deepEqual(replay.unused(), {});
        });
    });

    it('records ComplyTrain\'s refusal as the reason, so the apply fails with it', async () => {
        await withStandIn(async standIn => {
            // Arrange
            const context = runContext();
            readyToEnroll(context)
                .reply('AccessSecretVersion', secretValue(tokenOnly), secretValue(tokenOnly))
                .reply('AddSecretVersion', secretVersionAdded());

            // Act
            const record = await runInstallStep(context, workerDeps(replay, standIn.url), FAST);

            // Assert
            assert.equal(record.status, 'failed');
            const fields = recorded();
            assert.equal(fields['status'], 'failed');
            assert.match(fields['reason'] ?? '', /^ComplyTrain refused the enrollment token at .* \(CONTROL_ENROLLMENT_TOKEN_INVALID\)/);
            assert.match(fields['reason'] ?? '', /set the module's enrollment_token to it, then run terraform apply\.$/);
            assert.equal(fields['secretFingerprint'], '');
        }, 'ctet_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB');
    });

    it('waits for the apply\'s grants to come into effect before it spends the token', async () => {
        await withStandIn(async standIn => {
            // Arrange: the secret grant arrives one step at a time; the findings grant after one refusal.
            const context = runContext();
            replay
                .reply('GetDocument', permissionDenied(), firestore.missing(), firestore.lease(context.holder, new Date(context.endsAt)))
                .reply('Commit', firestore.committed(), firestore.committed(), firestore.committed())
                .reply('TestIamPermissions', heldPermissions([]), heldPermissions(['secretmanager.versions.access']), heldPermissions(BOTH))
                .reply('ListFindings', permissionDenied(), findingsPage([]))
                .reply('GetSecurityCenterService', permissionDenied(), shaService())
                .reply('SearchAllResources', permissionDenied(), assetsPage([]))
                .reply('AccessSecretVersion', secretValue(tokenOnly), secretValue(tokenOnly))
                .reply('AddSecretVersion', secretVersionAdded());

            // Act
            const record = await runInstallStep(context, workerDeps(replay, standIn.url), FAST);

            // Assert
            assert.equal(record.status, 'enrolled');
            assert.equal(replay.calls('TestIamPermissions').length, 3);
            assert.equal(replay.calls('SearchAllResources').length, 2);
            assert.deepEqual(replay.unused(), {});
        });
    });

    it('fails with the missing role when a grant is not in effect in time, and keeps the token', async () => {
        await withStandIn(async standIn => {
            // Arrange: no time to wait.
            const context = runContext(30_000);
            replay
                .reply('GetDocument', firestore.missing(), firestore.lease(context.holder, new Date(context.endsAt)))
                .reply('Commit', firestore.committed(), firestore.committed(), firestore.committed())
                .reply('TestIamPermissions', heldPermissions(BOTH))
                .reply('ListFindings', permissionDenied());

            // Act
            const record = await runInstallStep(context, workerDeps(replay, standIn.url), FAST);

            // Assert
            assert.match(record.reason ?? '', /^The connector's service account may not read Security Command Center findings in organization 595779152576 \(PERMISSION_DENIED: The caller does not have permission\)\. The Terraform module grants it roles\/securitycenter\.findingsViewer there/);
            assert.equal(standIn.enrollments.length, 0);
            assert.deepEqual(replay.unused(), {});
        });
    });

    it('fails with the missing role when the asset search is not permitted in time, and keeps the token', async () => {
        await withStandIn(async standIn => {
            // Arrange: no time to wait.
            const context = runContext(30_000);
            replay
                .reply('GetDocument', firestore.missing(), firestore.lease(context.holder, new Date(context.endsAt)))
                .reply('Commit', firestore.committed(), firestore.committed(), firestore.committed())
                .reply('TestIamPermissions', heldPermissions(BOTH))
                .reply('ListFindings', findingsPage([]))
                .reply('GetSecurityCenterService', shaService())
                .reply('SearchAllResources', permissionDenied('Cloud Asset API has not been used in project acme-security before or it is disabled.'));

            // Act
            const record = await runInstallStep(context, workerDeps(replay, standIn.url), FAST);

            // Assert
            assert.equal(record.reason, 'The connector\'s service account may not search the Cloud Asset Inventory of organization 595779152576 '
                + '(PERMISSION_DENIED: Cloud Asset API has not been used in project acme-security before or it is disabled.). The Terraform module grants it '
                + 'roles/cloudasset.viewer there and enables the Cloud Asset API in its host project; if both exist, they were not in effect after six minutes: run terraform apply again.');
            assert.equal(standIn.enrollments.length, 0);
            assert.deepEqual(replay.unused(), {});
        });
    });

    it('fails when its secret cannot be used, naming the roles', async () => {
        await withStandIn(async standIn => {
            // Arrange
            const context = runContext(30_000);
            replay
                .reply('GetDocument', firestore.missing(), firestore.lease(context.holder, new Date(context.endsAt)))
                .reply('Commit', firestore.committed(), firestore.committed(), firestore.committed())
                .reply('TestIamPermissions', heldPermissions(['secretmanager.versions.access']));

            // Act
            const record = await runInstallStep(context, workerDeps(replay, standIn.url), FAST);

            // Assert
            assert.equal(record.reason, `The connector's service account cannot use its secret ${SECRET_NAME}: it holds secretmanager.versions.access of `
                + 'secretmanager.versions.access, secretmanager.versions.add. The Terraform module grants roles/secretmanager.secretAccessor and '
                + 'roles/secretmanager.secretVersionAdder on it; run terraform apply again.');
        });
    });

    it('fails when Security Command Center is not activated in a root it reads', async () => {
        await withStandIn(async standIn => {
            // Arrange
            const context = runContext();
            replay
                .reply('GetDocument', firestore.missing(), firestore.lease(context.holder, new Date(context.endsAt)))
                .reply('Commit', firestore.committed(), firestore.committed(), firestore.committed())
                .reply('TestIamPermissions', heldPermissions(BOTH))
                .reply('ListFindings', findingsPage([]), googleError(400, 'FAILED_PRECONDITION', 'Security Command Center is not activated for this project.'));
            const deps = workerDeps(replay, standIn.url, { installScope: parseInstallScope({ folderIds: '111', projectIds: 'acme-prod' }) });
            replay.reply('GetSecurityCenterService', shaService()).reply('SearchAllResources', assetsPage([]));

            // Act
            const record = await runInstallStep(context, deps, FAST);

            // Assert
            assert.equal(record.reason, 'Security Command Center cannot be read in project acme-prod: activate it there, or check the install\'s '
                + 'organization_id, folder_ids and project_ids (FAILED_PRECONDITION: Security Command Center is not activated for this project.).');
        });
    });

    it('fails when the apply changes the trigger mode without a new token', async () => {
        await withStandIn(async standIn => {
            // Arrange
            const context = runContext();
            readyToEnroll(context).reply('AccessSecretVersion', secretValue(enrolled()));
            const deps = workerDeps(replay, standIn.url, { triggerMode: 'webhook', triggerUrl: 'https://complytrain-receiver-1a2b3c-uc.a.run.app' });

            // Act
            const record = await runInstallStep(context, deps, FAST);

            // Assert
            assert.equal(record.reason, 'The connector was enrolled in poll mode, and ComplyTrain records the mode at enrollment. To change trigger_mode '
                + 'to webhook, issue a new enrollment token in ComplyTrain and set the module\'s enrollment_token to it and trigger_mode to the new mode together, then run terraform apply.');
        });
    });

    it('fails when ComplyTrain cannot be reached, naming the address', async () => {
        // Arrange: nothing listens at the API address.
        const context = runContext();
        readyToEnroll(context).reply('AccessSecretVersion', secretValue(tokenOnly));
        const deps = workerDeps(replay, 'http://127.0.0.1:9');

        // Act
        const record = await runInstallStep(context, deps, FAST);

        // Assert
        assert.match(record.reason ?? '', /^ComplyTrain could not be reached at https:\/\/acme\.api\.complytrain\.net: /);
    });

    it('fails when another run keeps the lease', async () => {
        await withStandIn(async standIn => {
            // Arrange: no time left to wait for it.
            const context = runContext(30_000);
            replay
                .reply('GetDocument', firestore.lease('complytrain-worker-1a2b3c-other/0', new Date(Date.now() + 600_000)))
                .reply('Commit', firestore.committed());

            // Act
            const record = await runInstallStep(context, workerDeps(replay, standIn.url), FAST);

            // Assert
            assert.equal(record.reason, 'Another run of the connector kept its lease for two minutes; run terraform apply again.');
            assert.equal(standIn.enrollments.length, 0);
        });
    });

    it('starts the run a trigger asked for while it enrolled', async () => {
        await withStandIn(async standIn => {
            // Arrange: the release finds a rerun request.
            const context = runContext();
            const asked = firestore.lease(context.holder, new Date(context.endsAt), true);
            replay
                .reply('GetDocument', firestore.missing(), asked, asked)
                // Take the lease, take the rerun request, give the lease up, record.
                .reply('Commit', firestore.committed(), firestore.committed(), firestore.committed(), firestore.committed())
                .reply('TestIamPermissions', heldPermissions(BOTH))
                .reply('ListFindings', findingsPage([]))
                .reply('GetSecurityCenterService', shaService())
                .reply('SearchAllResources', assetsPage([]))
                .reply('AccessSecretVersion', secretValue(enrolled()))
                .reply('RunJob', jobStarted());

            // Act
            const record = await runInstallStep(context, workerDeps(replay, standIn.url), FAST);

            // Assert
            assert.equal(record.status, 'enrolled');
            assert.equal(replay.calls('RunJob')[0]?.path, `/v2/${WORKER_JOB}:run`);
            assert.deepEqual(replay.calls('RunJob')[0]?.json, { overrides: { containerOverrides: [{ args: ['worker', 'rerun'] }] } });
            assert.deepEqual(replay.unused(), {});
        });
    });

    it('throws when it cannot record its outcome, so the execution fails', async () => {
        await withStandIn(async standIn => {
            // Arrange: the lease is taken and given back; the record's commit is refused.
            const context = runContext();
            replay
                .reply('GetDocument', firestore.missing(), firestore.lease(context.holder, new Date(context.endsAt)))
                .reply('Commit', firestore.committed(), firestore.committed(), googleError(403, 'PERMISSION_DENIED', 'Missing or insufficient permissions.'))
                .reply('TestIamPermissions', heldPermissions(BOTH))
                .reply('ListFindings', findingsPage([]))
                .reply('GetSecurityCenterService', shaService())
                .reply('SearchAllResources', assetsPage([]))
                .reply('AccessSecretVersion', secretValue(enrolled()));
            const deps = workerDeps(replay, standIn.url);

            // Act / Assert
            await assert.rejects(runInstallStep(context, deps, FAST), /Missing or insufficient permissions/);
        });
    });
});
