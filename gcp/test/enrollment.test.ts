import { strict as assert } from 'node:assert';
import { after, before, beforeEach, describe, it } from 'node:test';
import { ComplyTrainUnreachableError, PROTOCOL_VERSION, fingerprintSecret } from '@complytrain/control-connector-core';
import { startComplyTrainStandIn, type ComplyTrainStandIn } from '../../core/test/support/complytrain-stand-in.ts';
import { ensureEnrolled } from '../src/credentials.ts';
import { credentialStore, enrollmentContext, runWorker } from '../src/worker.ts';
import { GoogleReplay } from './support/replay.ts';
import {
    HOST_PROJECT, ORGANIZATION, SECRET_NAME, TRIGGER_URL, firestore, noSecretVersion, secretValue, secretVersionAdded
} from './support/setup.ts';
import { ENROLLMENT_TOKEN, PRODUCER, SIGNING_SECRET, enrolled, runContext, workerDeps } from './support/worker-setup.ts';
import { googleError } from './support/replay.ts';

const tokenOnly = JSON.stringify({ enrollmentToken: ENROLLMENT_TOKEN });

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

async function withStandIn(enrollmentToken: string, test: (standIn: ComplyTrainStandIn) => Promise<void>): Promise<void> {
    const standIn = await startComplyTrainStandIn({ producerCode: PRODUCER, secret: SIGNING_SECRET, enrollmentToken });
    try {
        await test(standIn);
    } finally {
        await standIn.close();
    }
}

/** The secret versions the connector added, parsed. */
function added(): Array<Record<string, unknown>> {
    return replay.calls('AddSecretVersion').map(r => {
        assert.equal(r.path, `/v1/${SECRET_NAME}:addVersion`);
        const body = r.json as { payload: { data: string } };
        return JSON.parse(Buffer.from(body.payload.data, 'base64').toString('utf8')) as Record<string, unknown>;
    });
}

describe('enrollment', () => {
    it('exchanges the token for the signing secret on the first run, then works with it', async () => {
        await withStandIn(ENROLLMENT_TOKEN, async standIn => {
            // Arrange
            const context = runContext();
            replay
                .reply('GetDocument', firestore.missing(), firestore.lease(context.holder, new Date(context.endsAt)))
                .reply('Commit', firestore.committed(), firestore.committed())
                .reply('AccessSecretVersion', secretValue(tokenOnly), secretValue(tokenOnly))
                .reply('AddSecretVersion', secretVersionAdded());

            // Act
            const result = await runWorker('tick', context, workerDeps(replay, standIn.url));

            // Assert
            assert.equal(result.status, 'done');
            assert.deepEqual(standIn.enrollments, [{
                token: ENROLLMENT_TOKEN,
                cloud: { provider: 'gcp', accountId: ORGANIZATION },
                connector: { platform: 'gcp', version: '1.0.0', protocolVersion: PROTOCOL_VERSION }
            }]);
            const [stored] = added();
            assert.equal(stored?.['producerCode'], PRODUCER);
            assert.equal(stored?.['secret'], SIGNING_SECRET);
            assert.equal(stored?.['secretFingerprint'], fingerprintSecret(SIGNING_SECRET));
            assert.equal(stored?.['triggerMode'], 'poll');
            assert.equal(stored?.['triggerUrl'], null);
            assert.equal(stored?.['enrollmentToken'], undefined);
            // The latest version is read, never a pinned one.
            assert.equal(replay.calls('AccessSecretVersion')[0]?.path, `/v1/${SECRET_NAME}/versions/latest:access`);
            // Then it works with what it received: the work list was fetched, signed with the new secret.
            assert.equal(standIn.workListRequests, 1);
            assert.deepEqual(replay.unused(), {});
        });
    });

    it('registers the receiver\'s URL in webhook mode, and enrolls the host project when no organisation is given', async () => {
        await withStandIn(ENROLLMENT_TOKEN, async standIn => {
            // Arrange
            replay.reply('AccessSecretVersion', secretValue(tokenOnly), secretValue(tokenOnly)).reply('AddSecretVersion', secretVersionAdded());
            const deps = workerDeps(replay, standIn.url, { triggerMode: 'webhook', triggerUrl: TRIGGER_URL, accountId: HOST_PROJECT });

            // Act
            const enrollment = await ensureEnrolled(enrollmentContext(deps));

            // Assert
            assert.equal(enrollment.status, 'enrolled');
            assert.deepEqual(standIn.enrollments[0]?.cloud, { provider: 'gcp', accountId: HOST_PROJECT });
            assert.equal(standIn.enrollments[0]?.triggerUrl, TRIGGER_URL);
            assert.equal(added()[0]?.['triggerMode'], 'webhook');
            assert.equal(added()[0]?.['triggerUrl'], TRIGGER_URL);
        });
    });

    it('keeps ComplyTrain\'s refusal next to the token, and does not present the token again', async () => {
        await withStandIn('ctet_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB', async standIn => {
            // Arrange
            replay.reply('AccessSecretVersion', secretValue(tokenOnly), secretValue(tokenOnly)).reply('AddSecretVersion', secretVersionAdded());
            const deps = workerDeps(replay, standIn.url);

            // Act
            const first = await ensureEnrolled(enrollmentContext(deps));
            replay.reply('AccessSecretVersion', secretValue(JSON.stringify(added()[0]), 2));
            const second = await ensureEnrolled(enrollmentContext(deps));

            // Assert
            assert.equal(first.status, 'refused');
            assert.match(first.status === 'refused' ? first.message : '', /^ComplyTrain refused the enrollment token at .* \(CONTROL_ENROLLMENT_TOKEN_INVALID\): .* Issue a new enrollment token in ComplyTrain and set the module's enrollment_token to it, then run terraform apply\.$/);
            const refusal = added()[0];
            assert.equal(refusal?.['enrollmentToken'], ENROLLMENT_TOKEN);
            assert.equal((refusal?.['refused'] as { code: string }).code, 'CONTROL_ENROLLMENT_TOKEN_INVALID');
            assert.deepEqual(second, first);
            assert.equal(standIn.enrollments.length, 1);
        });
    });

    it('refuses a token that is not one without asking ComplyTrain', async () => {
        await withStandIn(ENROLLMENT_TOKEN, async standIn => {
            // Arrange
            const malformed = JSON.stringify({ enrollmentToken: 'not-a-token' });
            replay.reply('AccessSecretVersion', secretValue(malformed), secretValue(malformed)).reply('AddSecretVersion', secretVersionAdded());

            // Act
            const enrollment = await ensureEnrolled(enrollmentContext(workerDeps(replay, standIn.url)));

            // Assert
            assert.match(enrollment.status === 'refused' ? enrollment.message : '', /\(TOKEN_MALFORMED\): The enrollment_token variable is not an enrollment token/);
            assert.equal(standIn.enrollments.length, 0);
        });
    });

    it('does not overwrite a new token that arrived while it enrolled', async () => {
        await withStandIn(ENROLLMENT_TOKEN, async standIn => {
            // Arrange: by the time it writes, an apply added a newer token version.
            replay.reply('AccessSecretVersion', secretValue(tokenOnly, 1), secretValue(JSON.stringify({ enrollmentToken: 'ctet_CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC' }), 2));

            // Act / Assert
            await assert.rejects(ensureEnrolled(enrollmentContext(workerDeps(replay, standIn.url))), /changed while it enrolled; the next run uses the new one/);
            assert.equal(replay.calls('AddSecretVersion').length, 0);
        });
    });

    it('does not overwrite a newer version that holds the same token', async () => {
        await withStandIn(ENROLLMENT_TOKEN, async standIn => {
            // Arrange: the same token was applied again as a new version.
            replay.reply('AccessSecretVersion', secretValue(tokenOnly, 1), secretValue(tokenOnly, 2));

            // Act / Assert
            await assert.rejects(ensureEnrolled(enrollmentContext(workerDeps(replay, standIn.url))), /changed while it enrolled/);
        });
    });

    it('says so when the secret holds neither credentials nor a token', async () => {
        await withStandIn(ENROLLMENT_TOKEN, async standIn => {
            // Arrange: no version at all, then a latest version that was destroyed.
            replay.reply('AccessSecretVersion', noSecretVersion(), googleError(400, 'FAILED_PRECONDITION', `Secret Version [${SECRET_NAME}/versions/3] is in DESTROYED state.`));
            const deps = workerDeps(replay, standIn.url);

            // Act
            const none = await ensureEnrolled(enrollmentContext(deps));
            const destroyed = await ensureEnrolled(enrollmentContext(deps));

            // Assert
            for (const enrollment of [none, destroyed]) {
                assert.equal(enrollment.status, 'missing');
                assert.match(enrollment.status === 'missing' ? enrollment.message : '', /holds neither credentials nor an enrollment token/);
            }
        });
    });

    it('warns when ComplyTrain enrolls it as another producer than the one installed', async () => {
        await withStandIn(ENROLLMENT_TOKEN, async standIn => {
            // Arrange
            replay.reply('AccessSecretVersion', secretValue(tokenOnly), secretValue(tokenOnly)).reply('AddSecretVersion', secretVersionAdded());
            const deps = workerDeps(replay, standIn.url, { producerCode: 'gcp-other' });

            // Act
            await ensureEnrolled(enrollmentContext(deps));

            // Assert
            assert.deepEqual(deps.logger.lines.find(l => l.level === 'warn')?.fields, { producerCode: PRODUCER, variable: 'gcp-other' });
        });
    });

    it('throws when ComplyTrain cannot be reached, keeping the token for the next run', async () => {
        // Arrange: nothing listens at the API address.
        replay.reply('AccessSecretVersion', secretValue(tokenOnly));
        const deps = workerDeps(replay, 'http://127.0.0.1:9');

        // Act / Assert
        await assert.rejects(ensureEnrolled(enrollmentContext(deps)), ComplyTrainUnreachableError);
        assert.equal(replay.calls('AddSecretVersion').length, 0);
    });

    it('reuses credentials it already has', async () => {
        // Arrange
        replay.reply('AccessSecretVersion', secretValue(enrolled(), 4));
        const store = credentialStore(workerDeps(replay, 'http://127.0.0.1:9'));

        // Act
        const credentials = await store.enrolled();

        // Assert
        assert.equal(credentials?.producerCode, PRODUCER);
        assert.equal(credentials?.secret, SIGNING_SECRET);
    });
});
