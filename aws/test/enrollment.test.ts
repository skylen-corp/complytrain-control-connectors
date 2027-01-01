import { strict as assert } from 'node:assert';
import { describe, it } from 'node:test';
import { fingerprintSecret, PROTOCOL_VERSION } from '@complytrain/control-connector-core';
import { startComplyTrainStandIn, type ComplyTrainStandIn } from '../../core/test/support/complytrain-stand-in.ts';
import { runWorker } from '../src/worker.ts';
import { ReplayHandler } from './support/replay.ts';
import { HOME_ACCOUNT, SECRET_ARN, TRIGGER_URL, dynamo, lambdaContext, secretValue, secretWithoutValue, secretWritten } from './support/setup.ts';
import { ENROLLMENT_TOKEN, PRODUCER, SIGNING_SECRET, workerDeps } from './support/worker-setup.ts';

const tokenOnly = JSON.stringify({ enrollmentToken: ENROLLMENT_TOKEN });

async function withStandIn(enrollmentToken: string, test: (standIn: ComplyTrainStandIn) => Promise<void>): Promise<void> {
    const standIn = await startComplyTrainStandIn({ producerCode: PRODUCER, secret: SIGNING_SECRET, enrollmentToken });
    try {
        await test(standIn);
    } finally {
        await standIn.close();
    }
}

/** The secret values the connector wrote, parsed. */
function written(handler: ReplayHandler): Array<Record<string, unknown>> {
    return handler.calls('PutSecretValue').map(r => {
        const body = r.json as { SecretId: string; SecretString: string };
        assert.equal(body.SecretId, SECRET_ARN);
        return JSON.parse(body.SecretString) as Record<string, unknown>;
    });
}

describe('enrollment', () => {
    it('exchanges the token for the signing secret on the first run and keeps only the credentials', async () => {
        await withStandIn(ENROLLMENT_TOKEN, async standIn => {
            // Arrange
            const handler = new ReplayHandler()
                .reply('PutItem', dynamo.written())
                .reply('GetSecretValue', secretValue(tokenOnly), secretValue(tokenOnly))
                .reply('PutSecretValue', secretWritten())
                .reply('GetItem', dynamo.noItem())
                .reply('DeleteItem', dynamo.deleted());

            // Act
            const result = await runWorker('tick', lambdaContext(), workerDeps(handler, standIn.url));

            // Assert
            assert.equal(result.status, 'done');
            assert.deepEqual(standIn.enrollments, [{
                token: ENROLLMENT_TOKEN,
                cloud: { provider: 'aws', accountId: HOME_ACCOUNT },
                connector: { platform: 'aws', version: '0.10.0', protocolVersion: PROTOCOL_VERSION }
            }]);
            const [stored] = written(handler);
            assert.equal(stored?.['producerCode'], PRODUCER);
            assert.equal(stored?.['secret'], SIGNING_SECRET);
            assert.equal(stored?.['secretFingerprint'], fingerprintSecret(SIGNING_SECRET));
            assert.equal(stored?.['triggerMode'], 'poll');
            assert.equal(stored?.['triggerUrl'], null);
            assert.equal(stored?.['enrollmentToken'], undefined);
            // Then it works with what it received: the work list was fetched, signed with the new secret.
            assert.equal(standIn.workListRequests, 1);
            assert.deepEqual(handler.unused(), {});
        });
    });

    it('registers its Function URL in webhook mode', async () => {
        await withStandIn(ENROLLMENT_TOKEN, async standIn => {
            // Arrange
            const handler = new ReplayHandler()
                .reply('PutItem', dynamo.written())
                .reply('GetSecretValue', secretValue(tokenOnly), secretValue(tokenOnly))
                .reply('PutSecretValue', secretWritten())
                .reply('GetItem', dynamo.noItem())
                .reply('DeleteItem', dynamo.deleted());

            // Act
            await runWorker('tick', lambdaContext(), workerDeps(handler, standIn.url, { triggerMode: 'webhook', triggerUrl: TRIGGER_URL }));

            // Assert
            assert.equal(standIn.enrollments[0]?.triggerUrl, TRIGGER_URL);
            const [stored] = written(handler);
            assert.equal(stored?.['triggerMode'], 'webhook');
            assert.equal(stored?.['triggerUrl'], TRIGGER_URL);
        });
    });

    it('records a refused token next to it and does not present it again', async () => {
        await withStandIn('ctet_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB', async standIn => {
            // Arrange: ComplyTrain does not know this token.
            const handler = new ReplayHandler()
                .reply('PutItem', dynamo.written(), dynamo.written())
                .reply('GetSecretValue', secretValue(tokenOnly), secretValue(tokenOnly))
                .reply('PutSecretValue', secretWritten())
                .reply('DeleteItem', dynamo.deleted(), dynamo.deleted());
            const deps = workerDeps(handler, standIn.url);

            // Act
            const first = await runWorker('tick', lambdaContext(), deps);
            const refusedValue = JSON.stringify(written(handler)[0]);
            handler.reply('GetSecretValue', secretValue(refusedValue));
            const second = await runWorker('tick', lambdaContext(), deps);

            // Assert
            assert.equal(first.status, 'not_enrolled');
            assert.equal(second.status, 'not_enrolled');
            assert.equal(standIn.enrollments.length, 1);
            const stored = JSON.parse(refusedValue) as { enrollmentToken: string; refused: { status: number; code: string } };
            assert.equal(stored.enrollmentToken, ENROLLMENT_TOKEN);
            assert.equal(stored.refused.status, 401);
            assert.equal(stored.refused.code, 'CONTROL_ENROLLMENT_TOKEN_INVALID');
            assert.match(second.status === 'not_enrolled' ? second.message : '', /Issue a new enrollment token in ComplyTrain/);
            assert.equal(standIn.workListRequests, 0);
        });
    });

    it('does not overwrite a new token a stack update wrote while it enrolled', async () => {
        await withStandIn(ENROLLMENT_TOKEN, async standIn => {
            // Arrange: by the time the credentials are written, the secret holds another token.
            const handler = new ReplayHandler()
                .reply('PutItem', dynamo.written())
                .reply('GetSecretValue', secretValue(tokenOnly), secretValue(JSON.stringify({ enrollmentToken: 'ctet_CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC' })))
                .reply('DeleteItem', dynamo.deleted());

            // Act + Assert
            await assert.rejects(runWorker('tick', lambdaContext(), workerDeps(handler, standIn.url)), /changed while it enrolled/);
            assert.equal(handler.calls('PutSecretValue').length, 0);
        });
    });

    it('says what to do when the secret holds neither credentials nor a token', async () => {
        await withStandIn(ENROLLMENT_TOKEN, async standIn => {
            // Arrange
            const handler = new ReplayHandler()
                .reply('PutItem', dynamo.written())
                .reply('GetSecretValue', secretWithoutValue())
                .reply('DeleteItem', dynamo.deleted());

            // Act
            const result = await runWorker('tick', lambdaContext(), workerDeps(handler, standIn.url));

            // Assert
            assert.equal(result.status, 'not_enrolled');
            assert.equal(standIn.enrollments.length, 0);
        });
    });

    it('refuses a malformed token without sending it anywhere', async () => {
        await withStandIn(ENROLLMENT_TOKEN, async standIn => {
            // Arrange
            const handler = new ReplayHandler()
                .reply('PutItem', dynamo.written())
                .reply('GetSecretValue', secretValue(JSON.stringify({ enrollmentToken: 'not-a-token' })), secretValue(JSON.stringify({ enrollmentToken: 'not-a-token' })))
                .reply('PutSecretValue', secretWritten())
                .reply('DeleteItem', dynamo.deleted());

            // Act
            const result = await runWorker('tick', lambdaContext(), workerDeps(handler, standIn.url));

            // Assert
            assert.equal(result.status, 'not_enrolled');
            assert.equal(standIn.enrollments.length, 0);
            assert.equal((written(handler)[0]?.['refused'] as { code: string }).code, 'TOKEN_MALFORMED');
        });
    });
});
