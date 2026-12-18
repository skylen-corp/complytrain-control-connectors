import { strict as assert } from 'node:assert';
import { createHash } from 'node:crypto';
import type { AddressInfo } from 'node:net';
import { after, before, beforeEach, describe, it } from 'node:test';
import { computeSignature, type Logger } from '@complytrain/control-connector-core';
import { CredentialStore } from '../src/credentials.ts';
import { MAX_BODY_BYTES, TriggerReceiver, serveReceiver, type TriggerRequest } from '../src/receiver.ts';
import { ConnectorState } from '../src/state.ts';
import { GoogleReplay, googleError } from './support/replay.ts';
import { DATABASE, SECRET_NAME, TRIGGER_URL, WORKER_JOB, capturingLogger, firestore, jobStarted, replayedClients, secretValue } from './support/setup.ts';
import { SIGNING_SECRET, enrolled } from './support/worker-setup.ts';

const BODY = JSON.stringify({
    event: 'control.check_now', scope: { kind: 'binding' }, bindingIds: ['0b7f6c1e-2f4a-4d55-9d5e-6b0e3c1f9a10'],
    recheckRequestIds: ['5f1d8f0e-8b3c-4c3e-9a51-0e7f1b2c3d4e'], workUrl: '/v1/control-work'
});
const enrolledWebhook = () => enrolled({ triggerMode: 'webhook', triggerUrl: TRIGGER_URL });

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

function receiver(logger: Logger = capturingLogger(), credentialsTtlMs?: number): TriggerReceiver {
    const clients = replayedClients(replay);
    return new TriggerReceiver({
        store: new CredentialStore(clients.secretManager, SECRET_NAME, clients.callOptions),
        state: new ConnectorState(clients.firestore, DATABASE, clients.callOptions),
        clients,
        workerJob: WORKER_JOB,
        logger,
        ...(credentialsTtlMs !== undefined ? { credentialsTtlMs } : {})
    });
}

/** A trigger as ComplyTrain sends it to the receiver's URL. */
function trigger(options: { secret?: string; timestamp?: number; nonce?: string; body?: string; method?: string } = {}): TriggerRequest {
    const timestamp = String(options.timestamp ?? Math.floor(Date.now() / 1000));
    const nonce = options.nonce ?? `nonce-${Math.random().toString(16).slice(2)}`;
    const body = options.body ?? BODY;
    return {
        method: options.method ?? 'POST',
        headers: {
            'content-type': 'application/json',
            'x-ct-event': 'control.check_now',
            'x-ct-timestamp': timestamp,
            'x-ct-nonce': nonce,
            // As ComplyTrain signs once HMAC-SHA-256 is withdrawn from its outbound policy (#5493).
            'x-ct-signatures': `v2=${computeSignature(options.secret ?? SIGNING_SECRET, 'POST', '/', timestamp, nonce, body, 'v2')}`
        },
        body,
        sourceIp: '203.0.113.7'
    };
}

describe('webhook receiver', () => {
    it('accepts a correctly signed trigger, records its nonce and starts the worker', async () => {
        // Arrange
        replay.reply('AccessSecretVersion', secretValue(enrolledWebhook())).reply('Commit', firestore.committed()).reply('RunJob', jobStarted());
        const request = trigger({ nonce: 'nonce-accepted-0001' });

        // Act
        const answer = await receiver().handle(request);

        // Assert
        assert.deepEqual(answer, { status: 202, body: { status: 'accepted' } });
        const write = (replay.calls('Commit')[0]?.json as { writes: Array<{ update: { name: string; fields: { expiresAt: { timestampValue: string } } }; currentDocument: unknown }> }).writes[0];
        const id = createHash('sha256').update('nonce-accepted-0001').digest('hex');
        assert.equal(write?.update.name, `${DATABASE}/documents/nonces/${id}`);
        assert.deepEqual(write?.currentDocument, { exists: false });
        assert.equal(Date.parse(write?.update.fields.expiresAt.timestampValue ?? ''), (Number(request.headers['x-ct-timestamp']) + 360) * 1000);
        assert.deepEqual(replay.calls('RunJob')[0]?.json, { overrides: { containerOverrides: [{ args: ['worker', 'trigger'] }] } });
        assert.equal(replay.calls('RunJob')[0]?.path, `/v2/${WORKER_JOB}:run`);
        assert.deepEqual(replay.unused(), {});
    });

    it('refuses a trigger signed with another secret, without starting the worker', async () => {
        // Arrange
        const logger = capturingLogger();
        replay.reply('AccessSecretVersion', secretValue(enrolledWebhook()));

        // Act
        const answer = await receiver(logger).handle(trigger({ secret: 'b3RoZXItc2VjcmV0' }));

        // Assert
        assert.deepEqual(answer, { status: 401, body: { error: 'SIGNATURE_INVALID' } });
        assert.deepEqual(logger.lines[0]?.fields, { reason: 'SIGNATURE_INVALID', sourceIp: '203.0.113.7' });
        assert.equal(replay.calls('RunJob').length, 0);
    });

    it('refuses a trigger whose timestamp is outside the five-minute window', async () => {
        // Arrange
        replay.reply('AccessSecretVersion', secretValue(enrolledWebhook()));

        // Act
        const answer = await receiver().handle(trigger({ timestamp: Math.floor(Date.now() / 1000) - 301 }));

        // Assert
        assert.equal(answer.status, 401);
        assert.equal(replay.calls('Commit').length, 0);
    });

    it('refuses a replayed trigger', async () => {
        // Arrange
        replay.reply('AccessSecretVersion', secretValue(enrolledWebhook())).reply('Commit', firestore.alreadyExists());

        // Act
        const answer = await receiver().handle(trigger());

        // Assert
        assert.deepEqual(answer, { status: 401, body: { error: 'NONCE_REPLAYED' } });
        assert.equal(replay.calls('RunJob').length, 0);
    });

    it('reads the secret again when a trigger fails against cached credentials, because the connector may have enrolled again', async () => {
        // Arrange: the first trigger caches the old secret; then the connector enrolled again.
        const shared = receiver();
        replay
            .reply('AccessSecretVersion', secretValue(enrolled({ triggerMode: 'webhook', triggerUrl: TRIGGER_URL, secret: 'b2xkLXNlY3JldA' })), secretValue(enrolledWebhook(), 3))
            .reply('Commit', firestore.committed())
            .reply('RunJob', jobStarted());
        assert.equal((await shared.handle(trigger({ secret: 'b2xkLXNlY3JldA' }))).status, 202);
        replay.reply('Commit', firestore.committed()).reply('RunJob', jobStarted());

        // Act
        const answer = await shared.handle(trigger());

        // Assert
        assert.equal(answer.status, 202);
        assert.equal(replay.calls('AccessSecretVersion').length, 2);
        assert.deepEqual(replay.unused(), {});
    });

    it('answers 503 until the connector is enrolled', async () => {
        // Arrange
        replay.reply('AccessSecretVersion', secretValue(JSON.stringify({ enrollmentToken: 'ctet_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' })));

        // Act
        const answer = await receiver().handle(trigger());

        // Assert
        assert.deepEqual(answer, { status: 503, body: { error: 'NOT_ENROLLED' } });
    });

    it('refuses other methods and bodies larger than a trigger', async () => {
        // Act
        const get = await receiver().handle(trigger({ method: 'GET' }));
        const large = await receiver().handle({ ...trigger(), body: 'x'.repeat(MAX_BODY_BYTES + 1) });

        // Assert
        assert.deepEqual(get, { status: 405, body: { error: 'METHOD_NOT_ALLOWED' } });
        assert.deepEqual(large, { status: 413, body: { error: 'BODY_TOO_LARGE' } });
        assert.equal(replay.requests.length, 0);
    });
});

describe('webhook receiver over HTTP', () => {
    async function withServer(test: (url: string, logger: ReturnType<typeof capturingLogger>) => Promise<void>): Promise<void> {
        const logger = capturingLogger();
        const server = await serveReceiver(receiver(logger), 0, logger);
        try {
            await test(`http://127.0.0.1:${(server.address() as AddressInfo).port}`, logger);
        } finally {
            await new Promise<void>(resolve => server.close(() => resolve()));
        }
    }

    it('accepts a signed trigger posted to it', async () => {
        await withServer(async url => {
            // Arrange
            replay.reply('AccessSecretVersion', secretValue(enrolledWebhook())).reply('Commit', firestore.committed()).reply('RunJob', jobStarted());
            const request = trigger();

            // Act
            const response = await fetch(url, { method: 'POST', headers: request.headers as Record<string, string>, body: request.body });

            // Assert
            assert.equal(response.status, 202);
            assert.deepEqual(await response.json(), { status: 'accepted' });
        });
    });

    it('answers 405 to anything but POST and 413 to a body larger than a trigger', async () => {
        await withServer(async url => {
            // Act
            const get = await fetch(url);
            const large = await fetch(url, { method: 'POST', body: 'x'.repeat(MAX_BODY_BYTES + 1) });

            // Assert
            assert.equal(get.status, 405);
            assert.equal(large.status, 413);
            assert.deepEqual(await large.json(), { error: 'BODY_TOO_LARGE' });
            assert.equal(replay.requests.length, 0);
        });
    });

    it('answers 500 and logs it when Google fails', async () => {
        await withServer(async (url, logger) => {
            // Arrange
            replay.reply('AccessSecretVersion', googleError(500, 'INTERNAL', 'Internal error encountered.'));
            const request = trigger();

            // Act
            const response = await fetch(url, { method: 'POST', headers: request.headers as Record<string, string>, body: request.body });

            // Assert
            assert.equal(response.status, 500);
            assert.deepEqual(await response.json(), { error: 'INTERNAL' });
            assert.equal(logger.lines.at(-1)?.message, 'The trigger receiver failed');
        });
    });
});
