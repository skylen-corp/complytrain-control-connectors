import { strict as assert } from 'node:assert';
import { describe, it } from 'node:test';
import { computeSignature, type Logger } from '@complytrain/control-connector-core';
import { CredentialStore } from '../src/credentials.ts';
import { MAX_BODY_BYTES, TriggerReceiver, type TriggerRequest } from '../src/receiver.ts';
import { ConnectorState } from '../src/state.ts';
import { WorkQueue } from '../src/wake-up.ts';
import { ReplayHandler } from './support/replay.ts';
import { capturingLogger, messagePut, replayedClients, table, vault } from './support/setup.ts';
import { SIGNING_SECRET, TRIGGER_URL, enrolled } from './support/worker-setup.ts';

const BODY = JSON.stringify({
    event: 'control.check_now', scope: { kind: 'binding' }, bindingIds: ['0b7f6c1e-2f4a-4d55-9d5e-6b0e3c1f9a10'],
    recheckRequestIds: ['5f1d8f0e-8b3c-4c3e-9a51-0e7f1b2c3d4e'], workUrl: '/v1/control-work'
});
const enrolledWebhook = (secret = SIGNING_SECRET) => enrolled({ triggerMode: 'webhook', triggerUrl: TRIGGER_URL, secret });

function receiver(handler: ReplayHandler, logger: Logger = capturingLogger(), credentialsTtlMs?: number): TriggerReceiver {
    const clients = replayedClients(handler);
    return new TriggerReceiver({
        store: new CredentialStore(clients.secrets),
        state: new ConnectorState(clients.state),
        queue: new WorkQueue(clients.workQueue),
        logger,
        ...(credentialsTtlMs === undefined ? {} : { credentialsTtlMs })
    });
}

/** A trigger as ComplyTrain sends it, signed over the path of the URL registered at enrollment. */
function trigger(options: { secret?: string; timestamp?: number; nonce?: string; body?: string; method?: string } = {}): TriggerRequest {
    const timestamp = String(options.timestamp ?? Math.floor(Date.now() / 1000));
    const nonce = options.nonce ?? `nonce-${Math.random().toString(16).slice(2)}`;
    const body = options.body ?? BODY;
    return {
        method: options.method ?? 'POST',
        headers: {
            'Content-Type': 'application/json',
            'X-CT-Event': 'control.check_now',
            'X-CT-Timestamp': timestamp,
            'X-CT-Nonce': nonce,
            // As ComplyTrain signs once HMAC-SHA-256 is withdrawn from its outbound policy (#5493).
            'X-CT-Signatures': `v2=${computeSignature(options.secret ?? SIGNING_SECRET, 'POST', '/api/trigger', timestamp, nonce, body, 'v2')}`
        },
        body,
        sourceIp: '203.0.113.10'
    };
}

describe('webhook receiver', () => {
    it('accepts a correctly signed trigger, records its nonce and queues work for the worker', async () => {
        // Arrange
        const handler = new ReplayHandler()
            .reply('GetSecret', vault.secret(enrolledWebhook()))
            .reply('InsertEntity', table.inserted())
            .reply('PutMessage', messagePut());
        const request = trigger({ nonce: 'nonce-accepted-0001' });

        // Act
        const result = await receiver(handler).handle(request);

        // Assert
        assert.deepEqual(result, { status: 202, jsonBody: { status: 'accepted' } });
        const nonce = handler.calls('InsertEntity')[0]?.json ?? {};
        assert.equal(nonce['PartitionKey'], 'nonce');
        assert.equal(Date.parse(String(nonce['keepUntil'])), (Number(request.headers['X-CT-Timestamp']) + 360) * 1000);
        const put = handler.calls('PutMessage')[0]!;
        assert.equal(put.url.pathname, '/connector-work/messages');
        assert.equal(put.url.searchParams.get('visibilitytimeout'), '0');
        assert.match(put.body, /<MessageText>eyJhY3Rpb24iOiJ0cmlnZ2VyIn0=<\/MessageText>/);
        assert.equal(Buffer.from('eyJhY3Rpb24iOiJ0cmlnZ2VyIn0=', 'base64').toString(), '{"action":"trigger"}');
        assert.deepEqual(handler.unused(), {});
    });

    it('refuses a trigger signed with another secret, and queues nothing', async () => {
        // Arrange
        const handler = new ReplayHandler().reply('GetSecret', vault.secret(enrolledWebhook()));
        const logger = capturingLogger();

        // Act
        const result = await receiver(handler, logger).handle(trigger({ secret: 'another-secret' }));

        // Assert
        assert.deepEqual(result, { status: 401, jsonBody: { error: 'SIGNATURE_INVALID' } });
        assert.equal(handler.calls('PutMessage').length, 0);
        assert.deepEqual(logger.lines[0]?.fields, { reason: 'SIGNATURE_INVALID', sourceIp: '203.0.113.10' });
    });

    it('refuses a body changed after signing', async () => {
        // Arrange
        const handler = new ReplayHandler().reply('GetSecret', vault.secret(enrolledWebhook()));
        const request = trigger();

        // Act
        const result = await receiver(handler).handle({ ...request, body: BODY.replace('binding', 'pack') });

        // Assert
        assert.equal(result.status, 401);
    });

    it('refuses a trigger whose timestamp is older than five minutes', async () => {
        // Arrange
        const handler = new ReplayHandler().reply('GetSecret', vault.secret(enrolledWebhook()));

        // Act
        const result = await receiver(handler).handle(trigger({ timestamp: Math.floor(Date.now() / 1000) - 301 }));

        // Assert
        assert.deepEqual(result, { status: 401, jsonBody: { error: 'TIMESTAMP_OUT_OF_WINDOW' } });
        assert.equal(handler.calls('InsertEntity').length, 0);
    });

    it('refuses a trigger whose nonce was used before', async () => {
        // Arrange
        const handler = new ReplayHandler()
            .reply('GetSecret', vault.secret(enrolledWebhook()))
            .reply('InsertEntity', table.exists());

        // Act
        const result = await receiver(handler).handle(trigger({ nonce: 'nonce-used-0001' }));

        // Assert
        assert.deepEqual(result, { status: 401, jsonBody: { error: 'NONCE_REPLAYED' } });
        assert.equal(handler.calls('PutMessage').length, 0);
    });

    it('reads the credentials again when a trigger is signed with a newer secret than it cached', async () => {
        // Arrange
        const newer = 'bmV3ZXItc2lnbmluZy1zZWNyZXQtYWZ0ZXItcmUtZW5yb2xsaW5nLWFnYWluLXg';
        const handler = new ReplayHandler()
            .reply('GetSecret', vault.secret(enrolledWebhook()), vault.secret(enrolledWebhook(newer)))
            .reply('InsertEntity', table.inserted(), table.inserted())
            .reply('PutMessage', messagePut(), messagePut());
        const connector = receiver(handler);
        await connector.handle(trigger());

        // Act
        const result = await connector.handle(trigger({ secret: newer }));

        // Assert
        assert.equal(result.status, 202);
        assert.equal(handler.calls('GetSecret').length, 2);
        assert.deepEqual(handler.unused(), {});
    });

    it('reuses the credentials it read within their lifetime', async () => {
        // Arrange
        const handler = new ReplayHandler()
            .reply('GetSecret', vault.secret(enrolledWebhook()))
            .reply('InsertEntity', table.inserted(), table.inserted())
            .reply('PutMessage', messagePut(), messagePut());
        const connector = receiver(handler);

        // Act
        await connector.handle(trigger());
        const second = await connector.handle(trigger());

        // Assert
        assert.equal(second.status, 202);
        assert.equal(handler.calls('GetSecret').length, 1);
    });

    it('answers 503 before enrollment, and refuses other methods and oversized bodies', async () => {
        // Arrange
        const handler = new ReplayHandler().reply('GetSecret', vault.notFound('connector-credentials'));
        const connector = receiver(handler);

        // Act
        const notEnrolled = await connector.handle(trigger());
        const get = await connector.handle(trigger({ method: 'GET' }));
        const oversized = await connector.handle(trigger({ body: 'x'.repeat(MAX_BODY_BYTES + 1) }));

        // Assert
        assert.deepEqual(notEnrolled, { status: 503, jsonBody: { error: 'NOT_ENROLLED' } });
        assert.deepEqual(get, { status: 405, jsonBody: { error: 'METHOD_NOT_ALLOWED' } });
        assert.deepEqual(oversized, { status: 413, jsonBody: { error: 'BODY_TOO_LARGE' } });
        assert.equal(handler.calls('GetSecret').length, 1);
    });
});
