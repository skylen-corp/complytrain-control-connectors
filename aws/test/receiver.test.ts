import { strict as assert } from 'node:assert';
import { describe, it } from 'node:test';
import { computeSignature, type Logger } from '@complytrain/control-connector-core';
import { CredentialStore } from '../src/credentials.ts';
import { TriggerReceiver, type FunctionUrlEvent } from '../src/receiver.ts';
import { ConnectorState } from '../src/state.ts';
import { ReplayHandler, fixture } from './support/replay.ts';
import { SECRET_ARN, TRIGGER_URL, WORKER_ARN, capturingLogger, dynamo, replayedClients, secretValue } from './support/setup.ts';
import { SIGNING_SECRET, enrolled } from './support/worker-setup.ts';

const TABLE = 'ComplyTrainControlConnector-StateTable-EXAMPLE';
const BODY = JSON.stringify({
    event: 'control.check_now', scope: { kind: 'binding' }, bindingIds: ['0b7f6c1e-2f4a-4d55-9d5e-6b0e3c1f9a10'],
    recheckRequestIds: ['5f1d8f0e-8b3c-4c3e-9a51-0e7f1b2c3d4e'], workUrl: '/v1/control-work'
});
const enrolledWebhook = () => enrolled({ triggerMode: 'webhook', triggerUrl: TRIGGER_URL });

function receiver(handler: ReplayHandler, logger: Logger = capturingLogger()): TriggerReceiver {
    const clients = replayedClients(handler);
    return new TriggerReceiver({
        store: new CredentialStore(clients.secretsManager, SECRET_ARN),
        state: new ConnectorState(clients.dynamoDb, TABLE),
        lambda: clients.lambda,
        workerFunctionArn: WORKER_ARN,
        logger
    });
}

/** A trigger as ComplyTrain sends it, arriving as a Function URL event (AWS's documented payload, its headers and body replaced). */
function trigger(options: { secret?: string; timestamp?: number; nonce?: string; body?: string; base64?: boolean; method?: string } = {}): FunctionUrlEvent {
    const timestamp = String(options.timestamp ?? Math.floor(Date.now() / 1000));
    const nonce = options.nonce ?? `nonce-${Math.random().toString(16).slice(2)}`;
    const body = options.body ?? BODY;
    const documented = fixture('aws-docs/lambda-function-url-event.json') as FunctionUrlEvent & { requestContext: { http: Record<string, string> } };
    return {
        ...documented,
        headers: {
            'content-type': 'application/json',
            'x-ct-event': 'control.check_now',
            'x-ct-timestamp': timestamp,
            'x-ct-nonce': nonce,
            // As ComplyTrain signs once HMAC-SHA-256 is withdrawn from its outbound policy (#5493).
            'x-ct-signatures': `v2=${computeSignature(options.secret ?? SIGNING_SECRET, 'POST', '/', timestamp, nonce, body, 'v2')}`
        },
        body: options.base64 ? Buffer.from(body).toString('base64') : body,
        isBase64Encoded: options.base64 ?? false,
        // The documented path (/my/path) stays: ComplyTrain signs the registered URL's path, whatever path arrives.
        requestContext: { ...documented.requestContext, http: { ...documented.requestContext.http, method: options.method ?? 'POST' } }
    };
}

describe('webhook receiver', () => {
    it('accepts a correctly signed trigger, records its nonce and starts the worker', async () => {
        // Arrange
        const handler = new ReplayHandler()
            .reply('GetSecretValue', secretValue(enrolledWebhook()))
            .reply('PutItem', dynamo.written())
            .reply('Invoke', { status: 202 });
        const event = trigger({ nonce: 'nonce-accepted-0001' });

        // Act
        const result = await receiver(handler).handle(event);

        // Assert
        assert.equal(result.statusCode, 202);
        const nonce = handler.calls('PutItem')[0]?.json as { TableName: string; Item: { pk: { S: string }; expiresAt: { N: string } }; ConditionExpression: string };
        assert.equal(nonce.TableName, TABLE);
        assert.equal(nonce.Item.pk.S, 'nonce#nonce-accepted-0001');
        assert.equal(nonce.ConditionExpression, 'attribute_not_exists(pk)');
        assert.equal(Number(nonce.Item.expiresAt.N), Number(event.headers?.['x-ct-timestamp']) + 360);
        const invoke = handler.calls('Invoke')[0];
        assert.equal(invoke?.path, `/2015-03-31/functions/${encodeURIComponent(WORKER_ARN)}/invocations`);
        assert.equal(invoke?.headers['x-amz-invocation-type'], 'Event');
        assert.equal(invoke?.body, '{"action":"trigger"}');
        assert.deepEqual(handler.unused(), {});
    });

    it('accepts a base64-encoded body', async () => {
        const handler = new ReplayHandler()
            .reply('GetSecretValue', secretValue(enrolledWebhook()))
            .reply('PutItem', dynamo.written())
            .reply('Invoke', { status: 202 });
        assert.equal((await receiver(handler).handle(trigger({ base64: true }))).statusCode, 202);
    });

    it('refuses a trigger signed with another secret, and starts nothing', async () => {
        // Arrange
        const handler = new ReplayHandler().reply('GetSecretValue', secretValue(enrolledWebhook()));
        const logger = capturingLogger();

        // Act
        const result = await receiver(handler, logger).handle(trigger({ secret: 'someone-elses-secret' }));

        // Assert
        assert.equal(result.statusCode, 401);
        assert.deepEqual(JSON.parse(result.body), { error: 'SIGNATURE_INVALID' });
        assert.equal(handler.calls('PutItem').length, 0);
        assert.equal(handler.calls('Invoke').length, 0);
        assert.ok(logger.lines.some(l => l.level === 'warn' && l.message === 'Refused a trigger'));
    });

    it('refuses a body changed after signing', async () => {
        const handler = new ReplayHandler().reply('GetSecretValue', secretValue(enrolledWebhook()));
        const event = trigger();
        const result = await receiver(handler).handle({ ...event, body: (event.body ?? '').replace('binding', 'account') });
        assert.deepEqual([result.statusCode, JSON.parse(result.body)], [401, { error: 'SIGNATURE_INVALID' }]);
    });

    it('refuses a trigger whose timestamp is older than five minutes', async () => {
        // Arrange
        const handler = new ReplayHandler().reply('GetSecretValue', secretValue(enrolledWebhook()));

        // Act
        const result = await receiver(handler).handle(trigger({ timestamp: Math.floor(Date.now() / 1000) - 301 }));

        // Assert
        assert.deepEqual([result.statusCode, JSON.parse(result.body)], [401, { error: 'TIMESTAMP_OUT_OF_WINDOW' }]);
        assert.equal(handler.calls('PutItem').length, 0);
        assert.equal(handler.calls('Invoke').length, 0);
    });

    it('refuses a trigger whose nonce was used before', async () => {
        // Arrange: the same signed trigger twice; the table already holds its nonce the second time.
        const handler = new ReplayHandler()
            .reply('GetSecretValue', secretValue(enrolledWebhook()))
            .reply('PutItem', dynamo.written(), dynamo.conditionFailed())
            .reply('Invoke', { status: 202 });
        const target = receiver(handler);
        const event = trigger({ nonce: 'nonce-replayed-0001' });

        // Act
        const first = await target.handle(event);
        const replay = await target.handle(event);

        // Assert
        assert.equal(first.statusCode, 202);
        assert.deepEqual([replay.statusCode, JSON.parse(replay.body)], [401, { error: 'NONCE_REPLAYED' }]);
        assert.equal(handler.calls('Invoke').length, 1);
    });

    it('reads the secret again when a trigger is signed with a newer one than it cached', async () => {
        // Arrange: the connector re-enrolled; the receiver still holds the old secret.
        const handler = new ReplayHandler()
            .reply('GetSecretValue', secretValue(enrolledWebhook()), secretValue(enrolled({ triggerMode: 'webhook', triggerUrl: TRIGGER_URL, secret: 'the-new-secret' })))
            .reply('PutItem', dynamo.written(), dynamo.written())
            .reply('Invoke', { status: 202 }, { status: 202 });
        const target = receiver(handler);

        // Act
        const before = await target.handle(trigger());
        const after = await target.handle(trigger({ secret: 'the-new-secret' }));

        // Assert
        assert.equal(before.statusCode, 202);
        assert.equal(after.statusCode, 202);
        assert.equal(handler.calls('GetSecretValue').length, 2);
    });

    it('answers 503 before enrollment, and refuses other methods and oversized bodies', async () => {
        const notEnrolled = new ReplayHandler().reply('GetSecretValue', secretValue(JSON.stringify({ enrollmentToken: 'ctet_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' })));
        assert.equal((await receiver(notEnrolled).handle(trigger())).statusCode, 503);
        assert.equal((await receiver(new ReplayHandler()).handle(trigger({ method: 'GET' }))).statusCode, 405);
        assert.equal((await receiver(new ReplayHandler()).handle(trigger({ body: 'x'.repeat(65 * 1024) }))).statusCode, 413);
    });
});
