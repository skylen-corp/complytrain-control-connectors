import { strict as assert } from 'node:assert';
import { createServer, type IncomingHttpHeaders } from 'node:http';
import type { AddressInfo } from 'node:net';
import { describe, it } from 'node:test';
import { fingerprintSecret } from '@complytrain/control-connector-core';
import { startComplyTrainStandIn, type ComplyTrainStandIn } from '../../core/test/support/complytrain-stand-in.ts';
import { handleCustomResource, isCustomResourceEvent, type CustomResourceEvent } from '../src/custom-resource.ts';
import { ReplayHandler, fixture, restError } from './support/replay.ts';
import { dynamo, findingsPage, lambdaContext, secretValue, secretWritten } from './support/setup.ts';
import { ENROLLMENT_TOKEN, PRODUCER, SIGNING_SECRET, enrolled, workerDeps } from './support/worker-setup.ts';

interface Received {
    method: string;
    path: string;
    headers: IncomingHttpHeaders;
    body: Record<string, unknown>;
}

/** Plays CloudFormation's pre-signed response URL, recording what the connector PUTs to it. */
async function withResponseUrl(test: (url: string, received: Received[]) => Promise<void>): Promise<void> {
    const received: Received[] = [];
    const server = createServer((req, res) => {
        const chunks: Buffer[] = [];
        req.on('data', (c: Buffer) => chunks.push(c));
        req.on('end', () => {
            received.push({ method: req.method ?? '', path: req.url ?? '', headers: req.headers, body: JSON.parse(Buffer.concat(chunks).toString('utf8')) });
            res.writeHead(200);
            res.end();
        });
    });
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
    try {
        await test(`http://127.0.0.1:${(server.address() as AddressInfo).port}/cloudformation-response?X-Amz-Signature=example`, received);
    } finally {
        await new Promise<void>(resolve => server.close(() => resolve()));
    }
}

async function withStandIn(test: (standIn: ComplyTrainStandIn) => Promise<void>): Promise<void> {
    const standIn = await startComplyTrainStandIn({ producerCode: PRODUCER, secret: SIGNING_SECRET, enrollmentToken: ENROLLMENT_TOKEN });
    try {
        await test(standIn);
    } finally {
        await standIn.close();
    }
}

/** AWS's documented Create (or Delete) request, pointed at the test's response URL. */
function request(kind: 'create' | 'delete', responseUrl: string): CustomResourceEvent {
    const documented = fixture(`aws-docs/cloudformation-custom-resource-${kind}.json`) as CustomResourceEvent;
    return { ...documented, ResponseURL: responseUrl };
}

const tokenOnly = JSON.stringify({ enrollmentToken: ENROLLMENT_TOKEN });

describe('the stack\'s enrollment step', () => {
    it('recognises CloudFormation\'s requests', () => {
        assert.equal(isCustomResourceEvent(fixture('aws-docs/cloudformation-custom-resource-create.json')), true);
        assert.equal(isCustomResourceEvent({ action: 'tick' }), false);
    });

    it('enrolls on Create and answers SUCCESS with the producer and the secret\'s fingerprint', async () => {
        await withStandIn(async standIn => {
            await withResponseUrl(async (url, received) => {
                // Arrange
                const handler = new ReplayHandler()
                    .reply('PutItem', dynamo.written())
                    .reply('GetSecretValue', secretValue(tokenOnly), secretValue(tokenOnly))
                    .reply('PutSecretValue', secretWritten())
                    .reply('GetFindings', findingsPage([]))
                    .reply('DeleteItem', dynamo.deleted());
                const context = lambdaContext(300_000, 'request-create-1');

                // Act
                await handleCustomResource(request('create', url), context, workerDeps(handler, standIn.url));

                // Assert
                assert.equal(standIn.enrollments.length, 1);
                assert.equal(received.length, 1);
                assert.equal(received[0]?.method, 'PUT');
                assert.equal(received[0]?.headers['content-type'], '');
                assert.deepEqual(received[0]?.body, {
                    Status: 'SUCCESS',
                    Reason: 'See the log stream of request request-create-1',
                    PhysicalResourceId: 'complytrain-enrollment',
                    StackId: 'arn:aws:cloudformation:us-west-2:123456789012:stack/mystack/id',
                    RequestId: 'unique-request-id',
                    LogicalResourceId: 'resource-logical-id',
                    Data: { ProducerCode: PRODUCER, SecretFingerprint: fingerprintSecret(SIGNING_SECRET), TriggerMode: 'poll' }
                });
                assert.equal((handler.calls('GetFindings')[0]?.json as { MaxResults: number }).MaxResults, 1);
                assert.deepEqual(handler.unused(), {});
            });
        });
    });

    it('fails the stack with ComplyTrain\'s reason when the token is refused', async () => {
        await withStandIn(async standIn => {
            await withResponseUrl(async (url, received) => {
                // Arrange: the token was already used.
                const used = JSON.stringify({ enrollmentToken: 'ctet_DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD' });
                const handler = new ReplayHandler()
                    .reply('PutItem', dynamo.written())
                    .reply('GetSecretValue', secretValue(used), secretValue(used))
                    .reply('PutSecretValue', secretWritten())
                    .reply('DeleteItem', dynamo.deleted());

                // Act
                await handleCustomResource(request('create', url), lambdaContext(), workerDeps(handler, standIn.url));

                // Assert
                assert.equal(received[0]?.body['Status'], 'FAILED');
                assert.match(String(received[0]?.body['Reason']), /^ComplyTrain refused the enrollment token .*CONTROL_ENROLLMENT_TOKEN_INVALID.*Issue a new enrollment token in ComplyTrain and update the stack's EnrollmentToken parameter with it\.$/);
                assert.equal(received[0]?.body['Data'], undefined);
            });
        });
    });

    it('fails the stack when Security Hub cannot be read where the connector is installed', async () => {
        await withStandIn(async standIn => {
            await withResponseUrl(async (url, received) => {
                // Arrange
                const handler = new ReplayHandler()
                    .reply('PutItem', dynamo.written())
                    .reply('GetSecretValue', secretValue(enrolled()))
                    .reply('GetFindings', restError(401, 'InvalidAccessException', 'Account 123456789012 is not subscribed to AWS Security Hub'))
                    .reply('DeleteItem', dynamo.deleted());

                // Act
                await handleCustomResource(request('create', url), lambdaContext(), workerDeps(handler, standIn.url));

                // Assert
                assert.equal(received[0]?.body['Status'], 'FAILED');
                assert.match(String(received[0]?.body['Reason']), /Security Hub CSPM cannot be read in us-east-1 \(InvalidAccessException.*delegated administrator account/);
            });
        });
    });

    it('fails an update that changes TriggerMode without a new token', async () => {
        await withStandIn(async standIn => {
            await withResponseUrl(async (url, received) => {
                // Arrange: enrolled in poll mode; the stack now says webhook.
                const handler = new ReplayHandler()
                    .reply('PutItem', dynamo.written())
                    .reply('GetSecretValue', secretValue(enrolled()))
                    .reply('DeleteItem', dynamo.deleted());
                const update = { ...request('create', url), RequestType: 'Update' as const, PhysicalResourceId: 'complytrain-enrollment' };

                // Act
                await handleCustomResource(update, lambdaContext(), workerDeps(handler, standIn.url, { triggerMode: 'webhook', triggerUrl: 'https://abcdefg.lambda-url.us-east-1.on.aws/' }));

                // Assert
                assert.equal(received[0]?.body['Status'], 'FAILED');
                assert.match(String(received[0]?.body['Reason']), /enrolled in poll mode.*To change TriggerMode to webhook, issue a new enrollment token in ComplyTrain and update the stack with it and the new mode together\./);
                assert.equal(received[0]?.body['PhysicalResourceId'], 'complytrain-enrollment');
            });
        });
    });

    it('answers Delete with SUCCESS and touches nothing', async () => {
        await withStandIn(async standIn => {
            await withResponseUrl(async (url, received) => {
                // Arrange
                const handler = new ReplayHandler();

                // Act
                await handleCustomResource(request('delete', url), lambdaContext(), workerDeps(handler, standIn.url));

                // Assert
                assert.equal(received[0]?.body['Status'], 'SUCCESS');
                assert.equal(received[0]?.body['PhysicalResourceId'], 'provider-defined-physical-id');
                assert.equal(received[0]?.body['Data'], undefined);
                assert.equal(handler.requests.length, 0);
                assert.equal(standIn.enrollments.length, 0);
            });
        });
    });
});

describe('the stack\'s enrollment step with a broken configuration', () => {
    it('answers FAILED with the reason rather than leaving CloudFormation waiting', async () => {
        await withResponseUrl(async (url, received) => {
            // Arrange: the worker's environment lacks what the template sets.
            const { worker } = await import('../src/index.ts');

            // Act
            await worker(request('create', url), lambdaContext());

            // Assert
            assert.equal(received[0]?.body['Status'], 'FAILED');
            assert.match(String(received[0]?.body['Reason']), /is not set/);
        });
    });
});
