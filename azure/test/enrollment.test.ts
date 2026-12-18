import { strict as assert } from 'node:assert';
import { describe, it } from 'node:test';
import { PROTOCOL_VERSION, fingerprintSecret } from '@complytrain/control-connector-core';
import { startComplyTrainStandIn, type ComplyTrainStandIn } from '../../core/test/support/complytrain-stand-in.ts';
import { CREDENTIALS_SECRET, TOKEN_SECRET, ensureEnrolled, tokenHash } from '../src/credentials.ts';
import { answerEnrollRequest } from '../src/install-enrollment.ts';
import { enrollmentContext, invocation } from '../src/worker.ts';
import { EXAMPLE_TENANT, ReplayHandler } from './support/replay.ts';
import { messagePut, table, vault } from './support/setup.ts';
import { ENROLLMENT_TOKEN, PRODUCER, SIGNING_SECRET, TENANT_ID, TRIGGER_URL, enrolled, workerDeps } from './support/worker-setup.ts';

const NEW_TOKEN = 'ctet_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB';

async function withStandIn(enrollmentToken: string | undefined, test: (standIn: ComplyTrainStandIn) => Promise<void>): Promise<void> {
    const standIn = await startComplyTrainStandIn({ producerCode: PRODUCER, secret: SIGNING_SECRET, ...(enrollmentToken ? { enrollmentToken } : {}) });
    try {
        await test(standIn);
    } finally {
        await standIn.close();
    }
}

/** What the connector wrote into its credentials secret, parsed. */
function written(handler: ReplayHandler): Array<Record<string, unknown>> {
    return handler.calls('SetSecret').map(r => {
        assert.equal(r.url.pathname, `/secrets/${CREDENTIALS_SECRET}`);
        assert.equal(r.json?.['contentType'], 'application/json');
        return JSON.parse(r.json?.['value'] as string) as Record<string, unknown>;
    });
}

describe('enrollment', () => {
    it('exchanges the install\'s token for the signing secret, and records which token it came from', async () => {
        await withStandIn(ENROLLMENT_TOKEN, async standIn => {
            // Arrange
            const handler = new ReplayHandler()
                .reply('GetSecret', vault.secret(ENROLLMENT_TOKEN), vault.notFound(CREDENTIALS_SECRET))
                .reply('SetSecret', vault.written());
            const deps = workerDeps(handler, standIn.url);

            // Act
            const enrollment = await ensureEnrolled(enrollmentContext(deps));

            // Assert
            assert.equal(enrollment.status, 'enrolled');
            assert.deepEqual(standIn.enrollments, [{
                token: ENROLLMENT_TOKEN,
                cloud: { provider: 'azure', accountId: TENANT_ID },
                connector: { platform: 'azure', version: '1.0.0', protocolVersion: PROTOCOL_VERSION }
            }]);
            const [stored] = written(handler);
            assert.equal(stored?.['producerCode'], PRODUCER);
            assert.equal(stored?.['secret'], SIGNING_SECRET);
            assert.equal(stored?.['secretFingerprint'], fingerprintSecret(SIGNING_SECRET));
            assert.equal(stored?.['triggerMode'], 'poll');
            assert.equal(stored?.['tokenSha256'], tokenHash(ENROLLMENT_TOKEN));
            assert.equal(JSON.stringify(stored).includes(ENROLLMENT_TOKEN), false);
            // Key Vault's challenge came first, as it does for every new client; then the token was read.
            assert.deepEqual(handler.requests.map(r => r.operation), ['KeyVaultChallenge', 'GetSecret', 'GetSecret', 'SetSecret']);
            assert.equal(handler.calls('GetSecret')[0]?.url.pathname, `/secrets/${TOKEN_SECRET}/`);
            assert.equal(handler.calls('GetSecret')[0]?.headers['authorization'], 'Bearer replayed-access-token');
            assert.equal(EXAMPLE_TENANT, TENANT_ID);
            assert.deepEqual(handler.unused(), {});
        });
    });

    it('changes nothing when a redeployment writes the same, spent token again', async () => {
        await withStandIn(ENROLLMENT_TOKEN, async standIn => {
            // Arrange
            const handler = new ReplayHandler().reply('GetSecret', vault.secret(ENROLLMENT_TOKEN), vault.secret(enrolled()));
            const deps = workerDeps(handler, standIn.url);

            // Act
            const enrollment = await ensureEnrolled(enrollmentContext(deps));

            // Assert
            assert.equal(enrollment.status === 'enrolled' && enrollment.enrolledNow, false);
            assert.equal(standIn.enrollments.length, 0);
            assert.equal(handler.calls('SetSecret').length, 0);
        });
    });

    it('enrolls again with a new token, replacing the credentials', async () => {
        await withStandIn(NEW_TOKEN, async standIn => {
            // Arrange
            const handler = new ReplayHandler()
                .reply('GetSecret', vault.secret(NEW_TOKEN), vault.secret(enrolled()))
                .reply('SetSecret', vault.written());
            const deps = workerDeps(handler, standIn.url, { triggerMode: 'webhook', triggerUrl: TRIGGER_URL });

            // Act
            const enrollment = await ensureEnrolled(enrollmentContext(deps));

            // Assert
            assert.equal(enrollment.status === 'enrolled' && enrollment.enrolledNow, true);
            assert.equal(standIn.enrollments[0]?.token, NEW_TOKEN);
            assert.equal(standIn.enrollments[0]?.triggerUrl, TRIGGER_URL);
            const [stored] = written(handler);
            assert.equal(stored?.['tokenSha256'], tokenHash(NEW_TOKEN));
            assert.equal(stored?.['triggerMode'], 'webhook');
            assert.equal(stored?.['triggerUrl'], TRIGGER_URL);
        });
    });

    it('records ComplyTrain\'s refusal, and never presents the refused token again', async () => {
        await withStandIn(undefined, async standIn => {
            // Arrange
            const handler = new ReplayHandler()
                .reply('GetSecret', vault.secret(ENROLLMENT_TOKEN), vault.notFound(CREDENTIALS_SECRET))
                .reply('SetSecret', vault.written());
            const deps = workerDeps(handler, standIn.url);

            // Act
            const first = await ensureEnrolled(enrollmentContext(deps));
            const refusal = written(handler)[0]!;
            handler.reply('GetSecret', vault.secret(ENROLLMENT_TOKEN), vault.secret(JSON.stringify(refusal)));
            const second = await ensureEnrolled(enrollmentContext(deps));

            // Assert
            assert.equal(first.status, 'refused');
            assert.match(first.status === 'refused' ? first.message : '', /^ComplyTrain refused the enrollment token at .+ \(CONTROL_ENROLLMENT_TOKEN_INVALID\): ComplyTrain answered HTTP 401 CONTROL_ENROLLMENT_TOKEN_INVALID: The token is not an enrollment token of this organisation Issue a new enrollment token in ComplyTrain and deploy the template again with it as enrollmentToken\.$/);
            assert.deepEqual(second, first);
            assert.equal(standIn.enrollments.length, 1);
            assert.equal(refusal['tokenSha256'], tokenHash(ENROLLMENT_TOKEN));
            assert.equal(refusal['status'], 401);
            assert.equal(handler.calls('SetSecret').length, 1);
        });
    });

    it('refuses a value that is not an enrollment token without asking ComplyTrain, naming the Terraform variable', async () => {
        await withStandIn(ENROLLMENT_TOKEN, async standIn => {
            // Arrange
            const handler = new ReplayHandler()
                .reply('GetSecret', vault.secret('not-a-token'), vault.notFound(CREDENTIALS_SECRET))
                .reply('SetSecret', vault.written());
            const deps = workerDeps(handler, standIn.url, { installedWith: 'terraform' });

            // Act
            const enrollment = await ensureEnrolled(enrollmentContext(deps));

            // Assert
            assert.equal(enrollment.status, 'refused');
            assert.match(enrollment.status === 'refused' ? enrollment.message : '', /The enrollment_token variable is not an enrollment token .+ set the module's enrollment_token to it, then run terraform apply\.$/);
            assert.equal(standIn.enrollments.length, 0);
            assert.equal(written(handler)[0]?.['code'], 'TOKEN_MALFORMED');
        });
    });

    it('reports a vault without token or credentials', async () => {
        await withStandIn(ENROLLMENT_TOKEN, async standIn => {
            // Arrange
            const handler = new ReplayHandler().reply('GetSecret', vault.notFound(TOKEN_SECRET), vault.notFound(CREDENTIALS_SECRET));
            const deps = workerDeps(handler, standIn.url);

            // Act
            const enrollment = await ensureEnrolled(enrollmentContext(deps));

            // Assert
            assert.equal(enrollment.status, 'missing');
        });
    });

    it('keeps working with its credentials when the token secret is gone', async () => {
        await withStandIn(ENROLLMENT_TOKEN, async standIn => {
            // Arrange
            const handler = new ReplayHandler().reply('GetSecret', vault.notFound(TOKEN_SECRET), vault.secret(enrolled()));
            const deps = workerDeps(handler, standIn.url);

            // Act
            const enrollment = await ensureEnrolled(enrollmentContext(deps));

            // Assert
            assert.equal(enrollment.status, 'enrolled');
        });
    });

    it('warns when ComplyTrain enrolled the connector as another producer than it was installed with', async () => {
        await withStandIn(ENROLLMENT_TOKEN, async standIn => {
            // Arrange
            const handler = new ReplayHandler()
                .reply('GetSecret', vault.secret(ENROLLMENT_TOKEN), vault.notFound(CREDENTIALS_SECRET))
                .reply('SetSecret', vault.written());
            const deps = workerDeps(handler, standIn.url, { producerCode: 'azure-other' });

            // Act
            await ensureEnrolled(enrollmentContext(deps));

            // Assert
            const warning = deps.logger.lines.find(l => l.level === 'warn');
            assert.deepEqual(warning?.fields, { producerCode: PRODUCER, parameter: 'azure-other' });
        });
    });

    it('throws when ComplyTrain cannot be reached, so the next run tries again with the token untouched', async () => {
        // Arrange
        const handler = new ReplayHandler().reply('GetSecret', vault.secret(ENROLLMENT_TOKEN), vault.notFound(CREDENTIALS_SECRET));
        const deps = workerDeps(handler, 'https://127.0.0.1:9');

        // Act / Assert
        await assert.rejects(ensureEnrolled(enrollmentContext(deps)), { name: 'ComplyTrainUnreachableError' });
        assert.equal(handler.calls('SetSecret').length, 0);
    });
});

describe('enrollment at install (the enroll endpoint)', () => {
    const leaseTaken = (handler: ReplayHandler) => handler.reply('GetEntity', table.notFound()).reply('InsertEntity', table.inserted());

    it('enrolls under the worker lease and answers what the install outputs', async () => {
        await withStandIn(ENROLLMENT_TOKEN, async standIn => {
            // Arrange
            const handler = leaseTaken(new ReplayHandler())
                .reply('GetSecret', vault.secret(ENROLLMENT_TOKEN), vault.notFound(CREDENTIALS_SECRET))
                .reply('SetSecret', vault.written());
            const execution = invocation('install-1');
            handler.reply('GetEntity', table.entity('connector', 'lease', { holder: 'install-1', expiresAt: Date.now() + 60_000, rerun: false }))
                .reply('DeleteEntity', table.deleted());

            // Act
            const answer = await answerEnrollRequest('POST', execution, workerDeps(handler, standIn.url));

            // Assert
            assert.deepEqual(answer, {
                status: 200,
                jsonBody: { status: 'enrolled', producerCode: PRODUCER, secretFingerprint: fingerprintSecret(SIGNING_SECRET), triggerMode: 'poll' }
            });
            assert.equal(JSON.stringify(answer).includes(SIGNING_SECRET), false);
            assert.deepEqual(handler.unused(), {});
        });
    });

    it('answers 422 with ComplyTrain\'s reason when the token is refused, so the deployment fails with it', async () => {
        await withStandIn(undefined, async standIn => {
            // Arrange
            const handler = leaseTaken(new ReplayHandler())
                .reply('GetSecret', vault.secret(ENROLLMENT_TOKEN), vault.notFound(CREDENTIALS_SECRET))
                .reply('SetSecret', vault.written())
                .reply('GetEntity', table.entity('connector', 'lease', { holder: 'install-2', expiresAt: Date.now() + 60_000, rerun: false }))
                .reply('DeleteEntity', table.deleted());

            // Act
            const answer = await answerEnrollRequest('POST', invocation('install-2'), workerDeps(handler, standIn.url));

            // Assert
            assert.equal(answer.status, 422);
            assert.equal(answer.jsonBody['status'], 'failed');
            assert.match(String(answer.jsonBody['reason']), /CONTROL_ENROLLMENT_TOKEN_INVALID/);
        });
    });

    it('refuses to keep a trigger mode ComplyTrain did not register', async () => {
        await withStandIn(ENROLLMENT_TOKEN, async standIn => {
            // Arrange
            const handler = leaseTaken(new ReplayHandler())
                .reply('GetSecret', vault.secret(ENROLLMENT_TOKEN), vault.secret(enrolled()))
                .reply('GetEntity', table.entity('connector', 'lease', { holder: 'install-3', expiresAt: Date.now() + 60_000, rerun: false }))
                .reply('DeleteEntity', table.deleted());
            const deps = workerDeps(handler, standIn.url, { triggerMode: 'webhook', triggerUrl: TRIGGER_URL });

            // Act
            const answer = await answerEnrollRequest('POST', invocation('install-3'), deps);

            // Assert
            assert.equal(answer.status, 422);
            assert.equal(answer.jsonBody['reason'], 'The connector was enrolled in poll mode, and ComplyTrain records the mode at enrollment. '
                + 'To change triggerMode to webhook, issue a new enrollment token in ComplyTrain and deploy the template again with it as enrollmentToken and the new triggerMode together.');
        });
    });

    it('fails with the address when ComplyTrain cannot be reached', async () => {
        // Arrange
        const handler = leaseTaken(new ReplayHandler())
            .reply('GetSecret', vault.secret(ENROLLMENT_TOKEN), vault.notFound(CREDENTIALS_SECRET))
            .reply('GetEntity', table.entity('connector', 'lease', { holder: 'install-4', expiresAt: Date.now() + 60_000, rerun: false }))
            .reply('DeleteEntity', table.deleted());

        // Act
        const answer = await answerEnrollRequest('POST', invocation('install-4'), workerDeps(handler, 'https://127.0.0.1:9', { apiUrl: 'https://127.0.0.1:9' }));

        // Assert
        assert.equal(answer.status, 422);
        assert.match(String(answer.jsonBody['reason']), /^ComplyTrain could not be reached at https:\/\/127\.0\.0\.1:9: /);
    });

    it('answers 503 while the Function App cannot reach its own vault yet, so the deployment script asks again', async () => {
        // Arrange
        const handler = leaseTaken(new ReplayHandler())
            .reply('GetSecret', { status: 403, body: { error: { code: 'Forbidden', message: 'Caller is not authorized to perform action on resource.' } } })
            .reply('GetEntity', table.entity('connector', 'lease', { holder: 'install-5', expiresAt: Date.now() + 60_000, rerun: false }))
            .reply('DeleteEntity', table.deleted());

        // Act
        const answer = await answerEnrollRequest('POST', invocation('install-5'), workerDeps(handler, 'https://127.0.0.1:9'));

        // Assert
        assert.equal(answer.status, 503);
        assert.equal(answer.jsonBody['status'], 'not_ready');
    });

    it('queues the run a trigger asked for while it enrolled', async () => {
        await withStandIn(ENROLLMENT_TOKEN, async standIn => {
            // Arrange
            const until = Date.now() + 60_000;
            const handler = leaseTaken(new ReplayHandler())
                .reply('GetSecret', vault.secret(ENROLLMENT_TOKEN), vault.secret(enrolled()))
                .reply('GetEntity',
                    table.entity('connector', 'lease', { holder: 'install-6', expiresAt: until, rerun: true }, 'W/"0x1"'),
                    table.entity('connector', 'lease', { holder: 'install-6', expiresAt: until, rerun: false }, 'W/"0x2"'))
                .reply('UpdateEntity', table.updated())
                .reply('DeleteEntity', table.deleted())
                .reply('PutMessage', messagePut());

            // Act
            const answer = await answerEnrollRequest('POST', invocation('install-6'), workerDeps(handler, standIn.url));

            // Assert
            assert.equal(answer.status, 200);
            const message = handler.calls('PutMessage')[0]!;
            assert.match(message.body, /<MessageText>eyJhY3Rpb24iOiJ3YWtlIiwicmVhc29uIjoicmVydW4ifQ==<\/MessageText>/);
            assert.equal(message.url.searchParams.get('visibilitytimeout'), '0');
            assert.deepEqual(handler.unused(), {});
        });
    });

    it('answers 405 to anything but POST', async () => {
        const answer = await answerEnrollRequest('GET', invocation('install-7'), workerDeps(new ReplayHandler(), 'https://127.0.0.1:9'));
        assert.equal(answer.status, 405);
    });
});
