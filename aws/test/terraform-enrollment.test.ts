import { strict as assert } from 'node:assert';
import { describe, it } from 'node:test';
import { fingerprintSecret } from '@complytrain/control-connector-core';
import { startComplyTrainStandIn, type ComplyTrainStandIn } from '../../core/test/support/complytrain-stand-in.ts';
import { EnrollmentFailedError, handleEnrollInvocation, isEnrollInvocation } from '../src/terraform-enrollment.ts';
import { ReplayHandler, restError } from './support/replay.ts';
import { TRIGGER_URL, dynamo, findingsPage, lambdaContext, secretValue, secretWritten } from './support/setup.ts';
import { ENROLLMENT_TOKEN, PRODUCER, SIGNING_SECRET, enrolled, workerDeps } from './support/worker-setup.ts';

async function withStandIn(test: (standIn: ComplyTrainStandIn) => Promise<void>): Promise<void> {
    const standIn = await startComplyTrainStandIn({ producerCode: PRODUCER, secret: SIGNING_SECRET, enrollmentToken: ENROLLMENT_TOKEN });
    try {
        await test(standIn);
    } finally {
        await standIn.close();
    }
}

const tokenOnly = JSON.stringify({ enrollmentToken: ENROLLMENT_TOKEN });
const TERRAFORM = { installedWith: 'terraform' as const };

/** The rejection's reason, after checking it is the clean error Terraform prints. */
async function failure(promise: Promise<unknown>): Promise<string> {
    const error = await promise.then(() => assert.fail('the enrollment step succeeded'), (e: unknown) => e);
    assert.ok(error instanceof EnrollmentFailedError);
    assert.equal(error.name, 'EnrollmentFailed');
    // Lambda reports the stack as the trace; it holds the reason and no code frames.
    assert.equal(error.stack, `EnrollmentFailed: ${error.message}`);
    return error.message;
}

describe('the Terraform module\'s enrollment step', () => {
    it('recognises the module\'s invocation and nothing else', () => {
        assert.equal(isEnrollInvocation({ action: 'enroll' }), true);
        assert.equal(isEnrollInvocation({ action: 'tick' }), false);
        assert.equal(isEnrollInvocation(null), false);
    });

    it('enrolls and answers the producer, the secret\'s fingerprint and the trigger mode', async () => {
        await withStandIn(async standIn => {
            // Arrange
            const handler = new ReplayHandler()
                .reply('PutItem', dynamo.written())
                .reply('GetSecretValue', secretValue(tokenOnly), secretValue(tokenOnly))
                .reply('PutSecretValue', secretWritten())
                .reply('GetFindings', findingsPage([]))
                .reply('DeleteItem', dynamo.deleted());

            // Act
            const answer = await handleEnrollInvocation(lambdaContext(), workerDeps(handler, standIn.url, TERRAFORM));

            // Assert
            assert.deepEqual(answer, { producerCode: PRODUCER, secretFingerprint: fingerprintSecret(SIGNING_SECRET), triggerMode: 'poll' });
            assert.equal(standIn.enrollments.length, 1);
            const written = JSON.parse(String(handler.calls('PutSecretValue')[0]?.json?.['SecretString'])) as Record<string, unknown>;
            assert.equal(written['secret'], SIGNING_SECRET);
            assert.equal(written['enrollmentToken'], undefined);
            assert.equal((handler.calls('GetFindings')[0]?.json as { MaxResults: number }).MaxResults, 1);
            assert.deepEqual(handler.unused(), {});
        });
    });

    it('fails with ComplyTrain\'s reason, naming the module\'s variable, when the token is refused', async () => {
        await withStandIn(async standIn => {
            // Arrange: the token was already used.
            const used = JSON.stringify({ enrollmentToken: 'ctet_DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD' });
            const handler = new ReplayHandler()
                .reply('PutItem', dynamo.written())
                .reply('GetSecretValue', secretValue(used), secretValue(used))
                .reply('PutSecretValue', secretWritten())
                .reply('DeleteItem', dynamo.deleted());
            const deps = workerDeps(handler, standIn.url, TERRAFORM);

            // Act
            const reason = await failure(handleEnrollInvocation(lambdaContext(), deps));

            // Assert
            assert.match(reason, /^ComplyTrain refused the enrollment token .*CONTROL_ENROLLMENT_TOKEN_INVALID.*Issue a new enrollment token in ComplyTrain and set the module's enrollment_token to it, then run terraform apply\.$/);
            assert.doesNotMatch(reason, /stack/);
            assert.ok(deps.logger.lines.some(l => l.level === 'error' && l.fields?.['reason'] === reason));
            assert.deepEqual(handler.unused(), {});
        });
    });

    it('fails when Security Hub cannot be read where the connector is installed', async () => {
        await withStandIn(async standIn => {
            // Arrange
            const handler = new ReplayHandler()
                .reply('PutItem', dynamo.written())
                .reply('GetSecretValue', secretValue(enrolled()))
                .reply('GetFindings', restError(401, 'InvalidAccessException', 'Account 123456789012 is not subscribed to AWS Security Hub'))
                .reply('DeleteItem', dynamo.deleted());

            // Act
            const reason = await failure(handleEnrollInvocation(lambdaContext(), workerDeps(handler, standIn.url, TERRAFORM)));

            // Assert
            assert.match(reason, /Security Hub CSPM cannot be read in us-east-1 \(InvalidAccessException.*delegated administrator account/);
        });
    });

    it('does not check Security Hub when the connector is installed to read only AWS Assurance', async () => {
        await withStandIn(async standIn => {
            // Arrange: no GetFindings reply is queued, so a Security Hub request would fail the test.
            const handler = new ReplayHandler()
                .reply('PutItem', dynamo.written())
                .reply('GetSecretValue', secretValue(enrolled()))
                .reply('DeleteItem', dynamo.deleted());
            const assurance = { environmentArn: 'arn:aws:assurance:eu-west-1:123456789012:environment/a1b2c3d4-5678-90ab-cdef-EXAMPLE11111', project: 'compliance', region: 'eu-west-1' };

            // Act
            const answer = await handleEnrollInvocation(lambdaContext(), workerDeps(handler, standIn.url, { ...TERRAFORM, readSecurityHub: false, assurance }));

            // Assert
            assert.equal(answer.producerCode, PRODUCER);
            assert.equal(handler.calls('GetFindings').length, 0);
            assert.deepEqual(handler.unused(), {});
        });
    });

    it('refuses a trigger_mode change without a new token, and says how to make it', async () => {
        await withStandIn(async standIn => {
            // Arrange: enrolled in poll mode; the module now says webhook.
            const handler = new ReplayHandler()
                .reply('PutItem', dynamo.written())
                .reply('GetSecretValue', secretValue(enrolled()))
                .reply('DeleteItem', dynamo.deleted());
            const deps = workerDeps(handler, standIn.url, { ...TERRAFORM, triggerMode: 'webhook', triggerUrl: TRIGGER_URL });

            // Act
            const reason = await failure(handleEnrollInvocation(lambdaContext(), deps));

            // Assert
            assert.equal(reason, 'The connector was enrolled in poll mode, and ComplyTrain records the mode at enrollment. '
                + 'To change trigger_mode to webhook, issue a new enrollment token in ComplyTrain and set the module\'s enrollment_token to it '
                + 'and trigger_mode to the new mode together, then run terraform apply.');
            assert.equal(standIn.enrollments.length, 0);
            assert.equal(handler.calls('PutSecretValue').length, 0);
        });
    });

    it('enrolls again with a new token, replacing the credentials and moving to the new trigger mode', async () => {
        await withStandIn(async standIn => {
            // Arrange: the module wrote a new token over the poll-mode credentials, with trigger_mode webhook.
            const handler = new ReplayHandler()
                .reply('PutItem', dynamo.written())
                .reply('GetSecretValue', secretValue(tokenOnly), secretValue(tokenOnly))
                .reply('PutSecretValue', secretWritten())
                .reply('GetFindings', findingsPage([]))
                .reply('DeleteItem', dynamo.deleted());
            const deps = workerDeps(handler, standIn.url, { ...TERRAFORM, triggerMode: 'webhook', triggerUrl: TRIGGER_URL });

            // Act
            const answer = await handleEnrollInvocation(lambdaContext(), deps);

            // Assert
            assert.equal(answer.triggerMode, 'webhook');
            assert.equal(standIn.enrollments[0]?.triggerUrl, TRIGGER_URL);
            const written = JSON.parse(String(handler.calls('PutSecretValue')[0]?.json?.['SecretString'])) as Record<string, unknown>;
            assert.equal(written['triggerMode'], 'webhook');
            assert.equal(written['triggerUrl'], TRIGGER_URL);
        });
    });
});

describe('the Terraform module\'s enrollment step with a broken configuration', () => {
    it('fails the invocation with the reason', async () => {
        // Arrange: the worker's environment lacks what the module sets.
        const { worker } = await import('../src/index.ts');

        // Act and assert
        await assert.rejects(worker({ action: 'enroll' }, lambdaContext()), /The environment variable COMPLYTRAIN_API_URL is not set/);
    });
});
