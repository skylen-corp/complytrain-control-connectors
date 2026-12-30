import { strict as assert } from 'node:assert';
import { describe, it } from 'node:test';
import { retryDelayMs } from '@complytrain/control-connector-core';
import { CoreRetryStrategy } from '../src/aws-retry.ts';
import { ConfigurationError, functionIdentity, receiverEnvironment, workerEnvironment } from '../src/environment.ts';
import { atExpression } from '../src/wake-up.ts';

const WORKER_ENV = {
    AWS_REGION: 'eu-central-1',
    COMPLYTRAIN_API_URL: 'https://acme.api.complytrain.net',
    COMPLYTRAIN_PRODUCER_CODE: 'aws-prod',
    TRIGGER_MODE: 'poll',
    TRIGGER_URL: '',
    SCOPE_ORGANIZATIONAL_UNIT_IDS: '',
    SCOPE_ACCOUNT_IDS: '123456789012',
    SCOPE_REGIONS: 'eu-central-1,eu-west-1',
    SECRET_ARN: 'arn:aws:secretsmanager:eu-central-1:123456789012:secret:ComplyTrainConnectorSecret-a1b2c3',
    STATE_TABLE: 'ComplyTrainControlConnector-StateTable-EXAMPLE',
    SCHEDULE_GROUP: 'ComplyTrainControlConnector-ScheduleGroup-EXAMPLE',
    SCHEDULER_ROLE_ARN: 'arn:aws:iam::123456789012:role/ComplyTrainControlConnector-SchedulerRole-EXAMPLE',
    RECHECK_WAIT_SECONDS: '600',
    INSTALLED_WITH: 'cloudformation',
    SECURITY_HUB: 'read'
};

describe('function configuration', () => {
    it('reads the worker\'s environment as the template sets it', () => {
        const env = workerEnvironment(WORKER_ENV);
        assert.equal(env.apiUrl, 'https://acme.api.complytrain.net');
        assert.equal(env.triggerMode, 'poll');
        assert.equal(env.triggerUrl, null);
        assert.deepEqual(env.stackScope, { organizationalUnitIds: [], accountIds: ['123456789012'], regions: ['eu-central-1', 'eu-west-1'] });
        assert.equal(env.recheckWaitSeconds, 600);
        assert.equal(env.installedWith, 'cloudformation');
        assert.equal(workerEnvironment({ ...WORKER_ENV, INSTALLED_WITH: 'terraform' }).installedWith, 'terraform');
    });

    it('needs the Function URL in webhook mode', () => {
        assert.throws(() => workerEnvironment({ ...WORKER_ENV, TRIGGER_MODE: 'webhook' }), ConfigurationError);
        const env = workerEnvironment({ ...WORKER_ENV, TRIGGER_MODE: 'webhook', TRIGGER_URL: 'https://abcdefg.lambda-url.eu-central-1.on.aws/' });
        assert.equal(env.triggerUrl, 'https://abcdefg.lambda-url.eu-central-1.on.aws/');
    });

    it('refuses an API address that is not an https origin, and other broken values', () => {
        for (const apiUrl of ['http://acme.api.complytrain.net', 'https://acme.api.complytrain.net/v1', 'not a url']) {
            assert.throws(() => workerEnvironment({ ...WORKER_ENV, COMPLYTRAIN_API_URL: apiUrl }), ConfigurationError, apiUrl);
        }
        assert.throws(() => workerEnvironment({ ...WORKER_ENV, TRIGGER_MODE: 'push' }), ConfigurationError);
        assert.throws(() => workerEnvironment({ ...WORKER_ENV, RECHECK_WAIT_SECONDS: '30' }), ConfigurationError);
        assert.throws(() => workerEnvironment({ ...WORKER_ENV, SCOPE_ACCOUNT_IDS: 'prod' }), ConfigurationError);
        assert.throws(() => workerEnvironment({ ...WORKER_ENV, SECRET_ARN: '' }), /SECRET_ARN is not set/);
        assert.throws(() => workerEnvironment({ ...WORKER_ENV, INSTALLED_WITH: 'pulumi' }), /INSTALLED_WITH must be cloudformation or terraform, got "pulumi"/);
        assert.throws(() => workerEnvironment({ ...WORKER_ENV, INSTALLED_WITH: undefined }), /INSTALLED_WITH is not set/);
        assert.throws(() => receiverEnvironment({ AWS_REGION: 'eu-central-1' }), ConfigurationError);
    });

    it('reads no AWS Assurance environment when the install names none, as the template\'s empty defaults pass it', () => {
        assert.equal(workerEnvironment(WORKER_ENV).assurance, null);
        assert.equal(workerEnvironment({ ...WORKER_ENV, ASSURANCE_ENVIRONMENT_ARN: '', ASSURANCE_PROJECT: '' }).assurance, null);
    });

    it('reads the AWS Assurance environment and project, and the region Assurance serves it from out of the environment\'s ARN', () => {
        const env = workerEnvironment({
            ...WORKER_ENV,
            ASSURANCE_ENVIRONMENT_ARN: 'arn:aws:assurance:eu-west-1:123456789012:environment/a1b2c3d4-5678-90ab-cdef-EXAMPLE11111',
            ASSURANCE_PROJECT: 'compliance'
        });
        assert.deepEqual(env.assurance, {
            environmentArn: 'arn:aws:assurance:eu-west-1:123456789012:environment/a1b2c3d4-5678-90ab-cdef-EXAMPLE11111',
            project: 'compliance',
            region: 'eu-west-1'
        });
    });

    it('refuses an Assurance environment without its project, a project without its environment, and an ARN that is not an Assurance environment', () => {
        const arn = 'arn:aws:assurance:eu-west-1:123456789012:environment/a1b2c3d4-5678-90ab-cdef-EXAMPLE11111';
        assert.throws(() => workerEnvironment({ ...WORKER_ENV, ASSURANCE_ENVIRONMENT_ARN: arn }), /AssuranceEnvironmentArn and AssuranceProject are set together or not at all/);
        assert.throws(() => workerEnvironment({ ...WORKER_ENV, ASSURANCE_PROJECT: 'compliance' }), /AssuranceEnvironmentArn and AssuranceProject are set together or not at all/);
        for (const wrong of ['arn:aws:securityhub:eu-west-1:123456789012:hub/default', 'arn:aws:assurance:eu-west-1:123456789012:project/compliance', 'environment/a1b2c3d4']) {
            assert.throws(() => workerEnvironment({ ...WORKER_ENV, ASSURANCE_ENVIRONMENT_ARN: wrong, ASSURANCE_PROJECT: 'compliance' }), /AssuranceEnvironmentArn must be an AWS Assurance environment ARN/, wrong);
        }
    });

    it('reads Security Hub unless installed not to, and then only with an Assurance environment to read instead', () => {
        const assurance = { ASSURANCE_ENVIRONMENT_ARN: 'arn:aws:assurance:eu-west-1:123456789012:environment/a1b2c3d4-5678-90ab-cdef-EXAMPLE11111', ASSURANCE_PROJECT: 'compliance' };
        assert.equal(workerEnvironment(WORKER_ENV).readSecurityHub, true);
        const assuranceOnly = workerEnvironment({ ...WORKER_ENV, ...assurance, SECURITY_HUB: 'off' });
        assert.equal(assuranceOnly.readSecurityHub, false);
        assert.equal(assuranceOnly.assurance?.project, 'compliance');
        assert.throws(() => workerEnvironment({ ...WORKER_ENV, SECURITY_HUB: 'off' }), /SecurityHub is off and no AWS Assurance environment is named: the connector would read nothing/);
        assert.throws(() => workerEnvironment({ ...WORKER_ENV, SECURITY_HUB: 'yes' }), /SECURITY_HUB must be read or off, got "yes"/);
        assert.throws(() => workerEnvironment({ ...WORKER_ENV, SECURITY_HUB: undefined }), /SECURITY_HUB is not set/);
    });

    it('takes the account and an unqualified function ARN from the function\'s own ARN', () => {
        assert.deepEqual(functionIdentity('arn:aws:lambda:eu-central-1:123456789012:function:complytrain-worker-x:$LATEST'), {
            partition: 'aws', accountId: '123456789012', functionArn: 'arn:aws:lambda:eu-central-1:123456789012:function:complytrain-worker-x'
        });
        assert.throws(() => functionIdentity('arn:aws:iam::123456789012:role/x'), ConfigurationError);
    });

    it('schedules a wake-up in whole seconds, never sooner than a minute ahead', () => {
        const now = new Date('2026-12-11T12:00:00.000Z');
        assert.equal(atExpression(new Date('2026-12-11T12:10:00.250Z'), now), 'at(2026-12-11T12:10:01)');
        assert.equal(atExpression(new Date('2026-12-11T11:59:00.000Z'), now), 'at(2026-12-11T12:01:00)');
    });
});

describe('AWS retries with the core\'s back-off', () => {
    const policy = { maxAttempts: 4, baseDelayMs: 500, maxDelayMs: 30_000 };

    it('waits as the core\'s policy says, and at least as long as AWS asks', async () => {
        // Arrange
        const strategy = new CoreRetryStrategy(policy, { random: () => 0.5 });
        const first = await strategy.acquireInitialRetryToken('aws');

        // Act
        const second = await strategy.refreshRetryTokenForRetry(first, { errorType: 'THROTTLING' });
        const third = await strategy.refreshRetryTokenForRetry(second, { errorType: 'TRANSIENT', retryAfterHint: new Date(Date.now() + 10_000) });

        // Assert
        assert.equal(second.getRetryCount(), 1);
        assert.equal(second.getRetryDelay(), retryDelayMs(policy, 1, null, 0.5));
        assert.ok(third.getRetryDelay() >= 9_000);
    });

    it('stops at the policy\'s attempts, on a client error and on an error that is an answer', async () => {
        const strategy = new CoreRetryStrategy(policy, { final: ['LimitExceededException'] });
        let token = await strategy.acquireInitialRetryToken('aws');
        for (let i = 0; i < policy.maxAttempts - 1; i++) token = await strategy.refreshRetryTokenForRetry(token, { errorType: 'SERVER_ERROR' });
        await assert.rejects(strategy.refreshRetryTokenForRetry(token, { errorType: 'SERVER_ERROR' }));
        const fresh = await strategy.acquireInitialRetryToken('aws');
        await assert.rejects(strategy.refreshRetryTokenForRetry(fresh, { errorType: 'CLIENT_ERROR' }));
        await assert.rejects(strategy.refreshRetryTokenForRetry(fresh, { errorType: 'THROTTLING', error: { name: 'LimitExceededException' } }));
    });
});
