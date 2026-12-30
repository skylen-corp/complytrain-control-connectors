import { strict as assert } from 'node:assert';
import { readFileSync } from 'node:fs';
import { describe, it } from 'node:test';
import type { CheckScope } from '@complytrain/control-connector-core';
import { AccountResolver, parseStackScope, type StackScope } from '../src/scope.ts';
import { SecurityHubEngine, configRulesOf, resourceIdentity } from '../src/security-hub-engine.ts';
import { ReplayHandler, fixture, jsonError, restError } from './support/replay.ts';
import { FAST_RETRY, HOME_ACCOUNT, capturingLogger, finding, findingsPage, replayedClients } from './support/setup.ts';

const ALL: StackScope = parseStackScope({});

function engine(handler: ReplayHandler, stackScope: StackScope = ALL, retry = FAST_RETRY, notRead?: string) {
    const clients = replayedClients(handler, retry);
    const logger = capturingLogger();
    return {
        logger,
        engine: new SecurityHubEngine({
            clients, homeAccountId: HOME_ACCOUNT, stackScope, resolver: new AccountResolver(clients.organizations),
            recheckWaitMs: 600_000, logger, ...(notRead === undefined ? {} : { notRead })
        })
    };
}

function scope(dimensions: Record<string, string> = {}): CheckScope {
    return { targetCode: 'aws-org', targetKind: 'aws', dimensions };
}

/** The filters the connector sent with each GetFindings request. */
function filtersSent(handler: ReplayHandler): Array<Record<string, Array<{ Comparison: string; Value: string }>>> {
    return handler.calls('GetFindings').map(r => (r.json as { Filters: Record<string, Array<{ Comparison: string; Value: string }>> }).Filters);
}

/** The documented NOT_AVAILABLE `Compliance` attribute, placed on a documented finding of the same control family. */
function notAvailableFinding(): Record<string, unknown> {
    const fragment = JSON.parse(`{${readFileSync(new URL('./fixtures/aws-docs/01-securityhub-asff-compliance-fragment-not-available.txt', import.meta.url), 'utf8')}}`) as { Compliance: Record<string, unknown> };
    return { ...finding('01-securityhub-control-failed-cis-v5-ec2-7.json'), Compliance: fragment.Compliance };
}

describe('Security Hub engine: reading a control', () => {
    it('supports Security Hub control ids and nothing else', () => {
        const { engine: e } = engine(new ReplayHandler());
        for (const id of ['S3.1', 'CloudTrail.2', 'EC2.182', 'APIGateway.1']) assert.equal(e.supports(id), true, id);
        for (const id of ['AWS-S3-1', 'PCI.Lambda.2', 's3', '1.13', 'S3.']) assert.equal(e.supports(id), false, id);
    });

    it('passes a resource whose current finding PASSED, as of when Security Hub last observed it', async () => {
        // Arrange
        const handler = new ReplayHandler().reply('GetFindings', findingsPage([finding('01-securityhub-control-passed-consolidated-iam4.json')]));
        const { engine: e } = engine(handler);

        // Act
        const reading = await e.read('IAM.4', scope(), null);

        // Assert
        assert.deepEqual(reading.results, [{ resourceId: 'AWS::::Account:111122223333 (us-west-2)', passed: true }]);
        assert.equal(reading.sourceEvaluatedAt?.toISOString(), '2023-11-02T11:59:19.546Z');
        assert.deepEqual(filtersSent(handler), [{
            ComplianceSecurityControlId: [{ Comparison: 'EQUALS', Value: 'IAM.4' }],
            RecordState: [{ Comparison: 'EQUALS', Value: 'ACTIVE' }]
        }]);
        assert.equal((handler.calls('GetFindings')[0]?.json as { MaxResults: number }).MaxResults, 100);
        assert.deepEqual(handler.unused(), {});
    });

    it('fails a resource whose finding FAILED, naming the resource and why', async () => {
        // Arrange
        const handler = new ReplayHandler().reply('GetFindings', findingsPage([finding('01-securityhub-control-failed-consolidated-cloudtrail2.json')]));
        const { engine: e } = engine(handler);

        // Act
        const reading = await e.read('CloudTrail.2', scope(), null);

        // Assert
        assert.deepEqual(reading.results, [{
            resourceId: 'arn:aws:cloudtrail:us-east-1:123456789012:trail/TestTrail-DO-NOT-DELETE',
            passed: false,
            detail: 'CloudTrail should have encryption at-rest enabled'
        }]);
        assert.equal(reading.sourceEvaluatedAt?.toISOString(), '2025-05-30T03:30:17.407Z');
        assert.equal(reading.notAssessedReason, undefined);
    });

    it('counts a resource once when every enabled standard has its own finding for it', async () => {
        // Arrange: FSBP and PCI DSS findings for the same trail, consolidated control findings off.
        const handler = new ReplayHandler().reply('GetFindings', findingsPage([
            finding('01-securityhub-control-failed-fsbp-cloudtrail2.json'),
            finding('01-securityhub-control-failed-pci-dss-v321-cloudtrail2.json')
        ]));
        const { engine: e } = engine(handler);

        // Act
        const reading = await e.read('CloudTrail.2', scope(), null);

        // Assert
        assert.equal(reading.results.length, 1);
        assert.equal(reading.results[0]?.resourceId, 'arn:aws:cloudtrail:us-east-2:123456789012:trail/AWSMacieTrail-DO-NOT-EDIT');
        assert.equal(reading.results[0]?.passed, false);
        // The later of the two evaluations.
        assert.equal(reading.sourceEvaluatedAt?.toISOString(), '2021-09-28T16:10:06.956Z');
    });

    it('treats the account in each region as its own resource, and reports the oldest evaluation', async () => {
        // Arrange: EC2.7 (EBS encryption by default) is regional; the resource is the account.
        const handler = new ReplayHandler().reply('GetFindings', findingsPage([
            finding('01-securityhub-control-failed-cis-v5-ec2-7.json'),
            finding('01-securityhub-control-failed-cis-v3-ec2-7.json')
        ]));
        const { engine: e } = engine(handler);

        // Act
        const reading = await e.read('EC2.7', scope(), null);

        // Assert
        assert.deepEqual(reading.results.map(r => [r.resourceId, r.passed]), [
            ['AWS::::Account:123456789012 (us-east-1)', false],
            ['AWS::::Account:123456789012 (us-west-1)', false]
        ]);
        assert.equal(reading.sourceEvaluatedAt?.toISOString(), '2024-04-23T07:47:01.137Z');
    });

    it('still fails a resource whose failed finding was suppressed, and says so', async () => {
        // Arrange
        const suppressed = { ...finding('01-securityhub-control-failed-consolidated-cloudtrail2.json'), Workflow: { Status: 'SUPPRESSED' } };
        const handler = new ReplayHandler().reply('GetFindings', findingsPage([suppressed]));
        const { engine: e } = engine(handler);

        // Act
        const reading = await e.read('CloudTrail.2', scope(), null);

        // Assert
        assert.equal(reading.results[0]?.passed, false);
        assert.equal(reading.results[0]?.detail, 'CloudTrail should have encryption at-rest enabled The finding is suppressed in Security Hub.');
    });

    it('ignores findings of other controls, archived findings and legacy findings without a security control id', async () => {
        // Arrange: Security Hub filters on these already; what slips through must not count.
        const handler = new ReplayHandler().reply('GetFindings', {
            status: 200,
            body: {
                Findings: [
                    ...(fixture('aws-docs/05-securityhub-cli-get-findings-pci-dss.json') as { Findings: unknown[] }).Findings,
                    ...(fixture('aws-docs/05-securityhub-cli-get-findings-cis-critical.json') as { Findings: unknown[] }).Findings,
                    { ...finding('01-securityhub-control-failed-consolidated-cloudtrail2.json'), RecordState: 'ARCHIVED' },
                    finding('01-securityhub-control-passed-consolidated-iam4.json')
                ]
            }
        }).reply('BatchGetSecurityControls', { status: 200, body: { SecurityControls: [] } });
        const { engine: e } = engine(handler);

        // Act
        const reading = await e.read('CloudTrail.2', scope(), null);

        // Assert
        assert.deepEqual(reading.results, []);
        assert.equal(reading.sourceEvaluatedAt, null);
    });
});

describe('Security Hub engine: no data is not assessed, never passed', () => {
    it('explains an enabled control with no findings in scope', async () => {
        // Arrange: ACM.1 is ENABLED in the documented BatchGetSecurityControls output.
        const handler = new ReplayHandler()
            .reply('GetFindings', findingsPage([]))
            .reply('BatchGetSecurityControls', { status: 200, body: fixture('aws-docs/05-securityhub-cli-batch-get-security-controls.json') });
        const { engine: e } = engine(handler);

        // Act
        const reading = await e.read('ACM.1', scope({ aws_account: HOME_ACCOUNT, region: 'us-west-2' }), null);

        // Assert
        assert.deepEqual(reading.results, []);
        assert.equal(reading.sourceEvaluatedAt, null);
        assert.equal(reading.notAssessedReason,
            'Security Hub has no current findings for control ACM.1 in account 123456789012 in region us-west-2: nothing it checks exists there, '
            + 'the service is not used there, or the control has not been evaluated there yet.');
        assert.deepEqual((handler.calls('BatchGetSecurityControls')[0]?.json as { SecurityControlIds: string[] }).SecurityControlIds, ['ACM.1']);
    });

    it('says when the control is disabled in Security Hub', async () => {
        // Arrange: the documented output with ACM.1's status set to DISABLED.
        const described = fixture('aws-docs/05-securityhub-cli-batch-get-security-controls.json') as { SecurityControls: Array<Record<string, unknown>> };
        described.SecurityControls[0] = { ...described.SecurityControls[0], SecurityControlStatus: 'DISABLED' };
        const handler = new ReplayHandler().reply('GetFindings', findingsPage([])).reply('BatchGetSecurityControls', { status: 200, body: described });
        const { engine: e } = engine(handler);

        // Act
        const reading = await e.read('ACM.1', scope(), null);

        // Assert
        assert.equal(reading.notAssessedReason, 'Control ACM.1 is disabled in Security Hub, so it has no findings in every account in every aggregated region.');
    });

    it('says when Security Hub does not know the control, under either name of the error code', async () => {
        for (const errorCode of ['RESOURCE_NOT_FOUND', 'NOT_FOUND']) {
            // Arrange: the Response Syntax's UnprocessedIds; NOT_FOUND is the deprecated name.
            const handler = new ReplayHandler()
                .reply('GetFindings', findingsPage([]))
                .reply('BatchGetSecurityControls', { status: 200, body: { SecurityControls: [], UnprocessedIds: [{ SecurityControlId: 'XYZ.1', ErrorCode: errorCode, ErrorReason: 'Not found' }] } });
            const { engine: e } = engine(handler);

            // Act
            const reading = await e.read('XYZ.1', scope(), null);

            // Assert
            assert.equal(reading.notAssessedReason, 'Security Hub has no control XYZ.1.', errorCode);
        }
    });

    it('does not count a resource Security Hub could not decide on (NOT_AVAILABLE), and says why', async () => {
        // Arrange
        const handler = new ReplayHandler().reply('GetFindings', findingsPage([notAvailableFinding()]));
        const { engine: e } = engine(handler);

        // Act
        const reading = await e.read('EC2.18', scope(), null);

        // Assert
        assert.deepEqual(reading.results, []);
        assert.equal(reading.notAssessedReason,
            'Security Hub could not determine compliance with control EC2.18 for any resource in every account in every aggregated region: '
            + 'it reports 1 as NOT_AVAILABLE (CONFIG_RETURNS_NOT_APPLICABLE).');
        assert.deepEqual(handler.unused(), {});
    });

    it('falls back to the general reason when the control cannot be described', async () => {
        // Arrange
        const handler = new ReplayHandler()
            .reply('GetFindings', findingsPage([]))
            .reply('BatchGetSecurityControls', restError(403, 'AccessDeniedException', 'User is not authorized to perform: securityhub:BatchGetSecurityControls'));
        const { engine: e, logger } = engine(handler);

        // Act
        const reading = await e.read('ACM.1', scope(), null);

        // Assert
        assert.match(reading.notAssessedReason ?? '', /^Security Hub has no current findings for control ACM\.1/);
        assert.equal(logger.lines.some(l => l.level === 'warn' && l.message === 'Could not describe the Security Hub control'), true);
    });
});

describe('Security Hub engine: pagination, throttling and scope', () => {
    it('follows NextToken across pages', async () => {
        // Arrange: the documented GetFindings output carries a NextToken.
        const first = fixture('aws-docs/05-securityhub-cli-get-findings-pci-dss.json') as { Findings: unknown[]; NextToken: string };
        const handler = new ReplayHandler().reply('GetFindings',
            { status: 200, body: { Findings: [...first.Findings, finding('01-securityhub-control-failed-fsbp-cloudtrail2.json')], NextToken: first.NextToken } },
            findingsPage([finding('01-securityhub-control-failed-consolidated-cloudtrail2.json')]));
        const { engine: e } = engine(handler);

        // Act
        const reading = await e.read('CloudTrail.2', scope(), null);

        // Assert
        const requests = handler.calls('GetFindings').map(r => r.json as { NextToken?: string });
        assert.equal(requests.length, 2);
        assert.equal(requests[0]?.NextToken, undefined);
        assert.equal(requests[1]?.NextToken, first.NextToken);
        assert.deepEqual(reading.results.map(r => r.resourceId), [
            'arn:aws:cloudtrail:us-east-1:123456789012:trail/TestTrail-DO-NOT-DELETE',
            'arn:aws:cloudtrail:us-east-2:123456789012:trail/AWSMacieTrail-DO-NOT-EDIT'
        ]);
    });

    it('retries a throttled request with the core\'s back-off, then reads', async () => {
        // Arrange
        const handler = new ReplayHandler().reply('GetFindings',
            restError(429, 'LimitExceededException', 'Rate exceeded'),
            restError(429, 'LimitExceededException', 'Rate exceeded'),
            findingsPage([finding('01-securityhub-control-passed-consolidated-iam4.json')]));
        const { engine: e } = engine(handler);

        // Act
        const reading = await e.read('IAM.4', scope(), null);

        // Assert
        assert.equal(handler.calls('GetFindings').length, 3);
        assert.equal(reading.results.length, 1);
    });

    it('gives up after the policy\'s attempts and lets the error through, so the item stays open', async () => {
        // Arrange
        const handler = new ReplayHandler().reply('GetFindings',
            restError(429, 'LimitExceededException', 'Rate exceeded'),
            restError(429, 'LimitExceededException', 'Rate exceeded'),
            restError(429, 'LimitExceededException', 'Rate exceeded'));
        const { engine: e } = engine(handler);

        // Act + Assert
        await assert.rejects(e.read('IAM.4', scope(), null), { name: 'LimitExceededException' });
        assert.equal(handler.calls('GetFindings').length, FAST_RETRY.maxAttempts);
    });

    it('does not retry a request AWS refused for good', async () => {
        // Arrange
        const handler = new ReplayHandler().reply('GetFindings', restError(401, 'InvalidAccessException', 'Account 123456789012 is not subscribed to AWS Security Hub'));
        const { engine: e } = engine(handler);

        // Act + Assert
        await assert.rejects(e.read('IAM.4', scope(), null), { name: 'InvalidAccessException' });
        assert.equal(handler.calls('GetFindings').length, 1);
    });

    it('asks Security Hub only for the target\'s account and region, and drops anything else it answers', async () => {
        // Arrange: the last finding is from account 111122223333 in the same region, outside the target's scope.
        const handler = new ReplayHandler().reply('GetFindings', findingsPage([
            finding('01-securityhub-control-failed-cis-v3-ec2-7.json'),
            finding('01-securityhub-control-failed-cis-v5-ec2-7.json'),
            { ...finding('01-securityhub-control-passed-consolidated-iam4.json'), Region: 'us-east-1', Compliance: { Status: 'PASSED', SecurityControlId: 'EC2.7' } }
        ]));
        const { engine: e } = engine(handler, parseStackScope({ accountIds: `${HOME_ACCOUNT},111122223333` }));

        // Act
        const reading = await e.read('EC2.7', scope({ aws_account: HOME_ACCOUNT, region: 'us-east-1' }), null);

        // Assert
        assert.deepEqual(filtersSent(handler)[0]?.['AwsAccountId'], [{ Comparison: 'EQUALS', Value: HOME_ACCOUNT }]);
        assert.deepEqual(filtersSent(handler)[0]?.['Region'], [{ Comparison: 'EQUALS', Value: 'us-east-1' }]);
        assert.deepEqual(reading.results.map(r => r.resourceId), ['AWS::::Account:123456789012 (us-east-1)']);
    });

    it('keeps to the stack\'s regions when the target names none', async () => {
        // Arrange
        const handler = new ReplayHandler().reply('GetFindings', findingsPage([finding('01-securityhub-control-failed-cis-v5-ec2-7.json')]));
        const { engine: e } = engine(handler, parseStackScope({ regions: 'eu-central-1,us-west-1' }));

        // Act
        const reading = await e.read('EC2.7', scope(), null);

        // Assert
        assert.deepEqual(filtersSent(handler)[0]?.['Region'], [
            { Comparison: 'EQUALS', Value: 'eu-central-1' }, { Comparison: 'EQUALS', Value: 'us-west-1' }
        ]);
        assert.equal(filtersSent(handler)[0]?.['AwsAccountId'], undefined);
        assert.equal(reading.results.length, 1);
    });

    it('splits a long account list into requests of at most 20 accounts', async () => {
        // Arrange
        const accounts = Array.from({ length: 45 }, (_, i) => String(100000000000 + i));
        const handler = new ReplayHandler().reply('GetFindings', findingsPage([]), findingsPage([]), findingsPage([]))
            .reply('BatchGetSecurityControls', { status: 200, body: { SecurityControls: [] } });
        const { engine: e } = engine(handler, parseStackScope({ accountIds: accounts.join(',') }));

        // Act
        const reading = await e.read('S3.1', scope(), null);

        // Assert
        assert.deepEqual(filtersSent(handler).map(f => f['AwsAccountId']?.length), [20, 20, 5]);
        assert.deepEqual(filtersSent(handler).flatMap(f => f['AwsAccountId']?.map(v => v.Value) ?? []), accounts);
        assert.match(reading.notAssessedReason ?? '', / in 45 accounts in every aggregated region/);
    });

    it('reads nothing for a target outside the stack\'s scope, and reports it not assessed', async () => {
        // Arrange
        const handler = new ReplayHandler();
        const { engine: e } = engine(handler, parseStackScope({ accountIds: '111122223333' }));

        // Act
        const reading = await e.read('S3.1', scope({ aws_account: HOME_ACCOUNT }), null);

        // Assert
        assert.deepEqual(reading.results, []);
        assert.match(reading.notAssessedReason ?? '', /outside the accounts this connector was installed to read/);
        assert.equal(handler.requests.length, 0);
    });
});

describe('Security Hub engine: re-evaluating', () => {
    it('asks AWS Config to evaluate the rules behind the control in this account, then reads after the wait', async () => {
        // Arrange: CloudTrail.2 findings in this account, in two regions.
        const handler = new ReplayHandler()
            .reply('GetFindings', findingsPage([
                finding('01-securityhub-control-failed-consolidated-cloudtrail2.json'),
                finding('01-securityhub-control-failed-fsbp-cloudtrail2.json'),
                finding('01-securityhub-control-failed-pci-dss-v321-cloudtrail2.json')
            ]))
            // "an HTTP 200 response with an empty HTTP body" (API reference).
            .reply('StartConfigRulesEvaluation', { status: 200 }, { status: 200 });
        const { engine: e, logger } = engine(handler);
        const before = Date.now();

        // Act
        const fresh = await e.requestFresh(['CloudTrail.2'], scope());

        // Assert
        assert.equal(fresh.mode, 'after');
        const readAfter = fresh.mode === 'after' ? fresh.readAfter.getTime() : 0;
        assert.ok(readAfter >= before + 600_000 && readAfter <= Date.now() + 600_000);
        assert.deepEqual(filtersSent(handler)[0]?.['AwsAccountId'], [{ Comparison: 'EQUALS', Value: HOME_ACCOUNT }]);
        const evaluations = handler.calls('StartConfigRulesEvaluation');
        assert.deepEqual(evaluations.map(r => [r.hostname, (r.json as { ConfigRuleNames: string[] }).ConfigRuleNames]), [
            ['config.us-east-1.amazonaws.com', ['securityhub-cloud-trail-encryption-enabled-01a2b345']],
            ['config.us-east-2.amazonaws.com', ['securityhub-cloud-trail-encryption-enabled-fe95bf3f']]
        ]);
        assert.ok(logger.lines.some(l => l.message === 'Fresh evaluation requested from AWS Config'));
        assert.ok(logger.lines.some(l => l.message.startsWith('AWS Config rules in other accounts cannot be re-evaluated')));
    });

    it('counts an evaluation AWS Config is already running as requested', async () => {
        // Arrange
        const handler = new ReplayHandler()
            .reply('GetFindings', findingsPage([finding('01-securityhub-control-failed-consolidated-cloudtrail2.json')]))
            .reply('StartConfigRulesEvaluation', jsonError(400, 'LimitExceededException', 'For StartConfigRulesEvaluation API, this exception is thrown if an evaluation is in progress or if you call the StartConfigRulesEvaluation API more than once per minute.'));
        const { engine: e } = engine(handler);

        // Act
        const fresh = await e.requestFresh(['CloudTrail.2'], scope({ aws_account: HOME_ACCOUNT }));

        // Assert
        assert.equal(fresh.mode, 'after');
    });

    it('reports a fresh evaluation as not possible when AWS Config refuses it', async () => {
        // Arrange: Security Hub's service-managed rule may not be startable (settled by the live run, #5377).
        const handler = new ReplayHandler()
            .reply('GetFindings', findingsPage([finding('01-securityhub-control-failed-consolidated-cloudtrail2.json')]))
            .reply('StartConfigRulesEvaluation', jsonError(400, 'NoSuchConfigRuleException', 'The ConfigRule \'securityhub-cloud-trail-encryption-enabled-01a2b345\' provided in the request is invalid.'));
        const { engine: e, logger } = engine(handler);

        // Act
        const fresh = await e.requestFresh(['CloudTrail.2'], scope({ aws_account: HOME_ACCOUNT }));

        // Assert
        assert.deepEqual(fresh, { mode: 'unavailable' });
        const refused = logger.lines.find(l => l.message === 'AWS Config could not be asked to re-evaluate some rules');
        assert.deepEqual(refused?.fields?.['notPossible'], [{
            region: 'us-east-1', rules: ['securityhub-cloud-trail-encryption-enabled-01a2b345'], reason: 'the rule does not exist in this account and region'
        }]);
    });

    it('reports a fresh evaluation as not possible for a target in another account, without asking AWS', async () => {
        // Arrange
        const handler = new ReplayHandler();
        const { engine: e } = engine(handler);

        // Act
        const fresh = await e.requestFresh(['IAM.4'], scope({ aws_account: '111122223333' }));

        // Assert
        assert.deepEqual(fresh, { mode: 'unavailable' });
        assert.equal(handler.requests.length, 0);
    });

    it('finds the Config rules a finding names', () => {
        assert.deepEqual(configRulesOf(finding('01-securityhub-control-passed-consolidated-iam4.json') as never), ['securityhub-iam-root-access-key-check-000270f5']);
        assert.equal(resourceIdentity({ Resources: [] } as never), null);
    });
});

describe('Security Hub engine when the connector is installed not to read Security Hub', () => {
    it('reports every Security Hub control as not assessed, saying how to read it, and asks AWS nothing', async () => {
        // Arrange
        const handler = new ReplayHandler();
        const { engine: e } = engine(handler, ALL, FAST_RETRY, 'to read it, update the stack with its SecurityHub parameter set to read');

        // Act
        const reading = await e.read('IAM.4', scope(), null);
        const fresh = await e.requestFresh(['IAM.4'], scope());

        // Assert
        assert.deepEqual(reading, {
            results: [], sourceEvaluatedAt: null,
            notAssessedReason: 'This connector is installed not to read Security Hub: to read it, update the stack with its SecurityHub parameter set to read.'
        });
        assert.deepEqual(fresh, { mode: 'unavailable' });
        assert.equal(handler.requests.length, 0);
    });
});
