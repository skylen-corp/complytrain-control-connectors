import { strict as assert } from 'node:assert';
import { describe, it } from 'node:test';
import { cbor, tag } from '@smithy/core/cbor';
import type { CheckScope } from '@complytrain/control-connector-core';
import { AssuranceEngine, parseAssuranceCheckId } from '../src/assurance-engine.ts';
import { ReplayHandler, capturedCbor, cborError, fixture, type Reply } from './support/replay.ts';
import { FAST_RETRY, capturingLogger, replayedClients } from './support/setup.ts';

/** The sandbox's environment and project, as captured (test/fixtures/SOURCES.md). */
const SETTINGS = {
    environmentArn: 'arn:aws:assurance:eu-west-1:820036861072:environment/fdbe2f75-3519-4b73-9a4a-2806e0703d38',
    project: 'complytrain-connectors'
};
const NOT_APPLICABLE = 'sandbox/assurance-get-control-status-nist-ac-17-2-not-applicable.cbor.b64';
const NOT_ASSESSED = 'sandbox/assurance-get-control-status-nist-au-2-not-assessed.cbor.b64';

/**
 * A StartAssessment answer: the reference's one response element, `assessmentId`, with the id
 * the sandbox's own assessment returned (test/fixtures/SOURCES.md), in the protocol's CBOR.
 */
const assessmentStarted = (): Reply => ({ status: 200, body: cbor.serialize({ assessmentId: '1798621456494' }) });

function engine(handler: ReplayHandler, settings: typeof SETTINGS | null = SETTINGS) {
    const logger = capturingLogger();
    return {
        logger,
        engine: new AssuranceEngine({
            settings,
            client: settings ? replayedClients(handler, FAST_RETRY).assurance(settings.environmentArn.split(':')[3] as string) : null,
            howToSetUp: 'update the stack with its AssuranceEnvironmentArn and AssuranceProject parameters',
            recheckWaitMs: 600_000,
            logger
        })
    };
}

const SCOPE: CheckScope = { targetCode: 'aws-org', targetKind: 'aws', dimensions: {} };

describe('AWS Assurance engine: check ids', () => {
    it('supports <framework>/<version>/<control id>, parentheses included, and nothing else', () => {
        const { engine: e } = engine(new ReplayHandler());
        for (const id of ['AWS:NIST-SP-800-53/R5/AC-17(2)', 'AWS:NIST-SP-800-53/R5/PE-3', 'AWS:PCI-DSS/4/8.2.1', 'AWS:SSAE-18-SOC-2/Oct-2023/CC6.1']) {
            assert.equal(e.supports(id), true, id);
        }
        for (const id of ['AC-17(2)', 'S3.1', 'AWS:NIST-SP-800-53/AC-2', 'AWS:NIST-SP-800-53/R5/', '/R5/AC-2', 'AWS:NIST-SP-800-53/R5/AC 2']) {
            assert.equal(e.supports(id), false, id);
        }
        assert.deepEqual(parseAssuranceCheckId('AWS:NIST-SP-800-53/R5/AC-17(2)'), { framework: 'AWS:NIST-SP-800-53', frameworkVersion: 'R5', controlId: 'AC-17(2)' });
    });
});

describe('AWS Assurance engine: reading a control', () => {
    it('asks the environment\'s Assurance for the control in the stack\'s project', async () => {
        // Arrange
        const handler = new ReplayHandler().reply('GetControlStatus', capturedCbor(NOT_APPLICABLE));
        const { engine: e } = engine(handler);

        // Act
        await e.read('AWS:NIST-SP-800-53/R5/AC-17(2)', SCOPE, null);

        // Assert
        const [call] = handler.calls('GetControlStatus');
        assert.equal(call?.hostname, 'assurance.eu-west-1.api.aws');
        assert.deepEqual(call?.json, { ...SETTINGS, framework: 'AWS:NIST-SP-800-53', frameworkVersion: 'R5', controlId: 'AC-17(2)' });
        assert.deepEqual(handler.unused(), {});
    });

    it('reports a control Assurance found not applicable as not assessed, in Assurance\'s words, never as passed', async () => {
        // Arrange
        const handler = new ReplayHandler().reply('GetControlStatus', capturedCbor(NOT_APPLICABLE));
        const { engine: e } = engine(handler);

        // Act
        const reading = await e.read('AWS:NIST-SP-800-53/R5/AC-17(2)', SCOPE, null);

        // Assert
        assert.deepEqual(reading.results, []);
        assert.equal(reading.sourceEvaluatedAt, null);
        assert.match(reading.notAssessedReason ?? '', /^AWS Assurance found AWS:NIST-SP-800-53 R5 control AC-17\(2\) not applicable in project complytrain-connectors of AWS Assurance environment arn:aws:assurance:eu-west-1:/);
        assert.match(reading.notAssessedReason ?? '', /No remote access resources were found in the assessed account and region/);
    });

    it('reports a control Assurance has not assessed as not assessed, not as five failed requirements', async () => {
        // Arrange: Assurance lists every requirement of an unassessed control as unable_to_assess.
        const handler = new ReplayHandler().reply('GetControlStatus', capturedCbor(NOT_ASSESSED));
        const { engine: e } = engine(handler);

        // Act
        const reading = await e.read('AWS:NIST-SP-800-53/R5/AU-2', SCOPE, null);

        // Assert
        assert.deepEqual(reading.results, []);
        assert.equal(reading.notAssessedReason, `AWS Assurance has not assessed AWS:NIST-SP-800-53 R5 control AU-2 in project complytrain-connectors of AWS Assurance environment ${SETTINGS.environmentArn}.`);
    });

    it('says which settings to fill in when the stack names no Assurance environment, and asks AWS nothing', async () => {
        // Arrange
        const handler = new ReplayHandler();
        const { engine: e } = engine(handler, null);

        // Act
        const reading = await e.read('AWS:NIST-SP-800-53/R5/AU-2', SCOPE, null);
        const fresh = await e.requestFresh(['AWS:NIST-SP-800-53/R5/AU-2'], SCOPE);

        // Assert
        assert.deepEqual(reading.results, []);
        assert.equal(reading.notAssessedReason, 'AWS Assurance is not set up for this connector: update the stack with its AssuranceEnvironmentArn and AssuranceProject parameters.');
        assert.deepEqual(fresh, { mode: 'unavailable' });
        assert.equal(handler.requests.length, 0);
    });

    it('lets a refusal by Assurance fail the read, so the occurrence stays open for the next run', async () => {
        // Arrange
        const handler = new ReplayHandler().reply('GetControlStatus', cborError(403, 'com.amazonaws.assurance#AccessDeniedException', 'User is not authorized to perform: assurance:GetControlStatus'));
        const { engine: e } = engine(handler);

        // Act and assert
        await assert.rejects(e.read('AWS:NIST-SP-800-53/R5/AU-2', SCOPE, null), { name: 'AccessDeniedException' });
    });
});

describe('AWS Assurance engine: re-evaluating now', () => {
    it('starts one assessment per control and has the runner read after the re-check wait', async () => {
        // Arrange
        const handler = new ReplayHandler().reply('StartAssessment', assessmentStarted(), assessmentStarted());
        const { engine: e, logger } = engine(handler);
        const before = Date.now();

        // Act
        const fresh = await e.requestFresh(['AWS:NIST-SP-800-53/R5/AU-2', 'AWS:NIST-SP-800-53/R5/AC-17(2)'], SCOPE);

        // Assert
        assert.equal(fresh.mode, 'after');
        assert.ok(fresh.mode === 'after' && fresh.readAfter.getTime() >= before + 600_000);
        assert.deepEqual(handler.calls('StartAssessment').map(c => c.json), [
            { ...SETTINGS, framework: 'AWS:NIST-SP-800-53', frameworkVersion: 'R5', controlId: 'AU-2' },
            { ...SETTINGS, framework: 'AWS:NIST-SP-800-53', frameworkVersion: 'R5', controlId: 'AC-17(2)' }
        ]);
        assert.ok(logger.lines.some(l => l.message === 'Fresh evaluation requested from AWS Assurance' && l.fields?.['assessments'] === 2));
    });

    it('reports the latest result when no assessment could be started, saying why', async () => {
        // Arrange
        const handler = new ReplayHandler().reply('StartAssessment', cborError(403, 'com.amazonaws.assurance#AccessDeniedException', 'User is not authorized to perform: assurance:StartAssessment'));
        const { engine: e, logger } = engine(handler);

        // Act
        const fresh = await e.requestFresh(['AWS:NIST-SP-800-53/R5/AU-2'], SCOPE);

        // Assert
        assert.deepEqual(fresh, { mode: 'unavailable' });
        const warning = logger.lines.find(l => l.message === 'AWS Assurance could not start an assessment');
        assert.match(String(warning?.fields?.['reason']), /^AccessDeniedException: User is not authorized to perform: assurance:StartAssessment/);
    });

    it('waits for the assessments that started when others could not', async () => {
        // Arrange
        const handler = new ReplayHandler().reply('StartAssessment',
            cborError(404, 'com.amazonaws.assurance#ResourceNotFoundException', 'Control not found'), assessmentStarted());
        const { engine: e } = engine(handler);

        // Act
        const fresh = await e.requestFresh(['AWS:NIST-SP-800-53/R5/XX-1', 'AWS:NIST-SP-800-53/R5/AU-2'], SCOPE);

        // Assert
        assert.equal(fresh.mode, 'after');
        assert.equal(handler.calls('StartAssessment').length, 2);
    });
});

/**
 * AWS's documented GetEnvironment example (test/fixtures/SOURCES.md): a SINGLE_ACCOUNT environment of
 * account 111122223333 evaluating every Region. `change` sets the fields the API defines
 * (`environmentScope`, `regions`) for the cases the example does not show. Timestamps are sent as the
 * protocol sends them: CBOR tag 1, epoch seconds.
 */
function environmentAnswer(change: Record<string, unknown> = {}): Reply {
    const { environment } = fixture('aws-docs/assurance-get-environment-single-account.json') as { environment: Record<string, unknown> };
    const answer: Record<string, unknown> = { ...environment, ...change };
    for (const field of ['createdAt', 'updatedAt']) {
        answer[field] = tag({ tag: 1, value: Date.parse(String(answer[field])) / 1000 });
    }
    return { status: 200, body: cbor.serialize({ environment: answer }) };
}

/** The documented environment, with the stack's project. */
const DOCUMENTED = {
    environmentArn: 'arn:aws:assurance:us-east-1:111122223333:environment/a1b2c3d4-5678-90ab-cdef-EXAMPLE11111',
    project: 'complytrain-connectors'
};
const CONTROL = 'AWS:NIST-SP-800-53/R5/AU-2';
const target = (dimensions: Record<string, string>): CheckScope => ({ targetCode: 'aws-system', targetKind: 'aws', dimensions });

describe('AWS Assurance engine: which targets it answers for (#15)', () => {
    it('answers a target without coordinates with the environment\'s result, without asking what the environment covers', async () => {
        // Arrange
        const handler = new ReplayHandler().reply('GetControlStatus', capturedCbor(NOT_ASSESSED));
        const { engine: e } = engine(handler, DOCUMENTED);

        // Act
        const reading = await e.read(CONTROL, SCOPE, null);

        // Assert
        assert.match(reading.notAssessedReason ?? '', /^AWS Assurance has not assessed AWS:NIST-SP-800-53 R5 control AU-2/);
        assert.equal(handler.calls('GetEnvironment').length, 0);
        assert.deepEqual(handler.unused(), {});
    });

    it('answers a target naming a single-account environment\'s own account, asking GetEnvironment about the stack\'s environment', async () => {
        // Arrange
        const handler = new ReplayHandler().reply('GetEnvironment', environmentAnswer()).reply('GetControlStatus', capturedCbor(NOT_ASSESSED));
        const { engine: e } = engine(handler, DOCUMENTED);

        // Act
        const reading = await e.read(CONTROL, target({ aws_account: '111122223333' }), null);

        // Assert
        assert.match(reading.notAssessedReason ?? '', /^AWS Assurance has not assessed AWS:NIST-SP-800-53 R5 control AU-2/);
        const [call] = handler.calls('GetEnvironment');
        assert.equal(call?.hostname, 'assurance.us-east-1.api.aws');
        assert.deepEqual(call?.json, { lookup: { environmentArn: DOCUMENTED.environmentArn } });
        assert.deepEqual(handler.unused(), {});
    });

    it('does not assess a target naming another account, and never reads the environment\'s result for it', async () => {
        // Arrange
        const handler = new ReplayHandler().reply('GetEnvironment', environmentAnswer());
        const { engine: e } = engine(handler, DOCUMENTED);

        // Act
        const reading = await e.read(CONTROL, target({ aws_account: '210987654321' }), null);

        // Assert
        assert.deepEqual(reading.results, []);
        assert.equal(reading.notAssessedReason,
            `AWS Assurance environment ${DOCUMENTED.environmentArn} evaluates account 111122223333 only, not account 210987654321. `
            + 'Assign this check to a system for account 111122223333, or to one that stands for everything the connection can see.');
        assert.equal(handler.calls('GetControlStatus').length, 0);
    });

    it('does not assess a target naming an organizational unit in a single-account environment', async () => {
        // Arrange
        const handler = new ReplayHandler().reply('GetEnvironment', environmentAnswer());
        const { engine: e } = engine(handler, DOCUMENTED);

        // Act
        const reading = await e.read(CONTROL, target({ aws_ou: 'ou-ab12-cd34ef56' }), null);

        // Assert
        assert.match(reading.notAssessedReason ?? '', /evaluates account 111122223333 only, so it cannot answer for organizational unit ou-ab12-cd34ef56\. Name the account instead/);
        assert.equal(handler.calls('GetControlStatus').length, 0);
    });

    it('answers a target region only when the environment evaluates exactly that Region', async () => {
        // Arrange: the documented environment evaluates every Region (no `regions`); then one, then two.
        const everyRegion = new ReplayHandler().reply('GetEnvironment', environmentAnswer());
        const oneRegion = new ReplayHandler().reply('GetEnvironment', environmentAnswer({ regions: ['eu-west-1'] })).reply('GetControlStatus', capturedCbor(NOT_ASSESSED));
        const twoRegions = new ReplayHandler().reply('GetEnvironment', environmentAnswer({ regions: ['eu-west-1', 'eu-central-1'] }));
        const scope = target({ aws_account: '111122223333', region: 'eu-west-1' });

        // Act
        const every = await engine(everyRegion, DOCUMENTED).engine.read(CONTROL, scope, null);
        const one = await engine(oneRegion, DOCUMENTED).engine.read(CONTROL, scope, null);
        const two = await engine(twoRegions, DOCUMENTED).engine.read(CONTROL, scope, null);

        // Assert
        assert.match(every.notAssessedReason ?? '', /evaluates every Region as a whole, so its result is not limited to region eu-west-1\. Remove the region from the system/);
        assert.match(one.notAssessedReason ?? '', /^AWS Assurance has not assessed AWS:NIST-SP-800-53 R5 control AU-2/);
        assert.match(two.notAssessedReason ?? '', /evaluates Regions eu-central-1, eu-west-1 as a whole, so its result is not limited to region eu-west-1/);
        assert.equal(everyRegion.calls('GetControlStatus').length + twoRegions.calls('GetControlStatus').length, 0);
    });

    it('does not assess any target with coordinates in an organization environment, its own account included', async () => {
        // Arrange
        const handler = new ReplayHandler().reply('GetEnvironment', environmentAnswer({ environmentScope: 'ORGANIZATION', organizationalUnitIds: ['ou-ab12-cd34ef56'] }));
        const { engine: e } = engine(handler, DOCUMENTED);

        // Act
        const own = await e.read(CONTROL, target({ aws_account: '111122223333' }), null);
        const unit = await e.read(CONTROL, target({ aws_ou: 'ou-ab12-cd34ef56' }), null);

        // Assert
        assert.equal(own.notAssessedReason,
            `AWS Assurance environment ${DOCUMENTED.environmentArn} evaluates the organisation (or its organizational units) as a whole, so its result is not limited `
            + 'to this target\'s account 111122223333. To use it, assign this check to a system that stands for everything the connection can see.');
        assert.match(unit.notAssessedReason ?? '', /not limited to this target's organizational unit ou-ab12-cd34ef56\./);
        assert.equal(handler.calls('GetControlStatus').length, 0);
        assert.equal(handler.calls('GetEnvironment').length, 1, 'asked once per worker run');
    });

    it('answers only targets without coordinates when the stack may not call GetEnvironment, and says how to fix it', async () => {
        // Arrange: a stack installed before release 0.10.0 lacks assurance:GetEnvironment.
        const handler = new ReplayHandler()
            .reply('GetEnvironment', cborError(403, 'com.amazonaws.assurance#AccessDeniedException', 'User is not authorized to perform: assurance:GetEnvironment'))
            .reply('GetControlStatus', capturedCbor(NOT_ASSESSED));
        const { engine: e, logger } = engine(handler, DOCUMENTED);

        // Act
        const named = await e.read(CONTROL, target({ aws_account: '111122223333' }), null);
        const again = await e.read(CONTROL, target({ region: 'us-east-1' }), null);
        const whole = await e.read(CONTROL, SCOPE, null);

        // Assert
        assert.equal(named.notAssessedReason,
            `AWS Assurance environment ${DOCUMENTED.environmentArn} answers for everything it evaluates as a whole, and this connector may not read its settings `
            + '(assurance:GetEnvironment), so it cannot tell whether that is only this target. Update the stack to connector release 0.10.0 or later, '
            + 'or assign this check to a system that stands for everything the connection can see.');
        assert.equal(again.notAssessedReason, named.notAssessedReason);
        assert.match(whole.notAssessedReason ?? '', /^AWS Assurance has not assessed AWS:NIST-SP-800-53 R5 control AU-2/);
        assert.equal(handler.calls('GetEnvironment').length, 1, 'the refusal is remembered for the run');
        assert.equal(logger.lines.filter(l => l.level === 'warn' && /may not read the AWS Assurance environment's settings/.test(l.message)).length, 1);
        assert.deepEqual(handler.unused(), {});
    });

    it('lets any other GetEnvironment failure fail the read, so the occurrence stays open for the next run', async () => {
        // Arrange
        const handler = new ReplayHandler().reply('GetEnvironment', cborError(404, 'com.amazonaws.assurance#ResourceNotFoundException', 'Environment not found'));
        const { engine: e } = engine(handler, DOCUMENTED);

        // Act and assert
        await assert.rejects(e.read(CONTROL, target({ aws_account: '111122223333' }), null), { name: 'ResourceNotFoundException' });
    });

    it('refuses a coordinate that is not one, asking AWS nothing', async () => {
        // Arrange
        const handler = new ReplayHandler();
        const { engine: e } = engine(handler, DOCUMENTED);

        // Act
        const account = await e.read(CONTROL, target({ aws_account: 'production' }), null);
        const unit = await e.read(CONTROL, target({ aws_ou: 'payments' }), null);
        const region = await e.read(CONTROL, target({ region: 'Frankfurt' }), null);

        // Assert
        assert.equal(account.notAssessedReason, 'The target\'s aws_account "production" is not an AWS account id.');
        assert.equal(unit.notAssessedReason, 'The target\'s aws_ou "payments" is not an organizational unit id.');
        assert.equal(region.notAssessedReason, 'The target\'s region "Frankfurt" is not an AWS region.');
        assert.equal(handler.requests.length, 0);
    });

    it('starts no assessment for a target the environment\'s result is not limited to, and starts one for a target it is', async () => {
        // Arrange
        const handler = new ReplayHandler().reply('GetEnvironment', environmentAnswer()).reply('StartAssessment', assessmentStarted());
        const { engine: e } = engine(handler, DOCUMENTED);

        // Act
        const other = await e.requestFresh([CONTROL], target({ aws_account: '210987654321' }));
        const own = await e.requestFresh([CONTROL], target({ aws_account: '111122223333' }));

        // Assert
        assert.deepEqual(other, { mode: 'unavailable' });
        assert.equal(own.mode, 'after');
        assert.deepEqual(handler.calls('StartAssessment').map(c => c.json), [{ ...DOCUMENTED, framework: 'AWS:NIST-SP-800-53', frameworkVersion: 'R5', controlId: 'AU-2' }]);
        assert.deepEqual(handler.unused(), {});
    });
});
