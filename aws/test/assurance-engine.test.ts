import { strict as assert } from 'node:assert';
import { describe, it } from 'node:test';
import { cbor } from '@smithy/core/cbor';
import type { CheckScope } from '@complytrain/control-connector-core';
import { AssuranceEngine, parseAssuranceCheckId } from '../src/assurance-engine.ts';
import { ReplayHandler, capturedCbor, cborError, type Reply } from './support/replay.ts';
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
            client: settings ? replayedClients(handler, FAST_RETRY).assurance('eu-west-1') : null,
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
