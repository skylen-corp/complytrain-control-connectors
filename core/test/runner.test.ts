import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
import { describe, it } from 'node:test';
import { ComplyTrainClient } from '../src/client.ts';
import type { CheckEngine, CheckReading, CheckScope, FreshEvaluation } from '../src/engine.ts';
import { combineReadings, idempotencyKeyFor, runWork, type Logger } from '../src/runner.ts';
import type { OccurrenceWorkItem, RecheckWorkItem } from '../src/protocol.ts';
import { startComplyTrainStandIn } from './support/complytrain-stand-in.ts';

const silent: Logger = { info: () => undefined, warn: () => undefined, error: () => undefined };

const base = {
    bindingId: 'b1', controlCode: 'CLOUD-STORAGE-PUBLIC-ACCESS', controlName: 'n', objective: null, implementationCode: 'AWS-S3-1', implementationName: 'n',
    scheduleType: null, targetCode: 't', targetName: null, targetKind: 'aws', targetDimensions: {}
};

describe('combining check readings', () => {
    it('passes a resource only if every check that examined it passed', () => {
        // Act
        const combined = combineReadings([
            { checkId: 'S3.1', reading: { results: [{ resourceId: 'a', passed: true }, { resourceId: 'b', passed: false, detail: 'public' }], sourceEvaluatedAt: new Date('2026-12-10T08:00:00Z') } },
            { checkId: 'S3.8', reading: { results: [{ resourceId: 'a', passed: false }, { resourceId: 'b', passed: false }, { resourceId: 'c', passed: true }], sourceEvaluatedAt: new Date('2026-12-10T06:00:00Z') } }
        ]);

        // Assert
        assert.equal(combined.examined, 3);
        assert.equal(combined.passed, 1);
        assert.deepEqual(combined.findings, [
            { resource: 'b', check: 'S3.1', detail: 'public' },
            { resource: 'a', check: 'S3.8' },
            { resource: 'b', check: 'S3.8' }
        ]);
        assert.equal(combined.sourceEvaluatedAt?.toISOString(), '2026-12-10T06:00:00.000Z');
    });

    it('claims no source time when a check that examined something cannot say when it evaluated', () => {
        // Act
        const combined = combineReadings([
            { checkId: 'timed', reading: { results: [{ resourceId: 'a', passed: true }], sourceEvaluatedAt: new Date('2026-12-10T08:00:00Z') } },
            { checkId: 'untimed', reading: { results: [{ resourceId: 'a', passed: true }], sourceEvaluatedAt: null } }
        ]);

        // Assert
        assert.equal(combined.sourceEvaluatedAt, null);
    });

    it('takes no time from a check that examined nothing', () => {
        // Act
        const combined = combineReadings([
            { checkId: 'examined', reading: { results: [{ resourceId: 'a', passed: true }], sourceEvaluatedAt: new Date('2026-12-10T08:00:00Z') } },
            { checkId: 'empty-untimed', reading: { results: [], sourceEvaluatedAt: null } },
            { checkId: 'empty-older', reading: { results: [], sourceEvaluatedAt: new Date('2026-12-01T00:00:00Z') } }
        ]);

        // Assert
        assert.equal(combined.sourceEvaluatedAt?.toISOString(), '2026-12-10T08:00:00.000Z');
    });

    it('reports nothing examined, and no source time when no source gave one', () => {
        assert.deepEqual(combineReadings([{ checkId: 'x', reading: { results: [], sourceEvaluatedAt: null } }]),
            { examined: 0, passed: 0, findings: [], sourceEvaluatedAt: null });
    });
});

describe('idempotency keys', () => {
    it('derives the key from the occurrence or the re-check request it answers', () => {
        const occurrence: OccurrenceWorkItem = { ...base, kind: 'occurrence', occurrenceId: 'o-1', scheduledDate: '2026-12-10', daysOpen: 0 };
        const recheck: RecheckWorkItem = { ...base, kind: 'recheck', recheckRequestId: 'r-1', requestedAt: '', expiresAt: '' };
        assert.equal(idempotencyKeyFor(occurrence), 'occurrence:o-1');
        assert.equal(idempotencyKeyFor(recheck), 'recheck:r-1');
    });
});

describe('running the work list', () => {
    const credentials = { producerCode: 'aws-prod', secret: 'runner-secret' };
    const catalogue = {
        schemaVersion: 1,
        pack: { code: 'aws-security-controls', version: '1.0.0' },
        routes: [{ implementationCode: 'AWS-S3-1', checks: [{ engine: 'fixed', checkId: 'S3.1' }], targetKinds: ['aws'], scopeDimensions: [] }]
    };

    /** The owner-approved stand-in for a real engine: fixed readings, and a record of what it was asked. */
    function fixedEngine(reading: CheckReading, fresh: FreshEvaluation) {
        const asked = { fresh: 0, read: 0 };
        const engine: CheckEngine = {
            name: 'fixed',
            supports: () => true,
            requestFresh: async () => { asked.fresh++; return fresh; },
            read: async () => { asked.read++; return reading; }
        };
        return { engine, asked };
    }

    const recheck = (id: string): RecheckWorkItem => ({
        ...base, bindingId: `b-${id}`, kind: 'recheck', recheckRequestId: id,
        requestedAt: new Date().toISOString(), expiresAt: new Date(Date.now() + 3_600_000).toISOString()
    });

    it('leaves a re-check an earlier run is waiting on alone: no new evaluation, no read, no report', async () => {
        // Arrange
        const recheckId = randomUUID();
        const standIn = await startComplyTrainStandIn({ ...credentials, work: [recheck(recheckId)] });
        const { engine, asked } = fixedEngine({ results: [{ resourceId: 'a', passed: true }], sourceEvaluatedAt: null },
            { mode: 'after', readAfter: new Date(Date.now() + 600_000) });
        try {
            // Act
            const result = await runWork({
                client: new ComplyTrainClient({ baseUrl: standIn.url, userAgent: 'runner-test' }),
                credentials, catalogues: [catalogue], engines: [engine], logger: silent
            }, { awaiting: [recheckId] });

            // Assert
            assert.deepEqual(result.outcomes.map(o => o.status), ['deferred']);
            assert.equal(result.pending, null);
            assert.deepEqual(asked, { fresh: 0, read: 0 });
            assert.equal(standIn.reports.length, 0);
        } finally {
            await standIn.close();
        }
    });

    it('reports nothing examined as not assessed, with the engine\'s reason as the conclusion', async () => {
        // Arrange
        const occurrenceId = randomUUID();
        const occurrence: OccurrenceWorkItem = { ...base, kind: 'occurrence', occurrenceId, scheduledDate: '2026-12-10', daysOpen: 0 };
        const standIn = await startComplyTrainStandIn({ ...credentials, work: [occurrence] });
        const { engine } = fixedEngine({ results: [], sourceEvaluatedAt: null, notAssessedReason: 'Control S3.1 is disabled in Security Hub.' },
            { mode: 'unavailable' });
        try {
            // Act
            const result = await runWork({
                client: new ComplyTrainClient({ baseUrl: standIn.url, userAgent: 'runner-test' }),
                credentials, catalogues: [catalogue], engines: [engine], logger: silent
            });

            // Assert
            assert.equal(result.outcomes[0]?.status, 'not_assessed');
            assert.equal(standIn.reports.length, 1);
            const report = standIn.reports[0]?.report;
            assert.equal(report?.examined, 0);
            assert.equal(report?.passed, 0);
            assert.equal(report?.conclusion, 'Not assessed. Control S3.1 is disabled in Security Hub.');
            assert.equal(report?.occurrenceId, occurrenceId);
        } finally {
            await standIn.close();
        }
    });

    it('sends the engine\'s note as the conclusion of an assessed report, whether or not anything failed', async () => {
        // Arrange
        const occurrenceId = randomUUID();
        const occurrence: OccurrenceWorkItem = { ...base, kind: 'occurrence', occurrenceId, scheduledDate: '2026-12-10', daysOpen: 0 };
        const standIn = await startComplyTrainStandIn({ ...credentials, work: [occurrence] });
        const note = 'Resources the check excludes are counted as passed.';
        const { engine } = fixedEngine({ results: [{ resourceId: 'a', passed: true }], sourceEvaluatedAt: null, note },
            { mode: 'unavailable' });
        try {
            // Act
            await runWork({
                client: new ComplyTrainClient({ baseUrl: standIn.url, userAgent: 'runner-test' }),
                credentials, catalogues: [catalogue], engines: [engine], logger: silent
            });

            // Assert
            const report = standIn.reports[0]?.report;
            assert.equal(report?.examined, 1);
            assert.equal(report?.passed, 1);
            assert.equal(report?.conclusion, note);
        } finally {
            await standIn.close();
        }
    });

    it('sends no conclusion for an assessed report whose engine gave no note', async () => {
        // Arrange
        const occurrenceId = randomUUID();
        const occurrence: OccurrenceWorkItem = { ...base, kind: 'occurrence', occurrenceId, scheduledDate: '2026-12-10', daysOpen: 0 };
        const standIn = await startComplyTrainStandIn({ ...credentials, work: [occurrence] });
        const { engine } = fixedEngine({ results: [{ resourceId: 'a', passed: false }], sourceEvaluatedAt: null }, { mode: 'unavailable' });
        try {
            // Act
            await runWork({
                client: new ComplyTrainClient({ baseUrl: standIn.url, userAgent: 'runner-test' }),
                credentials, catalogues: [catalogue], engines: [engine], logger: silent
            });

            // Assert
            assert.equal(standIn.reports[0]?.report.conclusion, undefined);
        } finally {
            await standIn.close();
        }
    });

    it('routes each item by its implementation, not its control: two recipes of one control run their own checks', async () => {
        // Arrange: one cloud-neutral control with two recipes, and a route that only the control code would find.
        // ComplyTrain names a target's implementation <recipe code>.<target code>; AWS-S3.10 shares only a beginning with AWS-S3.1.
        const checksRead: string[] = [];
        const engine: CheckEngine = {
            name: 'fixed', supports: () => true, requestFresh: async () => ({ mode: 'unavailable' }),
            read: async checkId => { checksRead.push(checkId); return { results: [{ resourceId: 'a', passed: true }], sourceEvaluatedAt: null }; }
        };
        const byRecipe = {
            ...catalogue,
            routes: [
                { implementationCode: 'AWS-S3.1', checks: [{ engine: 'fixed', checkId: 'S3.1' }], targetKinds: ['aws'], scopeDimensions: [] },
                { implementationCode: 'AWS-S3.8', checks: [{ engine: 'fixed', checkId: 'S3.8' }], targetKinds: ['aws'], scopeDimensions: [] },
                { implementationCode: base.controlCode, checks: [{ engine: 'fixed', checkId: 'BY-CONTROL' }], targetKinds: ['aws'], scopeDimensions: [] }
            ]
        };
        const item = (bindingId: string, implementationCode: string): OccurrenceWorkItem => ({
            ...base, bindingId, implementationCode, kind: 'occurrence', occurrenceId: randomUUID(), scheduledDate: '2026-12-10', daysOpen: 0
        });
        const standIn = await startComplyTrainStandIn({
            ...credentials, work: [item('b-s3-1', 'AWS-S3.1'), item('b-s3-8', 'AWS-S3.8.aws-prod'), item('b-unrouted', 'AWS-S3.99'), item('b-s3-10', 'AWS-S3.10.aws-prod')]
        });
        try {
            // Act
            const result = await runWork({ client: new ComplyTrainClient({ baseUrl: standIn.url, userAgent: 'runner-test' }), credentials, catalogues: [byRecipe], engines: [engine], logger: silent });

            // Assert
            assert.deepEqual(checksRead, ['S3.1', 'S3.8']);
            assert.deepEqual(result.outcomes.map(o => o.status), ['reported', 'reported', 'not_assessed', 'not_assessed']);
            const unrouted = standIn.reports.find(r => r.bindingId === 'b-unrouted')?.report;
            assert.equal(unrouted?.conclusion,
                `Not assessed. This connector release (pack aws-security-controls 1.0.0) has no route for implementation AWS-S3.99 of control ${base.controlCode}.`);
        } finally {
            await standIn.close();
        }
    });

    it('narrows a check by the optional dimensions the target has, and only those', async () => {
        // Arrange
        const scopes: CheckScope[] = [];
        const engine: CheckEngine = {
            name: 'fixed', supports: () => true, requestFresh: async () => ({ mode: 'unavailable' }),
            read: async (_id, scope) => { scopes.push(scope); return { results: [{ resourceId: 'a', passed: true }], sourceEvaluatedAt: null }; }
        };
        const account: OccurrenceWorkItem = { ...base, bindingId: 'b-account', targetDimensions: { aws_account: '123456789012', business_unit: 'x' }, kind: 'occurrence', occurrenceId: randomUUID(), scheduledDate: '2026-12-10', daysOpen: 0 };
        const organisation: OccurrenceWorkItem = { ...base, bindingId: 'b-org', targetDimensions: {}, kind: 'occurrence', occurrenceId: randomUUID(), scheduledDate: '2026-12-10', daysOpen: 0 };
        const standIn = await startComplyTrainStandIn({ ...credentials, work: [account, organisation] });
        const optional = { ...catalogue, routes: [{ ...catalogue.routes[0]!, optionalDimensions: ['aws_account', 'region'] }] };
        try {
            // Act
            await runWork({ client: new ComplyTrainClient({ baseUrl: standIn.url, userAgent: 'runner-test' }), credentials, catalogues: [optional], engines: [engine], logger: silent });

            // Assert: the account target is narrowed to its account; the organisation-wide one is not narrowed.
            assert.deepEqual(scopes.map(s => s.dimensions), [{ aws_account: '123456789012' }, {}]);
            assert.equal(standIn.reports.length, 2);
        } finally {
            await standIn.close();
        }
    });
});
