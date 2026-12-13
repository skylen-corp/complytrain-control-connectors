import { strict as assert } from 'node:assert';
import { describe, it } from 'node:test';
import { combineReadings, idempotencyKeyFor } from '../src/runner.ts';
import type { OccurrenceWorkItem, RecheckWorkItem } from '../src/protocol.ts';

const base = {
    bindingId: 'b1', controlCode: 'AWS-S3-1', controlName: 'n', objective: null, implementationCode: 'i', implementationName: 'n',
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
