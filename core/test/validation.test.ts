import { strict as assert } from 'node:assert';
import { describe, it } from 'node:test';
import { LIMITS, type ControlReport, type VulnerabilitySnapshotPart } from '../src/protocol.ts';
import { assertControlReport, assertVulnerabilitySnapshotPart, boundFindings, InvalidReportError } from '../src/validation.ts';

const report = (overrides: Partial<ControlReport> = {}): ControlReport => ({
    idempotencyKey: 'occurrence:5c0f6e1e-8d55-4b4f-9a3c-0d2b7a8e6f10',
    periodEnd: '2026-12-10',
    examined: 10,
    passed: 9,
    ...overrides
});

const part = (overrides: Partial<VulnerabilitySnapshotPart> = {}): VulnerabilitySnapshotPart => ({
    idempotencyKey: 'vuln:snapshot-0001:1',
    targetCode: 'aws-prod',
    snapshot: { id: 'snapshot-0001', part: 1, parts: 1, takenAt: '2026-12-10T10:00:00Z' },
    source: { kind: 'aws_inspector' },
    resources: [{
        resourceId: 'arn:aws:ecr:eu-west-1:123456789012:repository/app/sha256:ab',
        resourceType: 'aws_ecr_image',
        imageDigest: `sha256:${'a'.repeat(64)}`,
        tags: { product: 'app', version: '1.2.3' },
        vulnerabilities: [{
            id: 'CVE-2026-1234', aliases: ['GHSA-abcd-efgh-ijkl'], severity: 'high', cvssScore: 7.5,
            package: { name: 'openssl', version: '3.0.1', ecosystem: 'deb', fixedVersion: '3.0.2' }
        }]
    }],
    ...overrides
});

describe('control report checks', () => {
    it('accepts a report the API accepts', () => {
        assert.doesNotThrow(() => assertControlReport(report({
            periodStart: '2026-12-01', findings: [{ resource: 'r1' }], conclusion: 'x',
            sourceEvaluatedAt: '2026-12-10T09:00:00.000Z'
        })));
        assert.doesNotThrow(() => assertControlReport(report({ examined: 0, passed: 0 })));
    });

    it('refuses what the API would record as a rejection', () => {
        const cases: Array<[string, Partial<ControlReport>]> = [
            ['short key', { idempotencyKey: 'short' }],
            ['key with a space', { idempotencyKey: 'occurrence: 1234' }],
            ['impossible date', { periodEnd: '2026-02-31' }],
            ['start after end', { periodStart: '2026-12-11' }],
            ['negative count', { examined: -1 }],
            ['fractional count', { passed: 1.5 }],
            ['count over the maximum', { examined: LIMITS.maxReportedCount + 1, passed: 0 }],
            ['passed over examined', { examined: 1, passed: 2 }],
            ['too many findings', { findings: Array.from({ length: 501 }, () => ({})) }],
            ['a finding too long', { findings: [{ detail: 'x'.repeat(2000) }] }],
            ['occurrence not a uuid', { occurrenceId: 'occ-1' }],
            ['recheck not a uuid', { recheckRequestId: 'r-1' }],
            ['both answered', { occurrenceId: '5c0f6e1e-8d55-4b4f-9a3c-0d2b7a8e6f10', recheckRequestId: '5c0f6e1e-8d55-4b4f-9a3c-0d2b7a8e6f11' }],
            ['source time not ISO', { sourceEvaluatedAt: 'yesterday' }],
            ['conclusion too long', { conclusion: 'x'.repeat(4001) }]
        ];
        for (const [name, overrides] of cases) {
            assert.throws(() => assertControlReport(report(overrides)), InvalidReportError, name);
        }
    });
});

describe('vulnerability snapshot part checks', () => {
    it('accepts a part the API accepts, and an empty snapshot', () => {
        assert.doesNotThrow(() => assertVulnerabilitySnapshotPart(part()));
        assert.doesNotThrow(() => assertVulnerabilitySnapshotPart(part({ resources: [] })));
    });

    it('refuses malformed parts', () => {
        const withVulnerability = (v: Record<string, unknown>): Partial<VulnerabilitySnapshotPart> => {
            const base = part();
            const resource = base.resources[0]!;
            return { resources: [{ ...resource, vulnerabilities: [{ ...resource.vulnerabilities[0]!, ...v }] }] };
        };
        const withResource = (r: Record<string, unknown>): Partial<VulnerabilitySnapshotPart> => ({ resources: [{ ...part().resources[0]!, ...r }] });
        const cases: Array<[string, Partial<VulnerabilitySnapshotPart>]> = [
            ['part past parts', { snapshot: { id: 'snapshot-0001', part: 2, parts: 1, takenAt: '2026-12-10T10:00:00Z' } }],
            ['too many parts', { snapshot: { id: 'snapshot-0001', part: 1, parts: 1001, takenAt: '2026-12-10T10:00:00Z' } }],
            ['snapshot id short', { snapshot: { id: 'snap', part: 1, parts: 1, takenAt: '2026-12-10T10:00:00Z' } }],
            ['taken at not ISO', { snapshot: { id: 'snapshot-0001', part: 1, parts: 1, takenAt: '10 Dec' } }],
            ['unknown source', { source: { kind: 'qualys' as never } }],
            ['digest not sha256', withResource({ imageDigest: 'sha1:abc' })],
            ['empty resource id', withResource({ resourceId: '' })],
            ['too many tags', withResource({ tags: Object.fromEntries(Array.from({ length: 51 }, (_, i) => [`k${i}`, 'v'])) })],
            ['tag value too long', withResource({ tags: { k: 'v'.repeat(257) } })],
            ['bad vulnerability id', withVulnerability({ id: 'not an id' })],
            ['bad alias', withVulnerability({ aliases: ['ok-alias', '<script>'] })],
            ['unknown severity', withVulnerability({ severity: 'severe' })],
            ['cvss over 10', withVulnerability({ cvssScore: 10.1 })],
            ['package without version', withVulnerability({ package: { name: 'openssl', version: '' } })]
        ];
        for (const [name, overrides] of cases) {
            assert.throws(() => assertVulnerabilitySnapshotPart(part(overrides)), InvalidReportError, name);
        }
    });
});

describe('bounding findings', () => {
    it('keeps a list that fits unchanged', () => {
        const findings = [{ resource: 'a', detail: 'b' }];
        assert.deepEqual(boundFindings(findings), findings);
    });

    it('keeps the maximum, the last place counting the rest', () => {
        // Act
        const bounded = boundFindings(Array.from({ length: 1200 }, (_, i) => ({ resource: `r${i}` })));

        // Assert
        assert.equal(bounded.length, LIMITS.maxFindings);
        assert.deepEqual(bounded[LIMITS.maxFindings - 2], { resource: 'r498' });
        assert.deepEqual(bounded[LIMITS.maxFindings - 1], { detail: '701 more findings are not listed' });
    });

    it('shortens a finding until it fits, also when escaping lengthens it', () => {
        for (const filler of ['x', '"', '\u0001']) {
            const [shortened] = boundFindings([{ detail: filler.repeat(5000) }]);
            assert.ok(JSON.stringify(shortened).length < LIMITS.maxFindingChars, JSON.stringify(filler));
            assert.equal(shortened?.['truncated'], true);
        }
        assert.doesNotThrow(() => assertControlReport(report({ findings: boundFindings([{ detail: '"'.repeat(9000) }]) })));
    });
});
