import { strict as assert } from 'node:assert';
import { describe, it } from 'node:test';
import type { ObservedResource, ObservedVulnerability } from '../src/protocol.ts';
import { splitSnapshot } from '../src/snapshot.ts';
import { assertVulnerabilitySnapshotPart, InvalidReportError } from '../src/validation.ts';

const vulnerability = (n: number): ObservedVulnerability => ({
    id: `CVE-2026-${String(n).padStart(4, '0')}`,
    severity: 'medium',
    package: { name: `package-${n}`, version: '1.0.0', ecosystem: 'npm' }
});

const resource = (id: string, vulnerabilities: number): ObservedResource => ({
    resourceId: id,
    resourceType: 'aws_ecr_image',
    vulnerabilities: Array.from({ length: vulnerabilities }, (_, i) => vulnerability(i))
});

const source = { kind: 'aws_inspector' as const };
const takenAt = '2026-12-10T10:00:00Z';

describe('splitting a snapshot', () => {
    it('sends an empty snapshot as one empty part, which says nothing is vulnerable', () => {
        // Act
        const parts = splitSnapshot({ targetCode: 'aws-prod', source, resources: [], takenAt, snapshotId: 'snapshot-empty' });

        // Assert
        assert.deepEqual(parts, [{
            idempotencyKey: 'vuln:snapshot-empty:1',
            targetCode: 'aws-prod',
            snapshot: { id: 'snapshot-empty', part: 1, parts: 1, takenAt },
            source,
            resources: []
        }]);
    });

    it('keeps a small snapshot in one part', () => {
        const parts = splitSnapshot({ targetCode: 'aws-prod', source, resources: [resource('r1', 3), resource('r2', 2)], takenAt });
        assert.equal(parts.length, 1);
        assert.equal(parts[0]?.resources.length, 2);
        assert.match(parts[0]?.snapshot.id ?? '', /^[0-9a-f-]{36}$/);
    });

    it('splits by size, every part valid, numbered, and nothing lost or repeated', () => {
        // Arrange
        const resources = [resource('small-1', 2), resource('huge', 400), resource('small-2', 5), resource('medium', 60)];

        // Act
        const parts = splitSnapshot({ targetCode: 'aws-prod', source, resources, takenAt, snapshotId: 'snapshot-0002', maxPartBytes: 12_000 });

        // Assert
        assert.ok(parts.length > 3);
        parts.forEach((p, i) => {
            assert.equal(p.snapshot.part, i + 1);
            assert.equal(p.snapshot.parts, parts.length);
            assert.equal(p.idempotencyKey, `vuln:snapshot-0002:${i + 1}`);
            assert.ok(Buffer.byteLength(JSON.stringify(p)) <= 12_000, `part ${i + 1} is ${Buffer.byteLength(JSON.stringify(p))} bytes`);
            assertVulnerabilitySnapshotPart(p);
        });
        const sent = new Map<string, string[]>();
        for (const p of parts) for (const r of p.resources) sent.set(r.resourceId, [...(sent.get(r.resourceId) ?? []), ...r.vulnerabilities.map(v => v.id)]);
        for (const r of resources) assert.deepEqual(sent.get(r.resourceId), r.vulnerabilities.map(v => v.id), r.resourceId);
    });

    it('refuses a single vulnerability bigger than a part', () => {
        const giant: ObservedResource = { ...resource('r', 0), vulnerabilities: [{ ...vulnerability(1), title: 'x'.repeat(9000) }] };
        assert.throws(() => splitSnapshot({ targetCode: 't', source, resources: [giant], takenAt, maxPartBytes: 8000 }), InvalidReportError);
    });
});
