/**
 * Splitting a target's complete vulnerability snapshot into parts the API
 * accepts.
 */

import { randomUUID } from 'node:crypto';
import type { CallOptions, ComplyTrainClient, ProducerCredentials } from './client.ts';
import {
    LIMITS, type ObservedResource, type VulnerabilitySnapshotPart, type VulnerabilitySnapshotPartResult, type VulnerabilitySource
} from './protocol.ts';
import { InvalidReportError } from './validation.ts';

/** Room for the part's own fields around its resources. */
const ENVELOPE_BYTES = 2048;

const bytes = (value: unknown): number => Buffer.byteLength(JSON.stringify(value), 'utf8');

export function vulnerabilityIdempotencyKey(snapshotId: string, part: number): string {
    return `vuln:${snapshotId}:${part}`;
}

export function newSnapshotId(): string {
    return randomUUID();
}

/**
 * The parts of one snapshot, in order, each under `maxPartBytes` serialised.
 * A resource with more vulnerabilities than fit in one part is spread over
 * several parts; ComplyTrain merges them by `resourceId`. No resources at all
 * still makes one part: an empty snapshot is how "nothing is vulnerable any
 * more" is said.
 */
export function splitSnapshot(args: {
    targetCode: string;
    source: { kind: VulnerabilitySource; evaluatedAt?: string };
    resources: ObservedResource[];
    takenAt: string;
    snapshotId?: string;
    maxPartBytes?: number;
}): VulnerabilitySnapshotPart[] {
    const snapshotId = args.snapshotId ?? newSnapshotId();
    const budget = (args.maxPartBytes ?? LIMITS.snapshotPartMaxBytes) - ENVELOPE_BYTES - bytes(args.targetCode) - bytes(args.source);
    if (budget <= 0) throw new InvalidReportError('maxPartBytes leaves no room for resources');

    const groups: ObservedResource[][] = [];
    let current: ObservedResource[] = [];
    let used = 2;

    const close = (): void => {
        if (current.length > 0) groups.push(current);
        current = [];
        used = 2;
    };
    const add = (resource: ObservedResource): void => {
        const size = bytes(resource) + 1;
        if (used + size > budget) close();
        current.push(resource);
        used += size;
    };

    for (const resource of args.resources) {
        if (bytes(resource) + 3 <= budget) {
            add(resource);
            continue;
        }
        // Too big for any part on its own: the same resource, a slice of its
        // vulnerabilities at a time.
        const shell: ObservedResource = { ...resource, vulnerabilities: [] };
        if (bytes(shell) + 3 > budget) {
            throw new InvalidReportError(`resource ${resource.resourceId} does not fit in a snapshot part even without vulnerabilities`);
        }
        // Sized by adding each vulnerability's own length (plus a comma), not
        // by serialising the growing slice again: an image can carry thousands.
        const shellBytes = bytes(shell) + 3;
        let slice: ObservedResource['vulnerabilities'] = [];
        let sliceBytes = shellBytes;
        for (const vulnerability of resource.vulnerabilities) {
            const size = bytes(vulnerability) + 1;
            if (shellBytes + size > budget) {
                throw new InvalidReportError(`a vulnerability of ${resource.resourceId} does not fit in a snapshot part`);
            }
            if (sliceBytes + size > budget) {
                add({ ...shell, vulnerabilities: slice });
                slice = [];
                sliceBytes = shellBytes;
            }
            slice.push(vulnerability);
            sliceBytes += size;
        }
        if (slice.length > 0) add({ ...shell, vulnerabilities: slice });
    }
    close();
    if (groups.length === 0) groups.push([]);
    if (groups.length > LIMITS.snapshotMaxParts) {
        throw new InvalidReportError(`the snapshot needs ${groups.length} parts; the most is ${LIMITS.snapshotMaxParts}`);
    }

    return groups.map((resources, index) => ({
        idempotencyKey: vulnerabilityIdempotencyKey(snapshotId, index + 1),
        targetCode: args.targetCode,
        snapshot: { id: snapshotId, part: index + 1, parts: groups.length, takenAt: args.takenAt },
        source: args.source,
        resources
    }));
}

/**
 * Send a complete snapshot, part by part. Every part is retried by the client;
 * a part that still fails stops the snapshot, which ComplyTrain then never
 * reconciles, and the next complete snapshot of the target supersedes it.
 */
export async function submitVulnerabilitySnapshot(
    client: ComplyTrainClient,
    credentials: ProducerCredentials,
    parts: VulnerabilitySnapshotPart[],
    call: CallOptions = {}
): Promise<VulnerabilitySnapshotPartResult> {
    let last: VulnerabilitySnapshotPartResult | null = null;
    for (const part of parts) {
        last = await client.submitVulnerabilitySnapshotPart(credentials, part, call);
    }
    if (last === null) throw new InvalidReportError('a snapshot has at least one part');
    return last;
}
