/**
 * The little state the connector keeps, in one Table storage table of its
 * install:
 *
 * - trigger nonces, so a captured trigger cannot be replayed within its
 *   timestamp window;
 * - the worker lease, so runs never overlap (a minute's poll arriving while a
 *   long run is still reading would read and report everything twice);
 * - the re-checks waiting for a fresh evaluation, so a later run neither asks
 *   Azure again nor forgets them.
 *
 * Table storage has no conditional writes on values, only on an entity's
 * ETag: every change of the lease reads it, decides, and writes back only if
 * nobody changed it in between, or reads again. Table storage also has no
 * expiry, so each entity carries its own and the code checks it; the worker
 * deletes expired nonces as it goes.
 */

import { RestError } from '@azure/core-rest-pipeline';
import { odata, type TableClient } from '@azure/data-tables';
import { createHash, randomUUID } from 'node:crypto';

const CONNECTOR = 'connector';
const LEASE = 'lease';
const NONCES = 'nonce';
const PENDING = 'pending-recheck';
/** How often an ETag race is tried again before giving up. Two runs race at most; five is generous. */
const MAX_RACES = 5;

/** A group of re-checks deferred together: requested at `notBefore`, to be read after `readAfter`. */
export interface PendingSet {
    /** The set's row in the table, kept while the set changes. */
    id: string;
    recheckRequestIds: string[];
    notBefore: string;
    readAfter: string;
    /** After this, ComplyTrain no longer waits for an answer, ISO 8601. */
    expiresAt: string;
}

interface LeaseEntity {
    holder: string;
    expiresAt: number;
    rerun: boolean;
}

export function statusOf(error: unknown): number | null {
    return error instanceof RestError && typeof error.statusCode === 'number' ? error.statusCode : null;
}

/** A nonce may hold characters a row key cannot (`/`, `\`, `#`, `?`); its hash cannot. */
function nonceKey(nonce: string): string {
    return createHash('sha256').update(nonce, 'utf8').digest('hex');
}

export class ConnectorState {
    private readonly table: TableClient;

    constructor(table: TableClient) {
        this.table = table;
    }

    /** True the first time a nonce is seen; false when it was used before. */
    async claimNonce(nonce: string, keepUntilMs: number): Promise<boolean> {
        try {
            await this.table.createEntity({ partitionKey: NONCES, rowKey: nonceKey(nonce), keepUntil: new Date(keepUntilMs) });
            return true;
        } catch (error) {
            if (statusOf(error) === 409) return false;
            throw error;
        }
    }

    /** Delete the nonces whose triggers can no longer pass the timestamp check. Returns how many. */
    async pruneNonces(nowMs: number = Date.now()): Promise<number> {
        let deleted = 0;
        // An Edm.DateTime property, so the comparison is between values of one type, as Table storage requires.
        const expired = this.table.listEntities<{ keepUntil: Date }>({
            queryOptions: { filter: odata`PartitionKey eq ${NONCES} and keepUntil lt ${new Date(nowMs)}`, select: ['keepUntil'] }
        });
        for await (const entity of expired) {
            if (!entity.rowKey) continue;
            try {
                await this.table.deleteEntity(NONCES, entity.rowKey, { etag: entity.etag });
                deleted++;
            } catch (error) {
                // Another run deleted it first.
                if (statusOf(error) !== 404 && statusOf(error) !== 412) throw error;
            }
        }
        return deleted;
    }

    private async readLease(): Promise<(LeaseEntity & { etag: string }) | null> {
        try {
            const entity = await this.table.getEntity<LeaseEntity>(CONNECTOR, LEASE);
            return { holder: entity.holder, expiresAt: entity.expiresAt, rerun: entity.rerun === true, etag: entity.etag };
        } catch (error) {
            if (statusOf(error) === 404) return null;
            throw error;
        }
    }

    private writeLease(lease: LeaseEntity, etag: string): Promise<unknown> {
        return this.table.updateEntity({ partitionKey: CONNECTOR, rowKey: LEASE, ...lease }, 'Replace', { etag });
    }

    /** Take the lease until `untilMs`, unless another run holds one that has not expired. */
    async acquireLease(holder: string, untilMs: number): Promise<boolean> {
        const fresh: LeaseEntity = { holder, expiresAt: untilMs, rerun: false };
        for (let race = 0; race < MAX_RACES; race++) {
            const current = await this.readLease();
            try {
                if (current === null) {
                    await this.table.createEntity({ partitionKey: CONNECTOR, rowKey: LEASE, ...fresh });
                    return true;
                }
                if (current.expiresAt >= Date.now()) return false;
                await this.writeLease(fresh, current.etag);
                return true;
            } catch (error) {
                // Another run created or took it between the read and the write: look again.
                if (statusOf(error) !== 409 && statusOf(error) !== 412) throw error;
            }
        }
        return false;
    }

    /**
     * Ask the run holding the lease to run once more before it lets go, for
     * work that arrived after it listed its own. False when no run holds it.
     */
    async requestRerun(): Promise<boolean> {
        for (let race = 0; race < MAX_RACES; race++) {
            const current = await this.readLease();
            if (current === null || current.expiresAt < Date.now()) return false;
            if (current.rerun) return true;
            try {
                await this.writeLease({ holder: current.holder, expiresAt: current.expiresAt, rerun: true }, current.etag);
                return true;
            } catch (error) {
                if (statusOf(error) !== 404 && statusOf(error) !== 412) throw error;
            }
        }
        throw new Error('The worker lease kept changing while a rerun was asked for');
    }

    /**
     * Let go of the lease, unless a rerun was asked for: then the request is
     * taken (cleared) and `rerun` is returned, and the holder keeps the lease
     * to run again.
     */
    async releaseLease(holder: string): Promise<'released' | 'rerun'> {
        for (let race = 0; race < MAX_RACES; race++) {
            const current = await this.readLease();
            // The lease expired and another run took it: nothing of ours to release.
            if (current === null || current.holder !== holder) return 'released';
            try {
                if (current.rerun) {
                    await this.writeLease({ holder, expiresAt: current.expiresAt, rerun: false }, current.etag);
                    return 'rerun';
                }
                await this.table.deleteEntity(CONNECTOR, LEASE, { etag: current.etag });
                return 'released';
            } catch (error) {
                // A rerun was asked for between the read and the write: look again.
                if (statusOf(error) !== 404 && statusOf(error) !== 412) throw error;
            }
        }
        throw new Error('The worker lease kept changing while it was released');
    }

    /** Give the lease up regardless of a rerun request, which the caller then answers another way. */
    async dropLease(holder: string): Promise<void> {
        for (let race = 0; race < MAX_RACES; race++) {
            const current = await this.readLease();
            if (current === null || current.holder !== holder) return;
            try {
                await this.table.deleteEntity(CONNECTOR, LEASE, { etag: current.etag });
                return;
            } catch (error) {
                if (statusOf(error) === 404) return;
                if (statusOf(error) !== 412) throw error;
            }
        }
        throw new Error('The worker lease kept changing while it was dropped');
    }

    /**
     * The re-checks still waiting. Sets ComplyTrain no longer waits for are
     * deleted here, since nothing else would. Read and written only under the
     * lease.
     */
    async pendingRechecks(): Promise<PendingSet[]> {
        const sets: PendingSet[] = [];
        const expired: string[] = [];
        const now = Date.now();
        const rows = this.table.listEntities<{ value: string }>({ queryOptions: { filter: odata`PartitionKey eq ${PENDING}` } });
        for await (const row of rows) {
            if (!row.rowKey) continue;
            const set: PendingSet = { ...JSON.parse(row.value) as Omit<PendingSet, 'id'>, id: row.rowKey };
            if (Date.parse(set.expiresAt) > now && set.recheckRequestIds.length > 0) sets.push(set);
            else expired.push(row.rowKey);
        }
        for (const id of expired) await this.deletePending(id);
        return sets.sort((a, b) => a.notBefore.localeCompare(b.notBefore) || a.id.localeCompare(b.id));
    }

    private async deletePending(id: string): Promise<void> {
        try {
            await this.table.deleteEntity(PENDING, id);
        } catch (error) {
            if (statusOf(error) !== 404) throw error;
        }
    }

    /**
     * Make the stored sets these: one row per set, so no single value grows
     * past Table storage's 64 KiB property limit however many re-checks wait.
     * `previous` is what `pendingRechecks` answered, so only changes are written.
     */
    async savePendingRechecks(sets: PendingSet[], previous: PendingSet[]): Promise<void> {
        const live = sets.filter(set => set.recheckRequestIds.length > 0);
        const before = new Map(previous.map(set => [set.id, JSON.stringify(set)]));
        const keep = new Set(live.map(set => set.id));
        for (const set of live) {
            if (before.get(set.id) === JSON.stringify(set)) continue;
            const { id, ...value } = set;
            await this.table.upsertEntity({ partitionKey: PENDING, rowKey: id, value: JSON.stringify(value) }, 'Replace');
        }
        for (const set of previous) {
            if (!keep.has(set.id)) await this.deletePending(set.id);
        }
    }
}

export function newPendingSetId(): string {
    return randomUUID();
}
