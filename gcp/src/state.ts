/**
 * The little state the connector keeps, in the install's own Firestore
 * database:
 *
 * - trigger nonces (`nonces/<sha256 of the nonce>`), so a captured trigger
 *   cannot be replayed within its timestamp window;
 * - the worker lease (`connector/lease`), so runs never overlap (a minute's
 *   poll arriving while a long run is still reading would read and report
 *   everything twice);
 * - the install's enrollment record (`connector/install`), which the
 *   Terraform module reads to fail `terraform apply` with ComplyTrain's reason.
 *
 * Every change is a single commit with a precondition (the document must not
 * exist, or must be unchanged since it was read), so two runs racing for the
 * lease cannot both win. Nonces expire through the database's TTL policy on
 * `expiresAt`; the code checks the lease's expiry itself.
 *
 * The connector keeps no deferred re-checks: Security Command Center cannot be
 * asked to scan again (see security-command-center-engine.ts), so a re-check
 * is always answered in the run that receives it.
 */

import { createHash } from 'node:crypto';
import type { FirestoreClient } from './google-clients.ts';
import { STATUS, statusCode } from './google-retry.ts';

const LEASE = 'connector/lease';
const INSTALL = 'connector/install';
/** A precondition race is retried a few times; each retry re-reads the document. */
const MAX_RACES = 5;

/** google.protobuf.Timestamp as the client library decodes it (seconds may be a string). */
interface Timestamp {
    seconds?: number | string | null;
    nanos?: number | null;
}

interface Value {
    stringValue?: string | null;
    booleanValue?: boolean | null;
    timestampValue?: Timestamp | null;
}

interface Document {
    name?: string | null;
    fields?: Record<string, Value> | null;
    updateTime?: Timestamp | null;
}

export interface InstallRecord {
    /** Which apply this answers: the module's hash of the token, API address, producer and trigger mode. */
    installKey: string;
    status: 'enrolled' | 'failed';
    /** Why it failed, for the person running Terraform. */
    reason: string | null;
    producerCode: string | null;
    secretFingerprint: string | null;
    triggerMode: string | null;
    at: string;
}

function timestamp(ms: number): Timestamp {
    return { seconds: Math.floor(ms / 1000), nanos: (ms % 1000) * 1_000_000 };
}

function epochMs(value: Timestamp | null | undefined): number | null {
    if (!value) return null;
    return Number(value.seconds ?? 0) * 1000 + Math.floor((value.nanos ?? 0) / 1_000_000);
}

function lost(error: unknown): boolean {
    const code = statusCode(error);
    return code === STATUS.ALREADY_EXISTS || code === STATUS.FAILED_PRECONDITION || code === STATUS.NOT_FOUND;
}

interface Lease {
    holder: string;
    expiresAtMs: number;
    rerun: boolean;
    updateTime: Timestamp;
}

export class ConnectorState {
    private readonly firestore: FirestoreClient;
    private readonly database: string;
    private readonly callOptions: object;

    /** `database` is the full name, `projects/<project>/databases/<id>`. */
    constructor(firestore: FirestoreClient, database: string, callOptions: object) {
        this.firestore = firestore;
        this.database = database;
        this.callOptions = callOptions;
    }

    /** True the first time a nonce is seen; false when it was used before. */
    async claimNonce(nonce: string, keepUntilMs: number): Promise<boolean> {
        // A nonce is the sender's string; its hash is always a valid document id.
        const id = createHash('sha256').update(nonce, 'utf8').digest('hex');
        return this.commitOrLose([{
            update: { name: this.path(`nonces/${id}`), fields: { expiresAt: { timestampValue: timestamp(keepUntilMs) } } },
            currentDocument: { exists: false }
        }]);
    }

    /** Take the lease until `untilMs`, unless another run holds one that has not expired. */
    async acquireLease(holder: string, untilMs: number): Promise<boolean> {
        const current = await this.lease();
        if (current !== null && current.expiresAtMs >= Date.now()) return false;
        return this.commitOrLose([{
            update: {
                name: this.path(LEASE),
                fields: { holder: { stringValue: holder }, expiresAt: { timestampValue: timestamp(untilMs) }, rerun: { booleanValue: false } }
            },
            currentDocument: current === null ? { exists: false } : { updateTime: current.updateTime }
        }]);
    }

    /**
     * Ask the run holding the lease to run once more before it lets go, for
     * work that arrived after it listed its own. False when no run holds it.
     */
    async requestRerun(): Promise<boolean> {
        for (let race = 0; race < MAX_RACES; race++) {
            const current = await this.lease();
            if (current === null || current.expiresAtMs < Date.now()) return false;
            if (current.rerun) return true;
            if (await this.commitOrLose([this.setRerun(true, current)])) return true;
        }
        throw new Error('The worker lease kept changing while asking its holder to run again');
    }

    /**
     * Let go of the lease, unless a rerun was asked for: then the request is
     * taken (cleared) and `rerun` is returned, and the holder keeps the lease
     * to run again.
     */
    async releaseLease(holder: string): Promise<'released' | 'rerun'> {
        for (let race = 0; race < MAX_RACES; race++) {
            const current = await this.lease();
            // The lease expired and another run took it: nothing of ours to release.
            if (current === null || current.holder !== holder) return 'released';
            if (current.rerun) {
                if (await this.commitOrLose([this.setRerun(false, current)])) return 'rerun';
            } else if (await this.commitOrLose([{ delete: this.path(LEASE), currentDocument: { updateTime: current.updateTime } }])) {
                return 'released';
            }
        }
        throw new Error('The worker lease kept changing while letting go of it');
    }

    /** Give the lease up regardless of a rerun request, which the caller then answers another way. */
    async dropLease(holder: string): Promise<void> {
        for (let race = 0; race < MAX_RACES; race++) {
            const current = await this.lease();
            if (current === null || current.holder !== holder) return;
            if (await this.commitOrLose([{ delete: this.path(LEASE), currentDocument: { updateTime: current.updateTime } }])) return;
        }
        throw new Error('The worker lease kept changing while giving it up');
    }

    /** Record the outcome of the install's enrollment step, for the Terraform module to read. */
    async recordInstall(record: InstallRecord): Promise<void> {
        const text = (value: string | null): Value => ({ stringValue: value ?? '' });
        await this.firestore.commit({
            database: this.database,
            writes: [{
                update: {
                    name: this.path(INSTALL),
                    fields: {
                        installKey: text(record.installKey),
                        status: text(record.status),
                        reason: text(record.reason),
                        producerCode: text(record.producerCode),
                        secretFingerprint: text(record.secretFingerprint),
                        triggerMode: text(record.triggerMode),
                        at: text(record.at)
                    }
                }
            }]
        }, this.callOptions);
    }

    private path(document: string): string {
        return `${this.database}/documents/${document}`;
    }

    private setRerun(rerun: boolean, current: Lease) {
        return {
            update: { name: this.path(LEASE), fields: { rerun: { booleanValue: rerun } } },
            updateMask: { fieldPaths: ['rerun'] },
            currentDocument: { updateTime: current.updateTime }
        };
    }

    private async lease(): Promise<Lease | null> {
        let document: Document;
        try {
            [document] = await this.firestore.getDocument({ name: this.path(LEASE) }, this.callOptions) as unknown as [Document];
        } catch (error) {
            if (statusCode(error) === STATUS.NOT_FOUND) return null;
            throw error;
        }
        const fields = document.fields ?? {};
        const expiresAtMs = epochMs(fields['expiresAt']?.timestampValue);
        if (!document.updateTime || expiresAtMs === null) throw new Error(`The worker lease document ${document.name ?? LEASE} is not one the connector wrote`);
        return {
            holder: fields['holder']?.stringValue ?? '',
            expiresAtMs,
            rerun: fields['rerun']?.booleanValue === true,
            updateTime: document.updateTime
        };
    }

    /** True when the commit applied; false when its precondition failed because another run changed the document first. */
    private async commitOrLose(writes: object[]): Promise<boolean> {
        try {
            await this.firestore.commit({ database: this.database, writes }, this.callOptions);
            return true;
        } catch (error) {
            if (lost(error)) return false;
            throw error;
        }
    }
}
