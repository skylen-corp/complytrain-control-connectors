/**
 * The connector's credentials, kept in the install's Secret Manager secret.
 *
 * The Terraform module writes the secret's first version holding only the
 * single-use enrollment token: `{"enrollmentToken":"ctet_…"}`. Enrolling
 * exchanges the token for the signing secret and adds a version holding the
 * credentials; the connector always reads the latest version. The module's
 * token version stays as Terraform wrote it, spent: Terraform owns it, and the
 * connector never changes a version it did not add.
 *
 * Applying a new token adds a new token version, and the next run enrolls
 * again. That is how a connector is moved to another trigger mode, or
 * re-connected after its secret was revoked in ComplyTrain.
 */

import type { SecretManagerServiceClient } from '@google-cloud/secret-manager';
import {
    ComplyTrainApiError, PROTOCOL_VERSION, fingerprintSecret,
    type ComplyTrainClient, type Logger, type ProducerCredentials
} from '@complytrain/control-connector-core';
import { STATUS, statusCode } from './google-retry.ts';

export type TriggerMode = 'webhook' | 'poll';

const ENROLLMENT_TOKEN = /^ctet_[A-Za-z0-9_-]{43}$/;

/** What a person is told to do with a new token; the connector is installed with Terraform only. */
export const APPLY_NEW_TOKEN = 'set the module\'s enrollment_token to it, then run terraform apply';
export const APPLY_NEW_TOKEN_AND_MODE = 'set the module\'s enrollment_token to it and trigger_mode to the new mode together, then run terraform apply';

export interface EnrolledCredentials {
    producerCode: string;
    secret: string;
    secretFingerprint: string;
    triggerMode: TriggerMode;
    /** The trigger URL registered with ComplyTrain, in webhook mode. Triggers are verified against its path. */
    triggerUrl: string | null;
    enrolledAt: string;
}

/** The token, and why ComplyTrain refused it if it did, so a refused token is not presented every minute. */
interface PendingEnrollment {
    enrollmentToken: string;
    refused?: { status: number; code: string | null; message: string; at: string };
}

type StoredValue =
    | { kind: 'enrolled'; credentials: EnrolledCredentials; version: string }
    | { kind: 'pending'; pending: PendingEnrollment; version: string }
    | { kind: 'empty' };

export type Enrollment =
    | { status: 'enrolled'; credentials: EnrolledCredentials; enrolledNow: boolean }
    /** ComplyTrain refused the token; only a new token helps. */
    | { status: 'refused'; message: string }
    /** No token and no credentials: the secret's versions were disabled or destroyed by hand. */
    | { status: 'missing'; message: string };

export interface EnrollmentContext {
    complyTrain: ComplyTrainClient;
    store: CredentialStore;
    /** The organisation id, or the host project id when the install names no organisation. */
    accountId: string;
    connectorVersion: string;
    triggerMode: TriggerMode;
    /** The receiver's URL, in webhook mode. */
    triggerUrl: string | null;
    /** The producer code the connector was installed with, compared with the code ComplyTrain answers. */
    expectedProducerCode: string;
    logger: Logger;
}

export function producerCredentials(enrolled: EnrolledCredentials): ProducerCredentials {
    return { producerCode: enrolled.producerCode, secret: enrolled.secret };
}

function parseStored(raw: string, version: string): StoredValue {
    const value = JSON.parse(raw) as Record<string, unknown>;
    if (typeof value['producerCode'] === 'string' && typeof value['secret'] === 'string') {
        return { kind: 'enrolled', credentials: value as unknown as EnrolledCredentials, version };
    }
    if (typeof value['enrollmentToken'] === 'string') {
        return { kind: 'pending', pending: value as unknown as PendingEnrollment, version };
    }
    return { kind: 'empty' };
}

export class CredentialStore {
    private readonly secretManager: SecretManagerServiceClient;
    private readonly secretName: string;
    private readonly callOptions: object;

    /** `secretName` is the full name, `projects/<project>/secrets/<id>`. */
    constructor(secretManager: SecretManagerServiceClient, secretName: string, callOptions: object) {
        this.secretManager = secretManager;
        this.secretName = secretName;
        this.callOptions = callOptions;
    }

    async read(): Promise<StoredValue> {
        try {
            const [answer] = await this.secretManager.accessSecretVersion({ name: `${this.secretName}/versions/latest` }, this.callOptions);
            const data = answer.payload?.data;
            if (!data || !answer.name) return { kind: 'empty' };
            const text = typeof data === 'string' ? data : Buffer.from(data).toString('utf8');
            return parseStored(text, answer.name);
        } catch (error) {
            // No version yet (NOT_FOUND), or the latest one was disabled or destroyed (FAILED_PRECONDITION).
            const code = statusCode(error);
            if (code === STATUS.NOT_FOUND || code === STATUS.FAILED_PRECONDITION) return { kind: 'empty' };
            throw error;
        }
    }

    /**
     * Add what became of the token as the latest version, only if the latest
     * version is still the one holding that token. An apply may have added a
     * new token since this run read the old one, and the new token must not be
     * lost.
     */
    async replaceToken(token: string, version: string, value: EnrolledCredentials | PendingEnrollment): Promise<boolean> {
        const current = await this.read();
        if (current.kind !== 'pending' || current.version !== version || current.pending.enrollmentToken !== token) return false;
        await this.secretManager.addSecretVersion({
            parent: this.secretName,
            payload: { data: Buffer.from(JSON.stringify(value), 'utf8') }
        }, this.callOptions);
        return true;
    }

    /** The enrolled credentials, or null. */
    async enrolled(): Promise<EnrolledCredentials | null> {
        const stored = await this.read();
        return stored.kind === 'enrolled' ? stored.credentials : null;
    }
}

/**
 * The credentials, enrolling first when the secret holds a token.
 *
 * A refusal from ComplyTrain (the token was used, revoked or expired, the
 * producer is disabled, ...) is written next to the token, so later runs
 * report it without presenting the token again. A failure to reach
 * ComplyTrain is thrown: the next run tries again.
 *
 * Call it only while holding the worker lease: two runs presenting the same
 * single-use token at once would have one of them refused.
 */
export async function ensureEnrolled(context: EnrollmentContext): Promise<Enrollment> {
    const store = context.store;
    const stored = await store.read();
    if (stored.kind === 'enrolled') return { status: 'enrolled', credentials: stored.credentials, enrolledNow: false };
    if (stored.kind === 'empty') {
        return { status: 'missing', message: `The connector's secret holds neither credentials nor an enrollment token. Issue a new enrollment token in ComplyTrain and ${APPLY_NEW_TOKEN}.` };
    }

    const { enrollmentToken, refused } = stored.pending;
    if (refused) return { status: 'refused', message: refusalMessage(refused) };
    if (!ENROLLMENT_TOKEN.test(enrollmentToken)) {
        const invalid = { status: 400, code: 'TOKEN_MALFORMED', message: 'The enrollment_token variable is not an enrollment token (ctet_ followed by 43 characters).', at: new Date().toISOString() };
        await store.replaceToken(enrollmentToken, stored.version, { enrollmentToken, refused: invalid });
        return { status: 'refused', message: refusalMessage(invalid) };
    }

    try {
        const answer = await context.complyTrain.enroll({
            token: enrollmentToken,
            cloud: { provider: 'gcp', accountId: context.accountId },
            connector: { platform: 'gcp', version: context.connectorVersion, protocolVersion: PROTOCOL_VERSION },
            ...(context.triggerMode === 'webhook' && context.triggerUrl ? { triggerUrl: context.triggerUrl } : {})
        });
        if (fingerprintSecret(answer.secret) !== answer.secretFingerprint) {
            throw new Error('ComplyTrain\'s enrollment answer is inconsistent: the secret does not match its fingerprint');
        }
        if (answer.producerCode !== context.expectedProducerCode) {
            context.logger.warn('ComplyTrain enrolled this connector as a different producer than the one it was installed with', {
                producerCode: answer.producerCode, variable: context.expectedProducerCode
            });
        }
        const credentials: EnrolledCredentials = {
            producerCode: answer.producerCode,
            secret: answer.secret,
            secretFingerprint: answer.secretFingerprint,
            triggerMode: answer.triggerMode,
            triggerUrl: answer.triggerMode === 'webhook' ? context.triggerUrl : null,
            enrolledAt: new Date().toISOString()
        };
        if (!await store.replaceToken(enrollmentToken, stored.version, credentials)) {
            throw new Error('The enrollment token in the connector\'s secret changed while it enrolled; the next run uses the new one');
        }
        context.logger.info('Enrolled with ComplyTrain', {
            producerCode: credentials.producerCode, triggerMode: credentials.triggerMode, secretFingerprint: credentials.secretFingerprint
        });
        return { status: 'enrolled', credentials, enrolledNow: true };
    } catch (error) {
        if (error instanceof ComplyTrainApiError && !error.retryable) {
            const refusal = { status: error.status, code: error.code, message: error.message, at: new Date().toISOString() };
            await store.replaceToken(enrollmentToken, stored.version, { enrollmentToken, refused: refusal });
            context.logger.error('ComplyTrain refused the enrollment token', { status: error.status, code: error.code });
            return { status: 'refused', message: refusalMessage(refusal) };
        }
        throw error;
    }
}

function refusalMessage(refused: NonNullable<PendingEnrollment['refused']>): string {
    return `ComplyTrain refused the enrollment token at ${refused.at} (${refused.code ?? `HTTP ${refused.status}`}): ${refused.message} `
        + `Issue a new enrollment token in ComplyTrain and ${APPLY_NEW_TOKEN}.`;
}
