/**
 * The connector's credentials, kept in the install's Secrets Manager secret.
 *
 * The stack (or the Terraform module) creates the secret holding only the
 * single-use enrollment token from the install link:
 * `{"enrollmentToken":"ctet_…"}`. The first run exchanges the token for the
 * signing secret and replaces the secret's value with the credentials; the
 * token is spent and kept nowhere.
 *
 * Applying a new token writes the token back into the secret, and the next run
 * enrolls again. That is how a connector is moved to another trigger mode, or
 * re-connected after its secret was revoked in ComplyTrain.
 */

import {
    GetSecretValueCommand, PutSecretValueCommand, ResourceNotFoundException, type SecretsManagerClient
} from '@aws-sdk/client-secrets-manager';
import {
    ComplyTrainApiError, PROTOCOL_VERSION, fingerprintSecret,
    type ComplyTrainClient, type Logger, type ProducerCredentials
} from '@complytrain/control-connector-core';
import { installerWording, type Installer } from './installer.ts';

export type TriggerMode = 'webhook' | 'poll';

const ENROLLMENT_TOKEN = /^ctet_[A-Za-z0-9_-]{43}$/;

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

type StoredValue = { kind: 'enrolled'; credentials: EnrolledCredentials } | { kind: 'pending'; pending: PendingEnrollment } | { kind: 'empty' };

export type Enrollment =
    | { status: 'enrolled'; credentials: EnrolledCredentials; enrolledNow: boolean }
    /** ComplyTrain refused the token; only a new token helps. */
    | { status: 'refused'; message: string }
    /** No token and no credentials: the secret was emptied by hand. */
    | { status: 'missing'; message: string };

export interface EnrollmentContext {
    complyTrain: ComplyTrainClient;
    secretsManager: SecretsManagerClient;
    secretId: string;
    accountId: string;
    connectorVersion: string;
    triggerMode: TriggerMode;
    /** The Function URL, in webhook mode. */
    triggerUrl: string | null;
    /** The producer code the connector was installed with, compared with the code ComplyTrain answers. */
    expectedProducerCode: string;
    /** Names the setting a new token goes into, in the messages. */
    installer: Installer;
    logger: Logger;
}

export function producerCredentials(enrolled: EnrolledCredentials): ProducerCredentials {
    return { producerCode: enrolled.producerCode, secret: enrolled.secret };
}

function parseStored(raw: string): StoredValue {
    const value = JSON.parse(raw) as Record<string, unknown>;
    if (typeof value['producerCode'] === 'string' && typeof value['secret'] === 'string') {
        return { kind: 'enrolled', credentials: value as unknown as EnrolledCredentials };
    }
    if (typeof value['enrollmentToken'] === 'string') {
        return { kind: 'pending', pending: value as unknown as PendingEnrollment };
    }
    return { kind: 'empty' };
}

export class CredentialStore {
    private readonly secretsManager: SecretsManagerClient;
    private readonly secretId: string;

    constructor(secretsManager: SecretsManagerClient, secretId: string) {
        this.secretsManager = secretsManager;
        this.secretId = secretId;
    }

    async read(): Promise<StoredValue> {
        try {
            const answer = await this.secretsManager.send(new GetSecretValueCommand({ SecretId: this.secretId }));
            return answer.SecretString ? parseStored(answer.SecretString) : { kind: 'empty' };
        } catch (error) {
            // A secret created without a value has no AWSCURRENT version yet.
            if (error instanceof ResourceNotFoundException) return { kind: 'empty' };
            throw error;
        }
    }

    /**
     * Replace the token with what became of it, only if the secret still
     * holds that token. An update may have written a new token since this
     * run read the old one, and the new token must not be lost.
     */
    async replaceToken(token: string, value: EnrolledCredentials | PendingEnrollment): Promise<boolean> {
        const current = await this.read();
        if (current.kind !== 'pending' || current.pending.enrollmentToken !== token) return false;
        await this.secretsManager.send(new PutSecretValueCommand({ SecretId: this.secretId, SecretString: JSON.stringify(value) }));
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
    const store = new CredentialStore(context.secretsManager, context.secretId);
    const wording = installerWording(context.installer);
    const stored = await store.read();
    if (stored.kind === 'enrolled') return { status: 'enrolled', credentials: stored.credentials, enrolledNow: false };
    if (stored.kind === 'empty') {
        return { status: 'missing', message: `The connector's secret holds neither credentials nor an enrollment token. Issue a new enrollment token in ComplyTrain and ${wording.applyNewToken}.` };
    }

    const { enrollmentToken, refused } = stored.pending;
    if (refused) return { status: 'refused', message: refusalMessage(refused, context.installer) };
    if (!ENROLLMENT_TOKEN.test(enrollmentToken)) {
        const invalid = { status: 400, code: 'TOKEN_MALFORMED', message: `${wording.tokenSetting} is not an enrollment token (ctet_ followed by 43 characters).`, at: new Date().toISOString() };
        await store.replaceToken(enrollmentToken, { enrollmentToken, refused: invalid });
        return { status: 'refused', message: refusalMessage(invalid, context.installer) };
    }

    try {
        const answer = await context.complyTrain.enroll({
            token: enrollmentToken,
            cloud: { provider: 'aws', accountId: context.accountId },
            connector: { platform: 'aws', version: context.connectorVersion, protocolVersion: PROTOCOL_VERSION },
            ...(context.triggerMode === 'webhook' && context.triggerUrl ? { triggerUrl: context.triggerUrl } : {})
        });
        if (fingerprintSecret(answer.secret) !== answer.secretFingerprint) {
            throw new Error('ComplyTrain\'s enrollment answer is inconsistent: the secret does not match its fingerprint');
        }
        if (answer.producerCode !== context.expectedProducerCode) {
            context.logger.warn('ComplyTrain enrolled this connector as a different producer than the one it was installed with', {
                producerCode: answer.producerCode, parameter: context.expectedProducerCode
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
        if (!await store.replaceToken(enrollmentToken, credentials)) {
            throw new Error('The enrollment token in the connector\'s secret changed while it enrolled; the next run uses the new one');
        }
        context.logger.info('Enrolled with ComplyTrain', {
            producerCode: credentials.producerCode, triggerMode: credentials.triggerMode, secretFingerprint: credentials.secretFingerprint
        });
        return { status: 'enrolled', credentials, enrolledNow: true };
    } catch (error) {
        if (error instanceof ComplyTrainApiError && !error.retryable) {
            const refusal = { status: error.status, code: error.code, message: error.message, at: new Date().toISOString() };
            await store.replaceToken(enrollmentToken, { enrollmentToken, refused: refusal });
            context.logger.error('ComplyTrain refused the enrollment token', { status: error.status, code: error.code });
            return { status: 'refused', message: refusalMessage(refusal, context.installer) };
        }
        throw error;
    }
}

function refusalMessage(refused: NonNullable<PendingEnrollment['refused']>, installer: Installer): string {
    return `ComplyTrain refused the enrollment token at ${refused.at} (${refused.code ?? `HTTP ${refused.status}`}): ${refused.message} `
        + `Issue a new enrollment token in ComplyTrain and ${installerWording(installer).applyNewToken}.`;
}
