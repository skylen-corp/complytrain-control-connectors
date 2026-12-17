/**
 * The connector's credentials, kept in the install's Key Vault.
 *
 * Two secrets:
 * - `enrollment-token`, written by the template (or the Terraform module):
 *   the single-use enrollment token from the install link;
 * - `connector-credentials`, written only by the connector: the signing
 *   secret ComplyTrain issued for that token, or ComplyTrain's refusal of it.
 *
 * An Azure deployment writes every resource of the template again, so every
 * redeployment writes the token secret again, usually with the token already
 * spent. The credentials therefore record the SHA-256 of the token they came
 * from: the same token again changes nothing, and a different one is a new
 * token to enroll with. That is how a connector is moved to another trigger
 * mode, or re-connected after its secret was revoked in ComplyTrain.
 */

import { RestError } from '@azure/core-rest-pipeline';
import type { SecretClient } from '@azure/keyvault-secrets';
import {
    ComplyTrainApiError, PROTOCOL_VERSION, fingerprintSecret,
    type ComplyTrainClient, type Logger, type ProducerCredentials
} from '@complytrain/control-connector-core';
import { createHash } from 'node:crypto';
import { installerWording, type Installer } from './installer.ts';

export type TriggerMode = 'webhook' | 'poll';

export const TOKEN_SECRET = 'enrollment-token';
export const CREDENTIALS_SECRET = 'connector-credentials';

const ENROLLMENT_TOKEN = /^ctet_[A-Za-z0-9_-]{43}$/;

export interface EnrolledCredentials {
    producerCode: string;
    secret: string;
    secretFingerprint: string;
    triggerMode: TriggerMode;
    /** The trigger URL registered with ComplyTrain, in webhook mode. Triggers are verified against its path. */
    triggerUrl: string | null;
    enrolledAt: string;
    /** The SHA-256 of the enrollment token these credentials were issued for, hex. */
    tokenSha256: string;
}

/** Why ComplyTrain refused a token, so a refused token is not presented on every run. */
export interface Refusal {
    tokenSha256: string;
    status: number;
    code: string | null;
    message: string;
    at: string;
}

type StoredValue = { kind: 'enrolled'; credentials: EnrolledCredentials } | { kind: 'refused'; refusal: Refusal } | { kind: 'empty' };

export type Enrollment =
    | { status: 'enrolled'; credentials: EnrolledCredentials; enrolledNow: boolean }
    /** ComplyTrain refused the token; only a new token helps. */
    | { status: 'refused'; message: string }
    /** No token and no credentials: the vault's secrets were removed by hand. */
    | { status: 'missing'; message: string };

export interface EnrollmentContext {
    complyTrain: ComplyTrainClient;
    store: CredentialStore;
    /** The Microsoft Entra tenant, sent as the account id. */
    tenantId: string;
    connectorVersion: string;
    triggerMode: TriggerMode;
    /** The receiver's URL, in webhook mode. */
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

export function tokenHash(token: string): string {
    return createHash('sha256').update(token, 'utf8').digest('hex');
}

function parseStored(raw: string): StoredValue {
    const value = JSON.parse(raw) as Record<string, unknown>;
    if (typeof value['producerCode'] === 'string' && typeof value['secret'] === 'string' && typeof value['tokenSha256'] === 'string') {
        return { kind: 'enrolled', credentials: value as unknown as EnrolledCredentials };
    }
    if (typeof value['tokenSha256'] === 'string' && typeof value['message'] === 'string') {
        return { kind: 'refused', refusal: value as unknown as Refusal };
    }
    return { kind: 'empty' };
}

export class CredentialStore {
    private readonly secrets: SecretClient;

    constructor(secrets: SecretClient) {
        this.secrets = secrets;
    }

    private async value(name: string): Promise<string | null> {
        try {
            return (await this.secrets.getSecret(name)).value ?? null;
        } catch (error) {
            if (error instanceof RestError && error.statusCode === 404) return null;
            throw error;
        }
    }

    /** The enrollment token the install wrote last, or null. */
    async token(): Promise<string | null> {
        const token = await this.value(TOKEN_SECRET);
        return token?.trim() || null;
    }

    async read(): Promise<StoredValue> {
        const raw = await this.value(CREDENTIALS_SECRET);
        return raw ? parseStored(raw) : { kind: 'empty' };
    }

    async write(value: EnrolledCredentials | Refusal): Promise<void> {
        await this.secrets.setSecret(CREDENTIALS_SECRET, JSON.stringify(value), { contentType: 'application/json' });
    }

    /** The enrolled credentials, or null. */
    async enrolled(): Promise<EnrolledCredentials | null> {
        const stored = await this.read();
        return stored.kind === 'enrolled' ? stored.credentials : null;
    }
}

/**
 * The credentials, enrolling first when the install wrote a token they were
 * not issued for.
 *
 * A refusal from ComplyTrain (the token was used, revoked or expired, the
 * producer is disabled, ...) is written in place of the credentials, so later
 * runs report it without presenting the token again. A failure to reach
 * ComplyTrain is thrown: the next run tries again.
 *
 * Call it only while holding the worker lease: two runs presenting the same
 * single-use token at once would have one of them refused.
 */
export async function ensureEnrolled(context: EnrollmentContext): Promise<Enrollment> {
    const { store } = context;
    const wording = installerWording(context.installer);
    const token = await store.token();
    const stored = await store.read();
    if (token === null) {
        if (stored.kind === 'enrolled') return { status: 'enrolled', credentials: stored.credentials, enrolledNow: false };
        return { status: 'missing', message: `The connector's Key Vault holds neither credentials nor an enrollment token. Issue a new enrollment token in ComplyTrain and ${wording.applyNewToken}.` };
    }

    const hash = tokenHash(token);
    if (stored.kind === 'enrolled' && stored.credentials.tokenSha256 === hash) {
        return { status: 'enrolled', credentials: stored.credentials, enrolledNow: false };
    }
    if (stored.kind === 'refused' && stored.refusal.tokenSha256 === hash) {
        return { status: 'refused', message: refusalMessage(stored.refusal, context.installer) };
    }
    if (!ENROLLMENT_TOKEN.test(token)) {
        const invalid: Refusal = {
            tokenSha256: hash, status: 400, code: 'TOKEN_MALFORMED',
            message: `${wording.tokenSetting} is not an enrollment token (ctet_ followed by 43 characters).`, at: new Date().toISOString()
        };
        await store.write(invalid);
        return { status: 'refused', message: refusalMessage(invalid, context.installer) };
    }

    try {
        const answer = await context.complyTrain.enroll({
            token,
            cloud: { provider: 'azure', accountId: context.tenantId },
            connector: { platform: 'azure', version: context.connectorVersion, protocolVersion: PROTOCOL_VERSION },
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
            enrolledAt: new Date().toISOString(),
            tokenSha256: hash
        };
        // Written even if a newer token arrived meanwhile: these credentials are valid, and the
        // newer token's hash differs, so the next run enrolls with it.
        await store.write(credentials);
        context.logger.info('Enrolled with ComplyTrain', {
            producerCode: credentials.producerCode, triggerMode: credentials.triggerMode, secretFingerprint: credentials.secretFingerprint
        });
        return { status: 'enrolled', credentials, enrolledNow: true };
    } catch (error) {
        if (error instanceof ComplyTrainApiError && !error.retryable) {
            const refusal: Refusal = { tokenSha256: hash, status: error.status, code: error.code, message: error.message, at: new Date().toISOString() };
            await store.write(refusal);
            context.logger.error('ComplyTrain refused the enrollment token', { status: error.status, code: error.code });
            return { status: 'refused', message: refusalMessage(refusal, context.installer) };
        }
        throw error;
    }
}

function refusalMessage(refused: Refusal, installer: Installer): string {
    return `ComplyTrain refused the enrollment token at ${refused.at} (${refused.code ?? `HTTP ${refused.status}`}): ${refused.message} `
        + `Issue a new enrollment token in ComplyTrain and ${installerWording(installer).applyNewToken}.`;
}
