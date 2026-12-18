/**
 * The trigger receiver: the Function App's anonymous HTTP endpoint in
 * webhook mode.
 *
 * ComplyTrain posts a signed `control.check_now` trigger when someone asks to
 * re-evaluate a control. The receiver accepts it only when:
 * - the signature is ComplyTrain's, over the exact body and the registered path;
 * - its timestamp is within five minutes of now;
 * - its nonce was never seen before.
 *
 * It then queues work for the worker and answers at once (ComplyTrain waits
 * only a few seconds). The trigger's content is never acted on: the worker
 * fetches its work list, which is the authority on what to do.
 */

import { HEADERS, TIMESTAMP_WINDOW_SECONDS, verifyTrigger, type Logger } from '@complytrain/control-connector-core';
import type { CredentialStore, EnrolledCredentials } from './credentials.ts';
import type { ConnectorState } from './state.ts';
import type { WorkQueue } from './wake-up.ts';

/** An HTTP request as the receiver needs it, whatever host delivered it. */
export interface TriggerRequest {
    method: string;
    headers: Record<string, string>;
    body: string;
    sourceIp: string | null;
}

export interface TriggerAnswer {
    status: number;
    jsonBody: Record<string, unknown>;
}

export interface ReceiverDeps {
    store: CredentialStore;
    state: ConnectorState;
    queue: WorkQueue;
    logger: Logger;
    /** How long credentials read from Key Vault are reused. */
    credentialsTtlMs?: number;
}

/** A trigger is a few hundred bytes; anything far larger is not one. */
export const MAX_BODY_BYTES = 64 * 1024;
const DEFAULT_CREDENTIALS_TTL_MS = 5 * 60_000;

function answer(status: number, jsonBody: Record<string, unknown>): TriggerAnswer {
    return { status, jsonBody };
}

function header(headers: Record<string, string>, name: string): string {
    const wanted = name.toLowerCase();
    for (const [key, value] of Object.entries(headers)) if (key.toLowerCase() === wanted) return value.trim();
    return '';
}

export class TriggerReceiver {
    private readonly deps: ReceiverDeps;
    private cached: { credentials: EnrolledCredentials; at: number } | null = null;

    constructor(deps: ReceiverDeps) {
        this.deps = deps;
    }

    async handle(request: TriggerRequest): Promise<TriggerAnswer> {
        const log = this.deps.logger;
        if (request.method.toUpperCase() !== 'POST') return answer(405, { error: 'METHOD_NOT_ALLOWED' });
        if (Buffer.byteLength(request.body, 'utf8') > MAX_BODY_BYTES) return answer(413, { error: 'BODY_TOO_LARGE' });

        const known = await this.credentials(false);
        if (known === null) return answer(503, { error: 'NOT_ENROLLED' });

        const nowSeconds = Date.now() / 1000;
        let verdict = this.verify(known.credentials, request, nowSeconds);
        if (!verdict.ok && verdict.reason === 'SIGNATURE_INVALID' && known.cached) {
            // The connector may have enrolled again since the credentials were cached.
            const fresh = await this.credentials(true);
            if (fresh === null) return answer(503, { error: 'NOT_ENROLLED' });
            verdict = this.verify(fresh.credentials, request, nowSeconds);
        }
        if (!verdict.ok) {
            log.warn('Refused a trigger', { reason: verdict.reason, sourceIp: request.sourceIp });
            return answer(401, { error: verdict.reason });
        }

        // The nonce is kept until the trigger's timestamp can no longer pass the window check.
        const timestamp = Number(header(request.headers, HEADERS.timestamp));
        const keepUntilMs = (timestamp + TIMESTAMP_WINDOW_SECONDS + 60) * 1000;
        if (!await this.deps.state.claimNonce(header(request.headers, HEADERS.nonce), keepUntilMs)) {
            log.warn('Refused a replayed trigger', { sourceIp: request.sourceIp });
            return answer(401, { error: 'NONCE_REPLAYED' });
        }

        await this.deps.queue.enqueue({ action: 'trigger' });
        log.info('Accepted a trigger; the worker fetches its work list');
        return answer(202, { status: 'accepted' });
    }

    private verify(credentials: EnrolledCredentials, request: TriggerRequest, nowSeconds: number) {
        // ComplyTrain signs the path of the URL registered at enrollment, whatever path the request arrived on.
        const path = credentials.triggerUrl ? new URL(credentials.triggerUrl).pathname : '/';
        return verifyTrigger({ secret: credentials.secret, path, headers: request.headers, body: request.body, nowSeconds });
    }

    private async credentials(refresh: boolean): Promise<{ credentials: EnrolledCredentials; cached: boolean } | null> {
        const ttl = this.deps.credentialsTtlMs ?? DEFAULT_CREDENTIALS_TTL_MS;
        if (!refresh && this.cached && Date.now() - this.cached.at < ttl) return { credentials: this.cached.credentials, cached: true };
        const credentials = await this.deps.store.enrolled();
        this.cached = credentials ? { credentials, at: Date.now() } : null;
        return credentials ? { credentials, cached: false } : null;
    }
}
