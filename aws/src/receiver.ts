/**
 * The trigger receiver, behind the Lambda Function URL in webhook mode.
 *
 * ComplyTrain posts a signed `control.check_now` trigger when someone asks to
 * re-evaluate a control. The receiver accepts it only when:
 * - the signature is ComplyTrain's, over the exact body and the registered path;
 * - its timestamp is within five minutes of now;
 * - its nonce was never seen before.
 *
 * It then starts the worker and answers at once (ComplyTrain waits only a few
 * seconds). The trigger's content is never acted on: the worker fetches its
 * work list, which is the authority on what to do.
 */

import { InvokeCommand, type LambdaClient } from '@aws-sdk/client-lambda';
import { HEADERS, TIMESTAMP_WINDOW_SECONDS, verifyTrigger, type Logger } from '@complytrain/control-connector-core';
import { CredentialStore, type EnrolledCredentials } from './credentials.ts';
import type { ConnectorState } from './state.ts';

/** Lambda Function URL request (payload format 2.0), the fields used here. */
export interface FunctionUrlEvent {
    headers?: Record<string, string | undefined>;
    body?: string;
    isBase64Encoded?: boolean;
    requestContext: { http: { method: string; sourceIp?: string } };
}

export interface FunctionUrlResult {
    statusCode: number;
    headers: Record<string, string>;
    body: string;
}

export interface ReceiverDeps {
    store: CredentialStore;
    state: ConnectorState;
    lambda: LambdaClient;
    workerFunctionArn: string;
    logger: Logger;
    /** How long credentials read from Secrets Manager are reused. */
    credentialsTtlMs?: number;
}

/** A trigger is a few hundred bytes; anything far larger is not one. */
const MAX_BODY_BYTES = 64 * 1024;
const DEFAULT_CREDENTIALS_TTL_MS = 5 * 60_000;

function answer(statusCode: number, body: Record<string, unknown>): FunctionUrlResult {
    return { statusCode, headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) };
}

function header(headers: Record<string, string | undefined>, name: string): string {
    const wanted = name.toLowerCase();
    for (const [key, value] of Object.entries(headers)) if (key.toLowerCase() === wanted) return (value ?? '').trim();
    return '';
}

export class TriggerReceiver {
    private readonly deps: ReceiverDeps;
    private cached: { credentials: EnrolledCredentials; at: number } | null = null;

    constructor(deps: ReceiverDeps) {
        this.deps = deps;
    }

    async handle(event: FunctionUrlEvent): Promise<FunctionUrlResult> {
        const log = this.deps.logger;
        if (event.requestContext.http.method !== 'POST') return answer(405, { error: 'METHOD_NOT_ALLOWED' });

        const body = event.isBase64Encoded ? Buffer.from(event.body ?? '', 'base64').toString('utf8') : (event.body ?? '');
        if (Buffer.byteLength(body, 'utf8') > MAX_BODY_BYTES) return answer(413, { error: 'BODY_TOO_LARGE' });
        const headers = event.headers ?? {};

        const known = await this.credentials(false);
        if (known === null) return answer(503, { error: 'NOT_ENROLLED' });

        const nowSeconds = Date.now() / 1000;
        let verdict = this.verify(known.credentials, headers, body, nowSeconds);
        if (!verdict.ok && verdict.reason === 'SIGNATURE_INVALID' && known.cached) {
            // The connector may have enrolled again since the secret was cached.
            const fresh = await this.credentials(true);
            if (fresh === null) return answer(503, { error: 'NOT_ENROLLED' });
            verdict = this.verify(fresh.credentials, headers, body, nowSeconds);
        }
        if (!verdict.ok) {
            log.warn('Refused a trigger', { reason: verdict.reason, sourceIp: event.requestContext.http.sourceIp });
            return answer(401, { error: verdict.reason });
        }

        // The nonce is kept until the trigger's timestamp can no longer pass the window check.
        const timestamp = Number(header(headers, HEADERS.timestamp));
        const keepUntilMs = (timestamp + TIMESTAMP_WINDOW_SECONDS + 60) * 1000;
        if (!await this.deps.state.claimNonce(header(headers, HEADERS.nonce), keepUntilMs)) {
            log.warn('Refused a replayed trigger', { sourceIp: event.requestContext.http.sourceIp });
            return answer(401, { error: 'NONCE_REPLAYED' });
        }

        await this.deps.lambda.send(new InvokeCommand({
            FunctionName: this.deps.workerFunctionArn,
            InvocationType: 'Event',
            Payload: Buffer.from(JSON.stringify({ action: 'trigger' }))
        }));
        log.info('Accepted a trigger; the worker fetches its work list');
        return answer(202, { status: 'accepted' });
    }

    private verify(credentials: EnrolledCredentials, headers: Record<string, string | undefined>, body: string, nowSeconds: number) {
        // ComplyTrain signs the path of the URL registered at enrollment, whatever path the request arrived on.
        const path = credentials.triggerUrl ? new URL(credentials.triggerUrl).pathname : '/';
        return verifyTrigger({ secret: credentials.secret, path, headers, body, nowSeconds });
    }

    private async credentials(refresh: boolean): Promise<{ credentials: EnrolledCredentials; cached: boolean } | null> {
        const ttl = this.deps.credentialsTtlMs ?? DEFAULT_CREDENTIALS_TTL_MS;
        if (!refresh && this.cached && Date.now() - this.cached.at < ttl) return { credentials: this.cached.credentials, cached: true };
        const credentials = await this.deps.store.enrolled();
        this.cached = credentials ? { credentials, at: Date.now() } : null;
        return credentials ? { credentials, cached: false } : null;
    }
}
