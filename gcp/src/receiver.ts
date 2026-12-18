/**
 * The trigger receiver, the Cloud Run service in webhook mode.
 *
 * ComplyTrain posts a signed `control.check_now` trigger when someone asks to
 * re-evaluate a control. The receiver accepts it only when:
 * - the signature is ComplyTrain's, over the exact body and the registered path;
 * - its timestamp is within five minutes of now;
 * - its nonce was never seen before.
 *
 * It then starts an execution of the worker job and answers at once
 * (ComplyTrain waits only a few seconds). The trigger's content is never acted
 * on: the worker fetches its work list, which is the authority on what to do.
 *
 * The service is public (Cloud Run's invoker check is off), because ComplyTrain
 * calls it from outside Google Cloud without a Google identity. The signature
 * is the authentication.
 */

import { createServer, type IncomingMessage, type Server } from 'node:http';
import { HEADERS, TIMESTAMP_WINDOW_SECONDS, verifyTrigger, type Logger } from '@complytrain/control-connector-core';
import type { CredentialStore, EnrolledCredentials } from './credentials.ts';
import type { GoogleClients } from './google-clients.ts';
import type { ConnectorState } from './state.ts';
import { startWorker } from './worker.ts';

export interface TriggerRequest {
    method: string;
    headers: Record<string, string | string[] | undefined>;
    body: string;
    /** The caller's address, for the log of a refused trigger. */
    sourceIp?: string;
}

export interface TriggerAnswer {
    status: number;
    body: Record<string, unknown>;
}

export interface ReceiverDeps {
    store: CredentialStore;
    state: ConnectorState;
    clients: GoogleClients;
    workerJob: string;
    logger: Logger;
    /** How long credentials read from Secret Manager are reused. */
    credentialsTtlMs?: number;
}

/** A trigger is a few hundred bytes; anything far larger is not one. */
export const MAX_BODY_BYTES = 64 * 1024;
const DEFAULT_CREDENTIALS_TTL_MS = 5 * 60_000;

function header(headers: TriggerRequest['headers'], name: string): string {
    const value = headers[name.toLowerCase()];
    return (Array.isArray(value) ? value[0] ?? '' : value ?? '').trim();
}

export class TriggerReceiver {
    private readonly deps: ReceiverDeps;
    private cached: { credentials: EnrolledCredentials; at: number } | null = null;

    constructor(deps: ReceiverDeps) {
        this.deps = deps;
    }

    async handle(request: TriggerRequest): Promise<TriggerAnswer> {
        const log = this.deps.logger;
        if (request.method !== 'POST') return { status: 405, body: { error: 'METHOD_NOT_ALLOWED' } };
        if (Buffer.byteLength(request.body, 'utf8') > MAX_BODY_BYTES) return { status: 413, body: { error: 'BODY_TOO_LARGE' } };
        const headers = Object.fromEntries(Object.entries(request.headers).map(([k, v]) => [k.toLowerCase(), Array.isArray(v) ? v[0] : v]));

        const known = await this.credentials(false);
        if (known === null) return { status: 503, body: { error: 'NOT_ENROLLED' } };

        const nowSeconds = Date.now() / 1000;
        let verdict = this.verify(known.credentials, headers, request.body, nowSeconds);
        if (!verdict.ok && verdict.reason === 'SIGNATURE_INVALID' && known.cached) {
            // The connector may have enrolled again since the secret was cached.
            const fresh = await this.credentials(true);
            if (fresh === null) return { status: 503, body: { error: 'NOT_ENROLLED' } };
            verdict = this.verify(fresh.credentials, headers, request.body, nowSeconds);
        }
        if (!verdict.ok) {
            log.warn('Refused a trigger', { reason: verdict.reason, sourceIp: request.sourceIp });
            return { status: 401, body: { error: verdict.reason } };
        }

        // The nonce is kept until the trigger's timestamp can no longer pass the window check.
        const timestamp = Number(header(request.headers, HEADERS.timestamp));
        const keepUntilMs = (timestamp + TIMESTAMP_WINDOW_SECONDS + 60) * 1000;
        if (!await this.deps.state.claimNonce(header(request.headers, HEADERS.nonce), keepUntilMs)) {
            log.warn('Refused a replayed trigger', { sourceIp: request.sourceIp });
            return { status: 401, body: { error: 'NONCE_REPLAYED' } };
        }

        await startWorker(this.deps.clients, this.deps.workerJob, 'trigger');
        log.info('Accepted a trigger; the worker fetches its work list');
        return { status: 202, body: { status: 'accepted' } };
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

/**
 * The request's body, or null when it is larger than a trigger can be. A
 * larger body is read to its end but not kept, so the caller still gets the
 * 413 answer (Cloud Run caps a request at 32 MiB).
 */
function readBody(req: IncomingMessage): Promise<string | null> {
    return new Promise((resolve, reject) => {
        const chunks: Buffer[] = [];
        let size = 0;
        req.on('data', (chunk: Buffer) => {
            size += chunk.length;
            if (size <= MAX_BODY_BYTES) chunks.push(chunk);
        });
        req.on('end', () => resolve(size > MAX_BODY_BYTES ? null : Buffer.concat(chunks).toString('utf8')));
        req.on('error', reject);
    });
}

/** The receiver as an HTTP server, listening on `port` (Cloud Run's PORT). */
export function serveReceiver(receiver: TriggerReceiver, port: number, logger: Logger): Promise<Server> {
    const server = createServer(async (req, res) => {
        const send = (answer: TriggerAnswer) => {
            res.writeHead(answer.status, { 'content-type': 'application/json' });
            res.end(JSON.stringify(answer.body));
        };
        try {
            // Cloud Run's front end sets X-Forwarded-For to the caller's address.
            const sourceIp = String(req.headers['x-forwarded-for'] ?? '').split(',')[0]?.trim() || req.socket.remoteAddress;
            if (req.method !== 'POST') {
                send({ status: 405, body: { error: 'METHOD_NOT_ALLOWED' } });
                return;
            }
            const body = await readBody(req);
            if (body === null) {
                send({ status: 413, body: { error: 'BODY_TOO_LARGE' } });
                return;
            }
            send(await receiver.handle({ method: req.method, headers: req.headers, body, ...(sourceIp ? { sourceIp } : {}) }));
        } catch (error) {
            logger.error('The trigger receiver failed', { error: (error as Error).message });
            if (!res.headersSent) send({ status: 500, body: { error: 'INTERNAL' } });
        }
    });
    return new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(port, () => resolve(server));
    });
}
