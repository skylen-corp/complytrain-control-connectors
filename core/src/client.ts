/**
 * The ComplyTrain API, as a connector calls it.
 *
 * Signed calls are retried by the policy in retry.ts, each attempt signed
 * afresh. Enrollment is not signed (the connector has no secret yet) and is
 * retried only when ComplyTrain says it did not process the request: the token
 * is single use, so a lost answer to a processed enrollment cannot be recovered
 * by asking again, only by issuing a new token.
 */

import {
    PATHS, PROTOCOL_VERSION,
    type ApiErrorBody, type ControlReport, type ControlReportResult, type ControlWorkResponse,
    type EnrollRequest, type EnrollResponse, type VulnerabilitySnapshotPart,
    type VulnerabilitySnapshotPartResult, type WorkItem
} from './protocol.ts';
import { DEFAULT_RETRY_POLICY, isRetryableStatus, parseRetryAfterMs, retryDelayMs, type RetryPolicy } from './retry.ts';
import { signRequest } from './signing.ts';
import { exchange, TransportError, type HttpResult } from './transport.ts';
import { assertControlReport, assertVulnerabilitySnapshotPart } from './validation.ts';

export interface ClientOptions {
    /** The tenant's API origin, e.g. `https://acme.api.complytrain.net`. */
    baseUrl: string;
    /** Identifies the connector release in ComplyTrain's logs, e.g. `complytrain-aws-connector/1.0.0`. */
    userAgent: string;
    retry?: RetryPolicy;
    /** Per attempt. Default 30 s. */
    attemptTimeoutMs?: number;
    /** Connect to this IP address instead of resolving the host (see transport.ts). */
    connectAddress?: string;
}

export interface ProducerCredentials {
    producerCode: string;
    secret: string;
}

export interface CallOptions {
    /** Epoch milliseconds after which no attempt starts and no retry waits. */
    deadline?: number;
}

/** ComplyTrain answered, and the answer is a refusal. */
export class ComplyTrainApiError extends Error {
    readonly status: number;
    readonly code: string | null;
    readonly requestId: string | null;
    readonly retryable: boolean;

    constructor(status: number, code: string | null, message: string, requestId: string | null, retryable: boolean) {
        super(`ComplyTrain answered HTTP ${status}${code ? ` ${code}` : ''}: ${message}${requestId ? ` (request ${requestId})` : ''}`);
        this.name = 'ComplyTrainApiError';
        this.status = status;
        this.code = code;
        this.requestId = requestId;
        this.retryable = retryable;
    }
}

/** No answer could be obtained before the attempts or the deadline ran out. */
export class ComplyTrainUnreachableError extends Error {
    constructor(message: string, options?: { cause?: unknown }) {
        super(message, options);
        this.name = 'ComplyTrainUnreachableError';
    }
}

const ENROLL_RETRYABLE_STATUSES = new Set([429, 503]);

function parseErrorBody(body: string): { code: string | null; message: string; requestId: string | null } {
    try {
        const parsed = JSON.parse(body) as Partial<ApiErrorBody>;
        return {
            code: typeof parsed.error === 'string' ? parsed.error : null,
            message: typeof parsed.message === 'string' ? parsed.message : 'no message',
            requestId: typeof parsed.details?.requestId === 'string' ? parsed.details.requestId : null
        };
    } catch {
        return { code: null, message: 'the response was not JSON', requestId: null };
    }
}

function parseJson<T>(result: HttpResult, what: string): T {
    try {
        return JSON.parse(result.body) as T;
    } catch (error) {
        throw new ComplyTrainUnreachableError(`ComplyTrain answered ${what} with HTTP ${result.status} and a body that is not JSON`, { cause: error });
    }
}

function header(result: HttpResult, name: string): string | null {
    const value = result.headers[name.toLowerCase()];
    if (Array.isArray(value)) return value[0] ?? null;
    return value ?? null;
}

/**
 * A work item from an API that predates protocol version 2 carries no `kind`.
 * Every such item is an occurrence.
 */
function normaliseWorkItem(item: Record<string, unknown>): WorkItem {
    if (item['kind'] === 'recheck' || item['kind'] === 'occurrence') return item as unknown as WorkItem;
    return { ...item, kind: 'occurrence' } as unknown as WorkItem;
}

export class ComplyTrainClient {
    private readonly origin: URL;
    private readonly options: ClientOptions;
    private readonly policy: RetryPolicy;

    constructor(options: ClientOptions) {
        const origin = new URL(options.baseUrl);
        if (origin.protocol !== 'https:' && origin.protocol !== 'http:') {
            throw new Error(`baseUrl must be an http(s) URL, got ${options.baseUrl}`);
        }
        if (origin.pathname !== '/' || origin.search || origin.hash || origin.username || origin.password) {
            throw new Error(`baseUrl must be an origin only (scheme, host and port), got ${options.baseUrl}`);
        }
        this.origin = origin;
        this.options = options;
        this.policy = options.retry ?? DEFAULT_RETRY_POLICY;
    }

    async enroll(request: EnrollRequest, call: CallOptions = {}): Promise<EnrollResponse> {
        const body = JSON.stringify(request);
        const result = await this.withRetries('enrollment', call, status => ENROLL_RETRYABLE_STATUSES.has(status),
            () => this.send('POST', PATHS.enroll, '', body, {}));
        return parseJson<EnrollResponse>(result, 'the enrollment');
    }

    async listWork(credentials: ProducerCredentials, options: { asOf?: string; includeRechecks?: boolean } & CallOptions = {}): Promise<ControlWorkResponse> {
        const query = new URLSearchParams();
        if (options.asOf !== undefined) query.set('asOf', options.asOf);
        if (options.includeRechecks ?? true) query.set('include', 'rechecks');
        const result = await this.signedCall(credentials, 'GET', PATHS.controlWork, query.toString(), '', options, 'the work list');
        const parsed = parseJson<ControlWorkResponse & { work: Array<Record<string, unknown>> }>(result, 'the work list');
        return { ...parsed, work: parsed.work.map(normaliseWorkItem) };
    }

    async submitControlReport(credentials: ProducerCredentials, bindingId: string, report: ControlReport, call: CallOptions = {}): Promise<ControlReportResult> {
        assertControlReport(report);
        const result = await this.signedCall(credentials, 'POST', PATHS.controlReport(bindingId), '', JSON.stringify(report), call, 'a control report');
        return parseJson<ControlReportResult>(result, 'a control report');
    }

    async submitVulnerabilitySnapshotPart(credentials: ProducerCredentials, part: VulnerabilitySnapshotPart, call: CallOptions = {}): Promise<VulnerabilitySnapshotPartResult> {
        assertVulnerabilitySnapshotPart(part);
        const result = await this.signedCall(credentials, 'POST', PATHS.vulnerabilityObservations, '', JSON.stringify(part), call, 'a vulnerability snapshot');
        return parseJson<VulnerabilitySnapshotPartResult>(result, 'a vulnerability snapshot');
    }

    private signedCall(
        credentials: ProducerCredentials, method: 'GET' | 'POST', path: string, query: string,
        body: string, call: CallOptions, what: string
    ): Promise<HttpResult> {
        return this.withRetries(what, call, isRetryableStatus, () => {
            const signature = signRequest({
                secret: credentials.secret,
                producerCode: credentials.producerCode,
                method,
                path,
                body,
                nowSeconds: Date.now() / 1000
            });
            return this.send(method, path, query, body, signature);
        });
    }

    private send(method: 'GET' | 'POST', path: string, query: string, body: string, extraHeaders: Record<string, string>): Promise<HttpResult> {
        const url = new URL(path, this.origin);
        url.search = query;
        return exchange({
            url,
            method,
            headers: {
                Accept: 'application/json',
                'User-Agent': `${this.options.userAgent} complytrain-connector-core protocol/${PROTOCOL_VERSION}`,
                ...(method === 'POST' ? { 'Content-Type': 'application/json' } : {}),
                ...extraHeaders
            },
            body,
            timeoutMs: this.options.attemptTimeoutMs ?? 30_000,
            ...(this.options.connectAddress !== undefined ? { connectAddress: this.options.connectAddress } : {})
        });
    }

    private async withRetries(
        what: string, call: CallOptions,
        retryable: (status: number, code: string | null) => boolean,
        attempt: () => Promise<HttpResult>
    ): Promise<HttpResult> {
        let lastFailure: unknown = null;
        for (let n = 1; n <= this.policy.maxAttempts; n++) {
            if (call.deadline !== undefined && Date.now() >= call.deadline) break;

            let retryAfterMs: number | null = null;
            try {
                const result = await attempt();
                if (result.status >= 200 && result.status < 300) return result;

                const error = parseErrorBody(result.body);
                const canRetry = retryable(result.status, error.code);
                const failure = new ComplyTrainApiError(result.status, error.code, error.message, error.requestId, canRetry);
                if (!canRetry) throw failure;
                lastFailure = failure;
                retryAfterMs = parseRetryAfterMs(header(result, 'retry-after'), Date.now());
            } catch (error) {
                if (error instanceof ComplyTrainApiError && !error.retryable) throw error;
                // A request that never got an answer may still have been
                // processed. Signed calls are safe to repeat; enrollment is not.
                if (error instanceof TransportError && what === 'enrollment') {
                    throw new ComplyTrainUnreachableError(
                        'The enrollment request got no answer. The token may already be used: if the connector cannot enroll again, issue a new token in ComplyTrain.',
                        { cause: error });
                }
                if (!(error instanceof ComplyTrainApiError) && !(error instanceof TransportError)) throw error;
                lastFailure = error;
            }

            if (n === this.policy.maxAttempts) break;
            const wait = retryDelayMs(this.policy, n, retryAfterMs, Math.random());
            if (call.deadline !== undefined && Date.now() + wait >= call.deadline) break;
            await new Promise(resolve => setTimeout(resolve, wait));
        }
        if (lastFailure instanceof ComplyTrainApiError) throw lastFailure;
        throw new ComplyTrainUnreachableError(`Could not deliver ${what} to ComplyTrain`, { cause: lastFailure });
    }
}
