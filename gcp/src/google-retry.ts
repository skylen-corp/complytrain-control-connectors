/**
 * Retries for every Google API call the connector makes, with the core's
 * back-off.
 *
 * The client libraries retry through gax, given the core policy's numbers:
 * the same exponential back-off with full jitter the core uses for
 * ComplyTrain, on the status codes Google documents as worth another attempt
 * (UNAVAILABLE, RESOURCE_EXHAUSTED, DEADLINE_EXCEEDED, and ABORTED, which
 * Firestore answers under contention). The APIs called over plain REST
 * (Security Center Management, Cloud Asset Inventory) retry here with the
 * core's own delay function, which also honours Retry-After.
 */

import { DEFAULT_RETRY_POLICY, parseRetryAfterMs, retryDelayMs, type RetryPolicy } from '@complytrain/control-connector-core';

/** The canonical codes (google.rpc.Code) the connector acts on. */
export const STATUS = {
    DEADLINE_EXCEEDED: 4,
    NOT_FOUND: 5,
    ALREADY_EXISTS: 6,
    PERMISSION_DENIED: 7,
    RESOURCE_EXHAUSTED: 8,
    FAILED_PRECONDITION: 9,
    ABORTED: 10,
    UNAVAILABLE: 14,
    UNAUTHENTICATED: 16
} as const;

const NAMES = new Map<number, string>([
    [1, 'CANCELLED'], [2, 'UNKNOWN'], [3, 'INVALID_ARGUMENT'], [4, 'DEADLINE_EXCEEDED'], [5, 'NOT_FOUND'],
    [6, 'ALREADY_EXISTS'], [7, 'PERMISSION_DENIED'], [8, 'RESOURCE_EXHAUSTED'], [9, 'FAILED_PRECONDITION'],
    [10, 'ABORTED'], [11, 'OUT_OF_RANGE'], [12, 'UNIMPLEMENTED'], [13, 'INTERNAL'], [14, 'UNAVAILABLE'],
    [15, 'DATA_LOSS'], [16, 'UNAUTHENTICATED']
]);

const RETRY_CODES = [STATUS.UNAVAILABLE, STATUS.RESOURCE_EXHAUSTED, STATUS.DEADLINE_EXCEEDED, STATUS.ABORTED];
const RETRY_STATUSES = new Set([429, 500, 502, 503, 504]);
/** How long one attempt may take. */
const RPC_TIMEOUT_MS = 60_000;

/** The code of a client library error, or null when the error did not come from Google. */
export function statusCode(error: unknown): number | null {
    const code = (error as { code?: unknown } | null)?.code;
    return typeof code === 'number' && NAMES.has(code) ? code : null;
}

/** e.g. "PERMISSION_DENIED: The caller does not have permission". */
export function describeGoogleError(error: unknown): string {
    const code = statusCode(error);
    // Over gRPC the message starts with the code ("7 PERMISSION_DENIED: …"); over REST it is Google's message alone.
    const message = String((error as Error).message ?? error).replace(/^\d+ [A-Z_]+: /, '');
    return code === null ? message : `${NAMES.get(code)}: ${message}`;
}

/** Call options for the client libraries: retry with the core policy's back-off. */
export function gaxCallOptions(policy: RetryPolicy = DEFAULT_RETRY_POLICY) {
    return {
        timeout: RPC_TIMEOUT_MS,
        retry: {
            retryCodes: RETRY_CODES,
            backoffSettings: {
                initialRetryDelayMillis: policy.baseDelayMs,
                retryDelayMultiplier: 2,
                maxRetryDelayMillis: policy.maxDelayMs,
                initialRpcTimeoutMillis: RPC_TIMEOUT_MS,
                rpcTimeoutMultiplier: 1,
                maxRpcTimeoutMillis: RPC_TIMEOUT_MS,
                // gax counts every attempt, the first included, as the core does.
                maxRetries: policy.maxAttempts
            }
        }
    };
}

/** A REST error answer, in Google's documented error shape (https://cloud.google.com/apis/design/errors). */
export class GoogleRestError extends Error {
    readonly httpStatus: number;
    /** The canonical code's name, e.g. PERMISSION_DENIED; null when the body did not say. */
    readonly status: string | null;

    constructor(httpStatus: number, status: string | null, message: string) {
        super(`${status ?? `HTTP ${httpStatus}`}: ${message}`);
        this.name = 'GoogleRestError';
        this.httpStatus = httpStatus;
        this.status = status;
    }
}

export interface RestResponse {
    status: number;
    data: unknown;
    headers?: unknown;
}

/** What makes an authenticated REST call: google-auth-library's GoogleAuth on Cloud Run, an AuthClient in tests. */
export interface AuthorizedRequester {
    request(options: { url: string; method: 'GET'; responseType: 'json'; headers: Record<string, string> }): Promise<RestResponse>;
}

function retryAfter(headers: unknown): string | null {
    if (headers && typeof (headers as Headers).get === 'function') return (headers as Headers).get('retry-after');
    const value = (headers as Record<string, unknown> | undefined)?.['retry-after'];
    return typeof value === 'string' ? value : null;
}

function restError(error: unknown): GoogleRestError | null {
    const response = (error as { response?: RestResponse } | null)?.response;
    if (!response || typeof response.status !== 'number') return null;
    const body = (response.data as { error?: { status?: unknown; message?: unknown } } | null)?.error;
    return new GoogleRestError(
        response.status,
        typeof body?.status === 'string' ? body.status : null,
        typeof body?.message === 'string' ? body.message : `HTTP ${response.status}`
    );
}

/** GET a JSON resource, retrying throttling and server errors with the core's back-off. */
export async function getJsonWithRetry(
    requester: AuthorizedRequester, url: string, userAgent: string,
    policy: RetryPolicy = DEFAULT_RETRY_POLICY, random: () => number = Math.random
): Promise<unknown> {
    for (let attempt = 1; ; attempt++) {
        try {
            const response = await requester.request({ url, method: 'GET', responseType: 'json', headers: { 'user-agent': userAgent } });
            return response.data;
        } catch (error) {
            const answer = restError(error);
            if (answer === null) throw error;
            if (!RETRY_STATUSES.has(answer.httpStatus) || attempt >= policy.maxAttempts) throw answer;
            const hint = parseRetryAfterMs(retryAfter((error as { response?: RestResponse }).response?.headers), Date.now());
            await new Promise(resolve => setTimeout(resolve, retryDelayMs(policy, attempt, hint, random())));
        }
    }
}
