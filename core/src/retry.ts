/**
 * When a request to ComplyTrain is tried again, and after how long.
 *
 * A retry is safe for every signed request this core sends: a report carries
 * its idempotency key, so a retry of one that was in fact recorded is answered
 * `duplicate` with the original outcome, and the work list is a read. Each
 * attempt is signed afresh because a nonce is single use.
 */

export interface RetryPolicy {
    /** Attempts in total, the first included. */
    maxAttempts: number;
    baseDelayMs: number;
    maxDelayMs: number;
}

export const DEFAULT_RETRY_POLICY: RetryPolicy = {
    maxAttempts: 5,
    baseDelayMs: 500,
    maxDelayMs: 30_000
};

/** Statuses that say the request was not processed, or may not have been. */
const RETRYABLE_STATUSES = new Set([408, 425, 429, 500, 502, 503, 504]);

/**
 * Error codes on a 401 that a fresh attempt cures. A replayed nonce means
 * something between us and ComplyTrain sent our request twice (a proxy retry):
 * the first copy may have been recorded, and re-signing with the same
 * idempotency key returns its outcome.
 */
const RETRYABLE_ERROR_CODES = new Set(['CONTROL_REPORT_NONCE_REPLAYED']);

export function isRetryableStatus(status: number, errorCode: string | null): boolean {
    if (RETRYABLE_STATUSES.has(status)) return true;
    return status === 401 && errorCode !== null && RETRYABLE_ERROR_CODES.has(errorCode);
}

/**
 * `Retry-After` in milliseconds, from either of its forms (seconds, or an HTTP
 * date), or null when absent or unreadable.
 */
export function parseRetryAfterMs(value: string | null, nowMs: number): number | null {
    if (value === null) return null;
    const trimmed = value.trim();
    if (/^\d+$/.test(trimmed)) return Number(trimmed) * 1000;
    const at = Date.parse(trimmed);
    if (Number.isNaN(at)) return null;
    return Math.max(0, at - nowMs);
}

/**
 * The wait before attempt `attempt + 1` (attempt counts from 1): exponential
 * with full jitter up to the policy's maximum, and never shorter than the
 * server's `Retry-After`: retrying before it only earns another refusal. The
 * caller's deadline decides whether a long wait is still worth it.
 *
 * `random` is a value in [0, 1).
 */
export function retryDelayMs(policy: RetryPolicy, attempt: number, retryAfterMs: number | null, random: number): number {
    const ceiling = Math.min(policy.maxDelayMs, policy.baseDelayMs * 2 ** (attempt - 1));
    const jittered = Math.floor(random * ceiling);
    return retryAfterMs === null ? jittered : Math.max(jittered, retryAfterMs);
}
