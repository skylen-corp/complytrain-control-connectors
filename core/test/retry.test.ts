import { strict as assert } from 'node:assert';
import { describe, it } from 'node:test';
import { DEFAULT_RETRY_POLICY, isRetryableStatus, parseRetryAfterMs, retryDelayMs } from '../src/retry.ts';

describe('retry policy', () => {
    it('retries statuses that say the request was not processed, and a replayed nonce', () => {
        for (const status of [408, 425, 429, 500, 502, 503, 504]) assert.equal(isRetryableStatus(status, null), true, String(status));
        assert.equal(isRetryableStatus(401, 'CONTROL_REPORT_NONCE_REPLAYED'), true);
    });

    it('does not retry refusals that a repeat cannot cure', () => {
        for (const status of [400, 403, 404, 409, 413, 422]) assert.equal(isRetryableStatus(status, null), false, String(status));
        assert.equal(isRetryableStatus(401, 'CONTROL_REPORT_SIGNATURE_INVALID'), false);
        assert.equal(isRetryableStatus(401, null), false);
    });

    it('reads Retry-After as seconds or as an HTTP date', () => {
        const now = Date.parse('2026-12-10T12:00:00Z');
        assert.equal(parseRetryAfterMs('7', now), 7000);
        assert.equal(parseRetryAfterMs('Thu, 10 Dec 2026 12:00:30 GMT', now), 30_000);
        assert.equal(parseRetryAfterMs('Thu, 10 Dec 2026 11:00:00 GMT', now), 0);
        assert.equal(parseRetryAfterMs('soon', now), null);
        assert.equal(parseRetryAfterMs(null, now), null);
    });

    it('backs off exponentially with full jitter, capped at the maximum', () => {
        assert.equal(retryDelayMs(DEFAULT_RETRY_POLICY, 1, null, 0.999), 499);
        assert.equal(retryDelayMs(DEFAULT_RETRY_POLICY, 3, null, 0.5), 1000);
        assert.equal(retryDelayMs(DEFAULT_RETRY_POLICY, 20, null, 0.999), 29_970);
        assert.equal(retryDelayMs(DEFAULT_RETRY_POLICY, 2, null, 0), 0);
    });

    it('never waits less than the server asked, even beyond the policy maximum', () => {
        assert.equal(retryDelayMs(DEFAULT_RETRY_POLICY, 1, 5000, 0.1), 5000);
        assert.equal(retryDelayMs(DEFAULT_RETRY_POLICY, 1, 60_000, 0.1), 60_000);
        assert.equal(retryDelayMs(DEFAULT_RETRY_POLICY, 5, 100, 0.999), 7992);
    });
});
