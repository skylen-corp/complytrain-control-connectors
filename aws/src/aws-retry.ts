/**
 * Retries for every AWS call the connector makes, with the core's back-off.
 *
 * The SDK decides WHETHER an error is worth another attempt: it knows each
 * service's throttling and transient errors (Security Hub's 429
 * TooManyRequestsException and LimitExceededException, DynamoDB's
 * ProvisionedThroughputExceededException, a 5xx, a dropped connection) and
 * reads Retry-After. The core decides HOW LONG to wait, the same exponential
 * back-off with full jitter it uses for ComplyTrain, never shorter than the
 * server's own hint.
 */

import { DEFAULT_RETRY_POLICY, retryDelayMs, type RetryPolicy } from '@complytrain/control-connector-core';

type RetryErrorType = 'THROTTLING' | 'TRANSIENT' | 'SERVER_ERROR' | 'CLIENT_ERROR';

interface RetryErrorInfo {
    errorType: RetryErrorType;
    retryAfterHint?: Date;
    error?: { name?: string };
}

class Token {
    private readonly count: number;
    private readonly delay: number;

    constructor(count: number, delay: number) {
        this.count = count;
        this.delay = delay;
    }

    getRetryCount(): number {
        return this.count;
    }

    getRetryDelay(): number {
        return this.delay;
    }
}

/** An SDK v3 retry strategy (its `RetryStrategyV2` shape) driven by a core retry policy. */
export class CoreRetryStrategy {
    readonly mode = 'standard';
    private readonly policy: RetryPolicy;
    private readonly random: () => number;
    private readonly final: ReadonlySet<string>;

    /**
     * `final` names errors that are answers rather than failures for this
     * client, and are never retried: AWS Config says LimitExceededException
     * when an evaluation of the rules is already running, which waiting a few
     * seconds does not change.
     */
    constructor(policy: RetryPolicy = DEFAULT_RETRY_POLICY, options: { final?: readonly string[]; random?: () => number } = {}) {
        this.policy = policy;
        this.random = options.random ?? Math.random;
        this.final = new Set(options.final ?? []);
    }

    async acquireInitialRetryToken(_scope: string): Promise<Token> {
        return new Token(0, 0);
    }

    async refreshRetryTokenForRetry(token: Token, errorInfo: RetryErrorInfo): Promise<Token> {
        // Attempts made so far: the first one plus every retry.
        const attempts = token.getRetryCount() + 1;
        if (errorInfo.errorType === 'CLIENT_ERROR') throw new Error('The error is not retryable');
        if (errorInfo.error?.name && this.final.has(errorInfo.error.name)) throw new Error(`${errorInfo.error.name} is final`);
        if (attempts >= this.policy.maxAttempts) throw new Error(`No attempts left after ${attempts}`);
        const hintMs = errorInfo.retryAfterHint ? Math.max(0, errorInfo.retryAfterHint.getTime() - Date.now()) : null;
        return new Token(attempts, retryDelayMs(this.policy, attempts, hintMs, this.random()));
    }

    recordSuccess(_token: Token): void {
        // Nothing to account for: the policy keeps no shared retry budget.
    }
}
