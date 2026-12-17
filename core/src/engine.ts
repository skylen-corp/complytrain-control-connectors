/**
 * A check engine: where a connector gets the result of a check. Security Hub
 * is one; a connector's own checks would be another. The protocol core never
 * changes to add an engine.
 */

/** What a check looks at, taken from the bound target's dimensions. */
export interface CheckScope {
    targetCode: string | null;
    targetKind: string | null;
    /** Only the dimensions the route names, e.g. `aws_account` and `region`. */
    dimensions: Record<string, string>;
}

/** How soon a freshly requested evaluation can be read. */
export type FreshEvaluation =
    /** The engine evaluates when read; nothing to wait for. */
    | { mode: 'synchronous' }
    /** Evaluation was requested; read after this instant to see it. */
    | { mode: 'after'; readAfter: Date }
    /** The source cannot be asked to re-evaluate; what it has is all there is. */
    | { mode: 'unavailable' };

export interface ResourceResult {
    /** The cloud's identifier, e.g. an ARN. */
    resourceId: string;
    passed: boolean;
    /** Why it failed, for whoever investigates. Shown, never interpreted. */
    detail?: string;
}

export interface CheckReading {
    /** One entry per resource the check examined. Empty when there was nothing to examine. */
    results: ResourceResult[];
    /** When the source last evaluated what is returned, or null when it does not say. */
    sourceEvaluatedAt: Date | null;
    /**
     * Why nothing was examined, when `results` is empty, e.g. "the control is
     * disabled". Sent with the not-assessed report, so whoever reads it knows
     * what to change. Ignored when there are results.
     */
    notAssessedReason?: string;
    /**
     * How to read the results, when the count needs a word of explanation,
     * e.g. "resources the check excludes are counted as passed". Sent as the
     * report's conclusion when something was examined, so it is seen whether
     * or not anything failed. Ignored when there are no results.
     */
    note?: string;
}

export interface CheckEngine {
    /** The name routes use, e.g. `security-hub`. */
    readonly name: string;
    supports(checkId: string): boolean;
    /** Ask the source to evaluate these checks again in this scope, where it can. */
    requestFresh(checkIds: string[], scope: CheckScope): Promise<FreshEvaluation>;
    /**
     * The check's current result in this scope. `notBefore`, when given, is the
     * instant a fresh evaluation was requested: an engine that can tell returns
     * results evaluated after it where the source has them. What it returns is
     * reported either way, with its `sourceEvaluatedAt`.
     */
    read(checkId: string, scope: CheckScope, notBefore: Date | null): Promise<CheckReading>;
}
