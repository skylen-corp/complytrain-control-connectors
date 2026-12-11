/**
 * One pass over the connector's work: fetch the work list, read each item's
 * checks from its engines, and report.
 *
 * Every platform calls this the same way, on a schedule, on a trigger, or on
 * resuming a re-check it deferred. A re-check whose engine needs time to
 * evaluate again is not waited for here (a Lambda cannot wait long): the run
 * returns it as `pending`, and the platform calls again after `readAfter` with
 * `resume`.
 */

import { findRoute, type ControlRoute, type RoutingCatalogue } from './catalogue.ts';
import type { ComplyTrainClient, ProducerCredentials } from './client.ts';
import type { CheckEngine, CheckReading, CheckScope } from './engine.ts';
import type { ControlReport, ControlReportResult, Finding, RecheckWorkItem, WorkItem } from './protocol.ts';
import { boundFindings } from './validation.ts';

export interface Logger {
    info(message: string, fields?: Record<string, unknown>): void;
    warn(message: string, fields?: Record<string, unknown>): void;
    error(message: string, fields?: Record<string, unknown>): void;
}

/** One JSON line per event, the shape CloudWatch, Azure Monitor and Cloud Logging all parse. */
export const jsonLogger: Logger = {
    info: (message, fields) => console.log(JSON.stringify({ level: 'info', message, ...fields })),
    warn: (message, fields) => console.warn(JSON.stringify({ level: 'warn', message, ...fields })),
    error: (message, fields) => console.error(JSON.stringify({ level: 'error', message, ...fields }))
};

export interface Connector {
    client: ComplyTrainClient;
    credentials: ProducerCredentials;
    catalogue: RoutingCatalogue;
    engines: CheckEngine[];
    logger?: Logger;
}

export interface ResumeState {
    recheckRequestIds: string[];
    /** When the fresh evaluation was requested, ISO 8601. */
    notBefore: string;
}

export interface PendingRecheck extends ResumeState {
    /** Call again with `resume` after this instant, ISO 8601. */
    readAfter: string;
}

export type ItemOutcome =
    | { status: 'reported'; item: WorkItem; result: ControlReportResult }
    /** Reported as not assessed, because this connector cannot evaluate it; the reason is in the report. */
    | { status: 'not_assessed'; item: WorkItem; reason: string; result: ControlReportResult }
    | { status: 'failed'; item: WorkItem; error: string }
    | { status: 'deferred'; item: RecheckWorkItem }
    /** Left for the next run because the deadline came first. */
    | { status: 'skipped'; item: WorkItem };

export interface RunResult {
    outcomes: ItemOutcome[];
    pending: PendingRecheck | null;
}

/** A re-check is reported this long before ComplyTrain would time it out. */
const RECHECK_EXPIRY_MARGIN_MS = 60_000;

type Plan =
    | { item: WorkItem; route: ControlRoute; scope: CheckScope }
    | { item: WorkItem; unroutable: string };

export function idempotencyKeyFor(item: WorkItem): string {
    return item.kind === 'recheck' ? `recheck:${item.recheckRequestId}` : `occurrence:${item.occurrenceId}`;
}

function utcDate(at: Date): string {
    return at.toISOString().slice(0, 10);
}

function plan(item: WorkItem, catalogue: RoutingCatalogue, engines: Map<string, CheckEngine>): Plan {
    const route = findRoute(catalogue, item.controlCode);
    if (!route) {
        return { item, unroutable: `This connector release (pack ${catalogue.pack.code} ${catalogue.pack.version}) has no route for control ${item.controlCode}.` };
    }
    if (item.targetKind === null || !route.targetKinds.includes(item.targetKind)) {
        return { item, unroutable: `Control ${item.controlCode} is evaluated on targets of kind ${route.targetKinds.join(' or ')}, and this binding's target is ${item.targetKind ?? 'not set'}.` };
    }
    const missing = route.scopeDimensions.filter(d => !item.targetDimensions[d]);
    if (missing.length > 0) {
        return { item, unroutable: `Target ${item.targetCode ?? '(none)'} has no ${missing.join(', ')} dimension, which control ${item.controlCode} is scoped by.` };
    }
    for (const check of route.checks) {
        if (!engines.get(check.engine)?.supports(check.checkId)) {
            return { item, unroutable: `Engine ${check.engine} in this release does not support check ${check.checkId}.` };
        }
    }
    const dimensions: Record<string, string> = {};
    for (const d of route.scopeDimensions) dimensions[d] = item.targetDimensions[d] as string;
    return { item, route, scope: { targetCode: item.targetCode, targetKind: item.targetKind, dimensions } };
}

/**
 * The checks' readings as one observation. A resource examined by several
 * checks passes only if it passed all of them; each failure is its own finding.
 * The source evaluation time is the oldest one, so the report never claims to
 * be fresher than its stalest part.
 */
export function combineReadings(readings: Array<{ checkId: string; reading: CheckReading }>): {
    examined: number; passed: number; findings: Finding[]; sourceEvaluatedAt: Date | null;
} {
    const failedResources = new Set<string>();
    const resources = new Set<string>();
    const findings: Finding[] = [];
    let oldest: Date | null = null;
    for (const { checkId, reading } of readings) {
        for (const result of reading.results) {
            resources.add(result.resourceId);
            if (!result.passed) {
                failedResources.add(result.resourceId);
                findings.push({ resource: result.resourceId, check: checkId, ...(result.detail ? { detail: result.detail } : {}) });
            }
        }
        if (reading.sourceEvaluatedAt && (oldest === null || reading.sourceEvaluatedAt < oldest)) {
            oldest = reading.sourceEvaluatedAt;
        }
    }
    return {
        examined: resources.size,
        passed: resources.size - failedResources.size,
        findings,
        sourceEvaluatedAt: oldest
    };
}

function answering(item: WorkItem): Pick<ControlReport, 'occurrenceId' | 'recheckRequestId'> {
    return item.kind === 'recheck' ? { recheckRequestId: item.recheckRequestId } : { occurrenceId: item.occurrenceId };
}

export async function runWork(connector: Connector, options: { deadline?: number; resume?: ResumeState } = {}): Promise<RunResult> {
    const log = connector.logger ?? jsonLogger;
    const engines = new Map(connector.engines.map(engine => [engine.name, engine]));
    const call = options.deadline !== undefined ? { deadline: options.deadline } : {};
    const resumed = new Set(options.resume?.recheckRequestIds ?? []);
    const resumedNotBefore = options.resume ? new Date(options.resume.notBefore) : null;

    const { work } = await connector.client.listWork(connector.credentials, { includeRechecks: true, ...call });
    const plans = work.map(item => plan(item, connector.catalogue, engines));
    const outcomes: ItemOutcome[] = [];

    // Re-checks seen for the first time: ask each engine to evaluate again.
    const requestedAt = new Date();
    const notBeforeById = new Map<string, Date | null>();
    let readAfter: Date | null = null;
    const deferred: RecheckWorkItem[] = [];

    for (const p of plans) {
        if ('unroutable' in p || p.item.kind !== 'recheck') continue;
        const item = p.item;
        if (resumed.has(item.recheckRequestId)) {
            notBeforeById.set(item.recheckRequestId, resumedNotBefore);
            continue;
        }
        let waitUntil: Date | null = null;
        try {
            for (const engineName of new Set(p.route.checks.map(c => c.engine))) {
                const checkIds = p.route.checks.filter(c => c.engine === engineName).map(c => c.checkId);
                const fresh = await (engines.get(engineName) as CheckEngine).requestFresh(checkIds, p.scope);
                if (fresh.mode === 'after' && (waitUntil === null || fresh.readAfter > waitUntil)) waitUntil = fresh.readAfter;
            }
        } catch (error) {
            // The source could not be asked; what it already has is still worth reporting.
            log.warn('Requesting a fresh evaluation failed; reporting the current result', {
                recheckRequestId: item.recheckRequestId, controlCode: item.controlCode, error: (error as Error).message
            });
        }
        const latest = new Date(Date.parse(item.expiresAt) - RECHECK_EXPIRY_MARGIN_MS);
        if (waitUntil !== null && waitUntil > requestedAt && latest > requestedAt) {
            const until = waitUntil < latest ? waitUntil : latest;
            deferred.push(item);
            outcomes.push({ status: 'deferred', item });
            if (readAfter === null || until > readAfter) readAfter = until;
        } else {
            notBeforeById.set(item.recheckRequestId, requestedAt);
        }
    }
    const deferredIds = new Set(deferred.map(d => d.recheckRequestId));

    for (const p of plans) {
        const item = p.item;
        if (item.kind === 'recheck' && deferredIds.has(item.recheckRequestId)) continue;
        if (options.deadline !== undefined && Date.now() >= options.deadline) {
            outcomes.push({ status: 'skipped', item });
            continue;
        }
        const today = utcDate(new Date());

        if ('unroutable' in p) {
            try {
                const result = await connector.client.submitControlReport(connector.credentials, item.bindingId, {
                    idempotencyKey: idempotencyKeyFor(item),
                    periodEnd: today,
                    examined: 0,
                    passed: 0,
                    ...answering(item),
                    conclusion: `Not assessed. ${p.unroutable}`
                }, call);
                log.warn('Reported as not assessed', { bindingId: item.bindingId, controlCode: item.controlCode, reason: p.unroutable });
                outcomes.push({ status: 'not_assessed', item, reason: p.unroutable, result });
            } catch (error) {
                log.error('Reporting failed', { bindingId: item.bindingId, controlCode: item.controlCode, error: (error as Error).message });
                outcomes.push({ status: 'failed', item, error: (error as Error).message });
            }
            continue;
        }

        try {
            const notBefore = item.kind === 'recheck' ? notBeforeById.get(item.recheckRequestId) ?? null : null;
            const readings: Array<{ checkId: string; reading: CheckReading }> = [];
            for (const check of p.route.checks) {
                const engine = engines.get(check.engine) as CheckEngine;
                readings.push({ checkId: check.checkId, reading: await engine.read(check.checkId, p.scope, notBefore) });
            }
            const combined = combineReadings(readings);
            const result = await connector.client.submitControlReport(connector.credentials, item.bindingId, {
                idempotencyKey: idempotencyKeyFor(item),
                periodEnd: today,
                examined: combined.examined,
                passed: combined.passed,
                ...(combined.findings.length > 0 ? { findings: boundFindings(combined.findings) } : {}),
                ...answering(item),
                ...(combined.sourceEvaluatedAt ? { sourceEvaluatedAt: combined.sourceEvaluatedAt.toISOString() } : {})
            }, call);
            log.info('Reported', {
                bindingId: item.bindingId, controlCode: item.controlCode, outcome: result.outcome,
                examined: combined.examined, passed: combined.passed, reportId: result.reportId
            });
            outcomes.push({ status: 'reported', item, result });
        } catch (error) {
            log.error('Evaluating or reporting failed; the item stays open for the next run', {
                bindingId: item.bindingId, controlCode: item.controlCode, error: (error as Error).message
            });
            outcomes.push({ status: 'failed', item, error: (error as Error).message });
        }
    }

    return {
        outcomes,
        pending: deferred.length > 0 && readAfter !== null
            ? { recheckRequestIds: deferred.map(d => d.recheckRequestId), notBefore: requestedAt.toISOString(), readAfter: readAfter.toISOString() }
            : null
    };
}
