/**
 * The worker: enrolls, then lists the work ComplyTrain has for this
 * connector, reads each item's Defender for Cloud and Azure Policy results
 * and reports them.
 *
 * It runs when:
 * - `tick`: its timer fires, every minute in poll mode and every 15 minutes in
 *   webhook mode (the sweep for scheduled work and for a trigger that never
 *   arrived);
 * - `trigger`: the receiver accepted a verified "re-evaluate now" trigger and
 *   queued it;
 * - `wake`: a wake-up it queued came due, to read a re-check after Azure
 *   evaluated again, or to run again for work that arrived during a run.
 *
 * Runs never overlap: a run holds a lease in the state table. A tick that
 * finds the lease taken does nothing (the next tick comes soon); a trigger or
 * wake-up asks the holder to run once more before it lets go.
 */

import {
    ComplyTrainClient, runWork,
    type ItemOutcome, type Logger, type RecheckWorkItem, type RoutingCatalogue
} from '@complytrain/control-connector-core';
import type { AzureClients } from './azure-clients.ts';
import { CredentialStore, ensureEnrolled, producerCredentials, type Enrollment, type EnrollmentContext } from './credentials.ts';
import { DefenderEngine } from './defender-engine.ts';
import type { ConnectorEnvironment } from './environment.ts';
import { installerWording } from './installer.ts';
import { PolicyEngine } from './policy-engine.ts';
import type { SubscriptionResolver } from './scope.ts';
import { ConnectorState, newPendingSetId, type PendingSet } from './state.ts';
import { WorkQueue } from './wake-up.ts';

export type WorkerAction = 'tick' | 'trigger' | 'wake';

/** host.json's `functionTimeout`: the Functions host ends an execution that runs longer. A test keeps the two equal. */
export const FUNCTION_TIMEOUT_MS = 10 * 60_000;

/** One execution of a function: its id and the time it has left. */
export interface Invocation {
    id: string;
    remainingMs(): number;
}

/** An execution that started now and may run until the host's timeout. */
export function invocation(id: string, timeoutMs: number = FUNCTION_TIMEOUT_MS): Invocation {
    const endsAt = Date.now() + timeoutMs;
    return { id, remainingMs: () => Math.max(0, endsAt - Date.now()) };
}

export interface WorkerDeps {
    env: ConnectorEnvironment;
    clients: AzureClients;
    complyTrain: ComplyTrainClient;
    catalogue: RoutingCatalogue;
    connectorVersion: string;
    logger: Logger;
    /** Shared across warm executions so management groups are not resolved on every run. */
    resolver: SubscriptionResolver;
}

export type WorkerResult =
    | { status: 'done'; passes: number; outcomes: Array<{ status: ItemOutcome['status']; bindingId: string }> }
    /** Another run holds the lease. */
    | { status: 'busy' }
    | { status: 'not_enrolled'; message: string };

/** Kept back from the execution's remaining time for saving state and queueing. */
const RESERVE_MS = 20_000;
/** A pass is not started with less than this left; the work goes to a wake-up instead. */
const MIN_PASS_MS = 30_000;
/** How long past its expected end a lease is kept, so a slow final write does not let another run in. */
const LEASE_SLACK_MS = 5_000;

/** The action a work-queue message asks for. The Functions host hands JSON messages over parsed. */
export function parseWorkerAction(message: unknown): Exclude<WorkerAction, 'tick'> {
    let value = message;
    if (typeof value === 'string') {
        try {
            value = JSON.parse(value);
        } catch {
            // Reported below with the message itself.
        }
    }
    const action = (value as { action?: unknown } | null)?.action;
    if (action === 'trigger' || action === 'wake') return action;
    throw new Error(`The worker does not know the message ${JSON.stringify(message)?.slice(0, 200)}`);
}

export function enrollmentContext(deps: WorkerDeps): EnrollmentContext {
    return {
        complyTrain: deps.complyTrain,
        store: new CredentialStore(deps.clients.secrets),
        tenantId: deps.env.tenantId,
        connectorVersion: deps.connectorVersion,
        triggerMode: deps.env.triggerMode,
        triggerUrl: deps.env.triggerUrl,
        expectedProducerCode: deps.env.producerCode,
        installer: deps.env.installedWith,
        logger: deps.logger
    };
}

export async function runWorker(action: WorkerAction, execution: Invocation, deps: WorkerDeps): Promise<WorkerResult> {
    const log = deps.logger;
    const state = new ConnectorState(deps.clients.state);
    const queue = new WorkQueue(deps.clients.workQueue);
    const holder = execution.id;
    const leaseUntil = () => Date.now() + execution.remainingMs() + LEASE_SLACK_MS;

    if (!await state.acquireLease(holder, leaseUntil())) {
        if (action === 'tick') return { status: 'busy' };
        // The holder runs once more for this. If it let go in the meantime, take the lease instead.
        if (await state.requestRerun()) return { status: 'busy' };
        if (!await state.acquireLease(holder, leaseUntil())) {
            await state.requestRerun();
            return { status: 'busy' };
        }
    }

    let released = false;
    let wakeAgain: Date | null = null;
    try {
        const enrollment: Enrollment = await ensureEnrolled(enrollmentContext(deps));
        if (enrollment.status !== 'enrolled') {
            log.error('The connector is not enrolled with ComplyTrain', { message: enrollment.message });
            return { status: 'not_enrolled', message: enrollment.message };
        }
        if (enrollment.credentials.triggerMode !== deps.env.triggerMode) {
            const wording = installerWording(deps.env.installedWith);
            log.error(`The connector's ${wording.triggerModeSetting} differs from the mode ComplyTrain registered at enrollment; polling continues. `
                + `To change the mode, issue a new enrollment token in ComplyTrain and ${wording.applyNewTokenAndMode}.`, {
                installed: deps.env.triggerMode, enrolled: enrollment.credentials.triggerMode
            });
        }
        if (action === 'tick') await pruneNonces(state, log);

        const common = { clients: deps.clients, installScope: deps.env.installScope, resolver: deps.resolver, logger: log };
        const connector = {
            client: deps.complyTrain,
            credentials: producerCredentials(enrollment.credentials),
            catalogues: [deps.catalogue],
            engines: [
                new DefenderEngine(common),
                new PolicyEngine({ ...common, evaluationAllowed: deps.env.policyEvaluation, recheckWaitMs: deps.env.recheckWaitSeconds * 1000 })
            ],
            logger: log
        };

        const outcomes: Array<{ status: ItemOutcome['status']; bindingId: string }> = [];
        let passes = 0;
        for (;;) {
            if (execution.remainingMs() < RESERVE_MS + MIN_PASS_MS) {
                wakeAgain = new Date();
                break;
            }
            const deadline = Date.now() + execution.remainingMs() - RESERVE_MS;
            const pass = await onePass(connector, state, queue, deadline, log);
            passes++;
            outcomes.push(...pass.outcomes.map(o => ({ status: o.status, bindingId: o.item.bindingId })));
            if (pass.retryAt !== null && (wakeAgain === null || pass.retryAt < wakeAgain)) wakeAgain = pass.retryAt;
            if (pass.leftForLater) {
                wakeAgain = new Date();
                break;
            }
            if (pass.moreDue) continue;
            if (await state.releaseLease(holder) === 'released') {
                released = true;
                break;
            }
        }
        return { status: 'done', passes, outcomes };
    } finally {
        if (!released) await state.dropLease(holder);
        if (wakeAgain !== null) {
            try {
                await queue.enqueue({ action: 'wake', reason: 'rerun' }, wakeAgain);
            } catch (error) {
                // The next tick does the work instead; an error here must not hide the run's own.
                log.error('Could not queue the next run', { error: (error as Error).message });
            }
        }
    }
}

/** Table storage has no expiry: the ticks delete nonces whose triggers can no longer be replayed. */
async function pruneNonces(state: ConnectorState, log: Logger): Promise<void> {
    try {
        await state.pruneNonces();
    } catch (error) {
        // The next tick tries again; stale nonces only take a little space.
        log.warn('Could not delete expired trigger nonces', { error: (error as Error).message });
    }
}

interface PassResult {
    outcomes: ItemOutcome[];
    /** Another deferred re-check came due during this pass. */
    moreDue: boolean;
    /** Items were skipped because the deadline came. */
    leftForLater: boolean;
    /** A resumed re-check failed to report and should be tried again then. */
    retryAt: Date | null;
}

async function onePass(
    connector: Parameters<typeof runWork>[0], state: ConnectorState, queue: WorkQueue, deadline: number, log: Logger
): Promise<PassResult> {
    const startedAt = Date.now();
    const sets = await state.pendingRechecks();
    const due = sets.filter(set => Date.parse(set.readAfter) <= startedAt).sort((a, b) => Date.parse(a.readAfter) - Date.parse(b.readAfter));
    // One deferred group per pass, so each keeps the instant its own fresh evaluation was requested.
    const resumed = due[0] ?? null;
    const awaiting = sets.filter(set => set !== resumed).flatMap(set => set.recheckRequestIds);

    const result = await runWork(connector, {
        deadline,
        awaiting,
        ...(resumed ? { resume: { recheckRequestIds: resumed.recheckRequestIds, notBefore: resumed.notBefore } } : {})
    });

    const byRecheck = new Map<string, ItemOutcome>();
    for (const outcome of result.outcomes) {
        if (outcome.item.kind === 'recheck') byRecheck.set(outcome.item.recheckRequestId, outcome);
    }
    const next: PendingSet[] = [];
    let retryAt: Date | null = null;
    let moreDue = false;
    const now = Date.now();
    for (const set of sets) {
        // A re-check no longer in the work list was answered or expired; either way it is not waited for any more.
        const ids = set.recheckRequestIds.filter(id => {
            const outcome = byRecheck.get(id);
            if (!outcome) return false;
            if (set === resumed) return outcome.status === 'failed' || outcome.status === 'skipped';
            return true;
        });
        if (ids.length === 0) continue;
        next.push({ ...set, recheckRequestIds: ids });
        if (set === resumed) retryAt = new Date(now + 60_000);
        else if (Date.parse(set.readAfter) <= now) moreDue = true;
    }

    if (result.pending) {
        const items = result.pending.recheckRequestIds
            .map(id => byRecheck.get(id)?.item)
            .filter((item): item is RecheckWorkItem => item?.kind === 'recheck');
        const expiresAt = new Date(Math.max(...items.map(item => Date.parse(item.expiresAt)))).toISOString();
        next.push({ id: newPendingSetId(), ...result.pending, expiresAt });
        await queue.enqueue({ action: 'wake', reason: 'recheck' }, new Date(result.pending.readAfter));
        log.info('Re-checks wait for a fresh evaluation', { recheckRequestIds: result.pending.recheckRequestIds, readAfter: result.pending.readAfter });
    }
    // Writes only what changed: an idle tick writes nothing.
    await state.savePendingRechecks(next, sets);

    return {
        outcomes: result.outcomes,
        moreDue,
        leftForLater: result.outcomes.some(o => o.status === 'skipped'),
        retryAt
    };
}
