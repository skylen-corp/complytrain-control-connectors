/**
 * The worker function: enrolls, then lists the work ComplyTrain has for this
 * connector, reads each item's checks (Security Hub controls, AWS Assurance
 * controls) and reports them.
 *
 * It runs when:
 * - `tick`: its schedule fires, every minute in poll mode and every 15 minutes
 *   in webhook mode (the sweep for scheduled work and for a trigger that never
 *   arrived);
 * - `trigger`: the receiver accepted a verified "re-evaluate now" trigger;
 * - `wake`: a one-time schedule it created fires, to read a re-check after AWS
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
import { AssuranceEngine } from './assurance-engine.ts';
import type { AwsClients } from './aws-clients.ts';
import { ensureEnrolled, producerCredentials, type Enrollment } from './credentials.ts';
import { functionIdentity, type WorkerEnvironment } from './environment.ts';
import { installerWording } from './installer.ts';
import { AccountResolver } from './scope.ts';
import { SecurityHubEngine } from './security-hub-engine.ts';
import { ConnectorState, type PendingSet } from './state.ts';
import { WakeUps } from './wake-up.ts';

export type WorkerAction = 'tick' | 'trigger' | 'wake';

export interface LambdaContext {
    invokedFunctionArn: string;
    awsRequestId: string;
    getRemainingTimeInMillis(): number;
}

export interface WorkerDeps {
    env: WorkerEnvironment;
    clients: AwsClients;
    complyTrain: ComplyTrainClient;
    /** One per pack the release answers. */
    catalogues: readonly RoutingCatalogue[];
    connectorVersion: string;
    logger: Logger;
    /** Shared across warm invocations so organisational units are not listed on every run. */
    resolver: AccountResolver;
}

export type WorkerResult =
    | { status: 'done'; passes: number; outcomes: Array<{ status: ItemOutcome['status']; bindingId: string }> }
    /** Another run holds the lease. */
    | { status: 'busy' }
    | { status: 'not_enrolled'; message: string };

/** Kept back from the Lambda's remaining time for saving state and scheduling. */
const RESERVE_MS = 20_000;
/** A pass is not started with less than this left; the work goes to a wake-up instead. */
const MIN_PASS_MS = 30_000;

export function parseWorkerAction(event: unknown): WorkerAction {
    const action = (event as { action?: unknown } | null)?.action;
    if (action === 'tick' || action === 'trigger' || action === 'wake') return action;
    throw new Error(`The worker does not know the event ${JSON.stringify(event)?.slice(0, 200)}`);
}

export function enrollmentContext(deps: WorkerDeps, accountId: string) {
    return {
        complyTrain: deps.complyTrain,
        secretsManager: deps.clients.secretsManager,
        secretId: deps.env.secretId,
        accountId,
        connectorVersion: deps.connectorVersion,
        triggerMode: deps.env.triggerMode,
        triggerUrl: deps.env.triggerUrl,
        expectedProducerCode: deps.env.producerCode,
        installer: deps.env.installedWith,
        logger: deps.logger
    };
}

export async function runWorker(action: WorkerAction, context: LambdaContext, deps: WorkerDeps): Promise<WorkerResult> {
    const log = deps.logger;
    const identity = functionIdentity(context.invokedFunctionArn);
    const state = new ConnectorState(deps.clients.dynamoDb, deps.env.stateTable);
    const wakeUps = new WakeUps(deps.clients.scheduler, {
        groupName: deps.env.scheduleGroup, functionArn: identity.functionArn, roleArn: deps.env.schedulerRoleArn
    });
    const holder = context.awsRequestId;
    const leaseUntil = () => Date.now() + context.getRemainingTimeInMillis() + 5_000;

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
        const enrollment: Enrollment = await ensureEnrolled(enrollmentContext(deps, identity.accountId));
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

        const securityHub = new SecurityHubEngine({
            clients: deps.clients,
            homeAccountId: identity.accountId,
            stackScope: deps.env.stackScope,
            resolver: deps.resolver,
            recheckWaitMs: deps.env.recheckWaitSeconds * 1000,
            logger: log,
            ...(deps.env.readSecurityHub ? {} : { notRead: installerWording(deps.env.installedWith).readSecurityHub })
        });
        const assuranceSetUp = deps.env.assurance;
        const assurance = new AssuranceEngine({
            settings: assuranceSetUp ? { environmentArn: assuranceSetUp.environmentArn, project: assuranceSetUp.project } : null,
            client: assuranceSetUp ? deps.clients.assurance(assuranceSetUp.region) : null,
            howToSetUp: installerWording(deps.env.installedWith).setUpAssurance,
            recheckWaitMs: deps.env.recheckWaitSeconds * 1000,
            logger: log
        });
        const connector = {
            client: deps.complyTrain,
            credentials: producerCredentials(enrollment.credentials),
            catalogues: deps.catalogues,
            engines: [securityHub, assurance],
            logger: log
        };

        const outcomes: Array<{ status: ItemOutcome['status']; bindingId: string }> = [];
        let passes = 0;
        for (;;) {
            if (context.getRemainingTimeInMillis() < RESERVE_MS + MIN_PASS_MS) {
                wakeAgain = new Date();
                break;
            }
            const deadline = Date.now() + context.getRemainingTimeInMillis() - RESERVE_MS;
            const pass = await onePass(connector, state, wakeUps, deadline, log);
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
                await wakeUps.schedule(wakeAgain, 'rerun');
            } catch (error) {
                // The next tick does the work instead; an error here must not hide the run's own.
                log.error('Could not schedule the next run', { error: (error as Error).message });
            }
        }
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
    connector: Parameters<typeof runWork>[0], state: ConnectorState, wakeUps: WakeUps, deadline: number, log: Logger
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
        next.push({ ...result.pending, expiresAt });
        await wakeUps.schedule(new Date(result.pending.readAfter), 'recheck');
        log.info('Re-checks wait for a fresh evaluation', { recheckRequestIds: result.pending.recheckRequestIds, readAfter: result.pending.readAfter });
    }
    // An idle tick writes nothing.
    if (JSON.stringify(next) !== JSON.stringify(sets)) await state.savePendingRechecks(next);

    return {
        outcomes: result.outcomes,
        moreDue,
        leftForLater: result.outcomes.some(o => o.status === 'skipped'),
        retryAt
    };
}
