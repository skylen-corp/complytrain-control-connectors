/**
 * The worker job: enrolls, then lists the work ComplyTrain has for this
 * connector, reads each item's Security Health Analytics findings and reports
 * them.
 *
 * Each run is one execution of the Cloud Run job, started:
 * - `tick`: by Cloud Scheduler, every minute in poll mode and every 15 minutes
 *   in webhook mode (the sweep for scheduled work and for a trigger that never
 *   arrived);
 * - `trigger`: by the receiver, which accepted a verified "re-evaluate now"
 *   trigger;
 * - `rerun`: by a run that left work for later, when its task timeout came.
 * (`enroll` is the install's own step, in install-enrollment.ts.)
 *
 * Runs never overlap: a run holds a lease in Firestore. A tick that finds the
 * lease taken does nothing (the next tick comes soon); a trigger or rerun asks
 * the holder to run once more before it lets go.
 */

import {
    ComplyTrainClient, runWork,
    type ItemOutcome, type Logger
} from '@complytrain/control-connector-core';
import type { ShippedCatalogue } from './catalogue.ts';
import { APPLY_NEW_TOKEN_AND_MODE, CredentialStore, ensureEnrolled, producerCredentials, type EnrollmentContext } from './credentials.ts';
import type { WorkerEnvironment } from './environment.ts';
import type { GoogleClients } from './google-clients.ts';
import { SecurityCommandCenterEngine } from './security-command-center-engine.ts';
import { ConnectorState } from './state.ts';

export type WorkerAction = 'tick' | 'trigger' | 'rerun';

export interface RunContext {
    /** Unique to this run: the execution's name and attempt. */
    holder: string;
    /** When the job's task timeout ends this run, epoch milliseconds. */
    endsAt: number;
}

export interface WorkerDeps {
    env: WorkerEnvironment;
    clients: GoogleClients;
    complyTrain: ComplyTrainClient;
    catalogue: ShippedCatalogue;
    connectorVersion: string;
    logger: Logger;
}

export type WorkerResult =
    | { status: 'done'; passes: number; outcomes: Array<{ status: ItemOutcome['status']; bindingId: string }> }
    /** Another run holds the lease. */
    | { status: 'busy' }
    | { status: 'not_enrolled'; message: string };

/** Kept back from the task timeout for letting go of the lease and starting a rerun. */
const RESERVE_MS = 20_000;
/** A pass is not started with less than this left; the work goes to a rerun instead. */
const MIN_PASS_MS = 30_000;

export function parseWorkerAction(value: string | undefined): WorkerAction {
    if (value === 'tick' || value === 'trigger' || value === 'rerun') return value;
    throw new Error(`The worker does not know the action ${JSON.stringify(value)}`);
}

export function remainingMs(context: RunContext): number {
    return Math.max(0, context.endsAt - Date.now());
}

export function connectorState(deps: Pick<WorkerDeps, 'env' | 'clients'>): ConnectorState {
    return new ConnectorState(deps.clients.firestore, deps.env.database, deps.clients.callOptions);
}

export function enrollmentContext(deps: WorkerDeps, store: CredentialStore = credentialStore(deps)): EnrollmentContext {
    return {
        complyTrain: deps.complyTrain,
        store,
        accountId: deps.env.accountId,
        connectorVersion: deps.connectorVersion,
        triggerMode: deps.env.triggerMode,
        triggerUrl: deps.env.triggerUrl,
        expectedProducerCode: deps.env.producerCode,
        logger: deps.logger
    };
}

export function credentialStore(deps: Pick<WorkerDeps, 'env' | 'clients'>): CredentialStore {
    return new CredentialStore(deps.clients.secretManager, deps.env.secretName, deps.clients.callOptions);
}

/** Start another execution of the worker's job, for a trigger or for work left over. */
export async function startWorker(clients: GoogleClients, job: string, action: 'trigger' | 'rerun'): Promise<void> {
    // The operation is not waited for: the execution runs on its own, and its result is its own logs.
    await clients.jobs.runJob({ name: job, overrides: { containerOverrides: [{ args: ['worker', action] }] } }, clients.callOptions);
}

export async function runWorker(action: WorkerAction, context: RunContext, deps: WorkerDeps): Promise<WorkerResult> {
    const log = deps.logger;
    const state = connectorState(deps);
    const holder = context.holder;
    const leaseUntil = () => context.endsAt + 5_000;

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
    let runAgain = false;
    try {
        const enrollment = await ensureEnrolled(enrollmentContext(deps));
        if (enrollment.status !== 'enrolled') {
            log.error('The connector is not enrolled with ComplyTrain', { message: enrollment.message });
            return { status: 'not_enrolled', message: enrollment.message };
        }
        if (enrollment.credentials.triggerMode !== deps.env.triggerMode) {
            log.error('The connector\'s trigger_mode differs from the mode ComplyTrain registered at enrollment; polling continues. '
                + `To change the mode, issue a new enrollment token in ComplyTrain and ${APPLY_NEW_TOKEN_AND_MODE}.`, {
                installed: deps.env.triggerMode, enrolled: enrollment.credentials.triggerMode
            });
        }

        const engine = new SecurityCommandCenterEngine({
            clients: deps.clients,
            counting: deps.catalogue.counting,
            availability: deps.catalogue.availability,
            activation: deps.env.activation,
            installScope: deps.env.installScope,
            location: deps.env.findingsLocation,
            logger: log
        });
        const connector = {
            client: deps.complyTrain,
            credentials: producerCredentials(enrollment.credentials),
            catalogues: [deps.catalogue],
            engines: [engine],
            logger: log
        };

        const outcomes: Array<{ status: ItemOutcome['status']; bindingId: string }> = [];
        let passes = 0;
        for (;;) {
            if (remainingMs(context) < RESERVE_MS + MIN_PASS_MS) {
                runAgain = true;
                break;
            }
            // The engine never defers a re-check (Security Command Center cannot be asked to scan
            // again), so a pass answers everything it lists and leaves nothing pending.
            const pass = await runWork(connector, { deadline: Date.now() + remainingMs(context) - RESERVE_MS });
            passes++;
            outcomes.push(...pass.outcomes.map(o => ({ status: o.status, bindingId: o.item.bindingId })));
            if (pass.outcomes.some(o => o.status === 'skipped')) {
                runAgain = true;
                break;
            }
            if (await state.releaseLease(holder) === 'released') {
                released = true;
                break;
            }
        }
        return { status: 'done', passes, outcomes };
    } finally {
        if (!released) await state.dropLease(holder);
        if (runAgain) {
            try {
                await startWorker(deps.clients, deps.env.workerJob, 'rerun');
            } catch (error) {
                // The next tick does the work instead; an error here must not hide the run's own.
                log.error('Could not start the next run', { error: (error as Error).message });
            }
        }
    }
}
