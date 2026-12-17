/**
 * Enrollment while the connector is installed, shared by both installs.
 *
 * The template (or the Terraform module) writes the enrollment token into the
 * Key Vault, then runs a deployment script that posts to the Function App's
 * `enroll` endpoint and waits for the answer. The install enrolls the
 * connector right away rather than at its first scheduled run: the enrollment
 * token lives only minutes, and a refused token or a wrong API address fails
 * the deployment with the reason, where the person installing it is looking.
 *
 * The endpoint is anonymous, which is safe: the request carries nothing, the
 * endpoint only enrolls with the token the install itself stored (exactly as
 * the next tick would), and it answers only what the install's outputs show
 * anyway, the producer code and the secret's fingerprint, never the secret.
 */

import { ComplyTrainUnreachableError } from '@complytrain/control-connector-core';
import { ensureEnrolled, type TriggerMode } from './credentials.ts';
import { installerWording } from './installer.ts';
import { ConnectorState } from './state.ts';
import { WorkQueue } from './wake-up.ts';
import { enrollmentContext, type Invocation, type WorkerDeps } from './worker.ts';

export type InstallEnrollment =
    | { status: 'enrolled'; producerCode: string; secretFingerprint: string; triggerMode: TriggerMode }
    | { status: 'failed'; reason: string };

/** How long to wait for a run that holds the lease (a first tick may be enrolling already). */
const LEASE_WAIT_MS = 120_000;
const LEASE_POLL_MS = 2_000;

export async function enrollAtInstall(execution: Invocation, deps: WorkerDeps, leaseWaitMs: number = LEASE_WAIT_MS): Promise<InstallEnrollment> {
    const state = new ConnectorState(deps.clients.state);
    const wording = installerWording(deps.env.installedWith);
    const holder = execution.id;

    // Never enroll beside a run: both would present the same single-use token.
    const giveUpAt = Date.now() + leaseWaitMs;
    while (!await state.acquireLease(holder, Date.now() + execution.remainingMs() + 5_000)) {
        if (Date.now() >= giveUpAt) {
            return { status: 'failed', reason: `Another run of the connector kept its lease for ${Math.round(leaseWaitMs / 1000)} seconds; ${wording.tryAgain}.` };
        }
        await new Promise(resolve => setTimeout(resolve, LEASE_POLL_MS));
    }

    try {
        const enrollment = await ensureEnrolled(enrollmentContext(deps));
        if (enrollment.status !== 'enrolled') return { status: 'failed', reason: enrollment.message };
        if (enrollment.credentials.triggerMode !== deps.env.triggerMode) {
            return {
                status: 'failed',
                reason: `The connector was enrolled in ${enrollment.credentials.triggerMode} mode, and ComplyTrain records the mode at enrollment. `
                    + `To change ${wording.triggerModeSetting} to ${deps.env.triggerMode}, issue a new enrollment token in ComplyTrain and ${wording.applyNewTokenAndMode}.`
            };
        }
        return {
            status: 'enrolled',
            producerCode: enrollment.credentials.producerCode,
            secretFingerprint: enrollment.credentials.secretFingerprint,
            triggerMode: enrollment.credentials.triggerMode
        };
    } catch (error) {
        if (error instanceof ComplyTrainUnreachableError) {
            return { status: 'failed', reason: `ComplyTrain could not be reached at ${deps.env.apiUrl}: ${error.message}` };
        }
        throw error;
    } finally {
        if (await state.releaseLease(holder) === 'rerun') {
            // A trigger arrived while enrolling: the run it asked for happens on a wake-up.
            await state.dropLease(holder);
            await new WorkQueue(deps.clients.workQueue).enqueue({ action: 'wake', reason: 'rerun' });
        }
    }
}

export interface EnrollAnswer {
    status: number;
    jsonBody: Record<string, unknown>;
}

/**
 * The `enroll` endpoint's answer. The deployment script reads it:
 * - 200: enrolled; the body becomes the deployment's outputs;
 * - 422: ComplyTrain's (or the configuration's) reason; the deployment fails with it at once;
 * - anything else: the Function App is not ready yet (its identity's access to
 *   the vault and storage can take minutes to apply); the script asks again.
 */
export async function answerEnrollRequest(method: string, execution: Invocation, deps: WorkerDeps): Promise<EnrollAnswer> {
    if (method.toUpperCase() !== 'POST') return { status: 405, jsonBody: { error: 'METHOD_NOT_ALLOWED' } };
    try {
        const enrollment = await enrollAtInstall(execution, deps);
        if (enrollment.status === 'enrolled') return { status: 200, jsonBody: { ...enrollment } };
        deps.logger.error('The install\'s enrollment step failed', { reason: enrollment.reason });
        return { status: 422, jsonBody: { status: 'failed', reason: enrollment.reason } };
    } catch (error) {
        deps.logger.error('The install\'s enrollment step could not run', { error: (error as Error).message });
        return { status: 503, jsonBody: { status: 'not_ready', reason: (error as Error).message } };
    }
}
