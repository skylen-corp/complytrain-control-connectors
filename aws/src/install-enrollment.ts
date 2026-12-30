/**
 * Enrollment while the connector is installed, shared by both installs: the
 * stack's `Enrollment` custom resource and the Terraform module's invocation.
 *
 * The install enrolls the connector right away rather than at its first
 * scheduled run: the enrollment token lives only minutes, and a refused token,
 * a wrong API address or a Security Hub that is not enabled here (unless the
 * connector is installed not to read it) fails the install with the reason,
 * where the person installing it is looking.
 */

import { GetFindingsCommand } from '@aws-sdk/client-securityhub';
import { ComplyTrainUnreachableError } from '@complytrain/control-connector-core';
import { ensureEnrolled, type TriggerMode } from './credentials.ts';
import { functionIdentity } from './environment.ts';
import { installerWording } from './installer.ts';
import { ConnectorState } from './state.ts';
import { WakeUps } from './wake-up.ts';
import { enrollmentContext, type LambdaContext, type WorkerDeps } from './worker.ts';

export type InstallEnrollment =
    | { status: 'enrolled'; producerCode: string; secretFingerprint: string; triggerMode: TriggerMode }
    | { status: 'failed'; reason: string };

/** How long to wait for a run that holds the lease (a first tick may be enrolling already). */
const LEASE_WAIT_MS = 120_000;

export async function enrollAtInstall(context: LambdaContext, deps: WorkerDeps): Promise<InstallEnrollment> {
    const identity = functionIdentity(context.invokedFunctionArn);
    const state = new ConnectorState(deps.clients.dynamoDb, deps.env.stateTable);
    const wording = installerWording(deps.env.installedWith);
    const holder = context.awsRequestId;

    // Never enroll beside a run: both would present the same single-use token.
    const giveUpAt = Date.now() + LEASE_WAIT_MS;
    while (!await state.acquireLease(holder, Date.now() + context.getRemainingTimeInMillis() + 5_000)) {
        if (Date.now() >= giveUpAt) return { status: 'failed', reason: `Another run of the connector kept its lease for two minutes; ${wording.tryAgain}.` };
        await new Promise(resolve => setTimeout(resolve, 2_000));
    }

    try {
        const enrollment = await ensureEnrolled(enrollmentContext(deps, identity.accountId));
        if (enrollment.status !== 'enrolled') return { status: 'failed', reason: enrollment.message };
        if (enrollment.credentials.triggerMode !== deps.env.triggerMode) {
            return {
                status: 'failed',
                reason: `The connector was enrolled in ${enrollment.credentials.triggerMode} mode, and ComplyTrain records the mode at enrollment. `
                    + `To change ${wording.triggerModeSetting} to ${deps.env.triggerMode}, issue a new enrollment token in ComplyTrain and ${wording.applyNewTokenAndMode}.`
            };
        }
        if (deps.env.readSecurityHub) await checkSecurityHub(deps);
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
            const functionArn = identity.functionArn;
            await new WakeUps(deps.clients.scheduler, { groupName: deps.env.scheduleGroup, functionArn, roleArn: deps.env.schedulerRoleArn })
                .schedule(new Date(), 'rerun');
        }
    }
}

/** Security Hub must be enabled where the connector runs, or it has nothing to read. */
async function checkSecurityHub(deps: WorkerDeps): Promise<void> {
    try {
        await deps.clients.securityHub.send(new GetFindingsCommand({ MaxResults: 1 }));
    } catch (error) {
        const name = (error as Error).name;
        if (name === 'InvalidAccessException' || name === 'AccessDeniedException') {
            throw new Error(`Security Hub CSPM cannot be read in ${deps.clients.region} (${name}: ${(error as Error).message}). `
                + 'Install the connector in the Security Hub delegated administrator account, in the region that aggregates findings.');
        }
        throw error;
    }
}
