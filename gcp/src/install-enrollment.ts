/**
 * The install's enrollment step: the execution `terraform apply` starts and
 * waits for (the job's `run_execution_token`), with the action `enroll`.
 *
 * The install enrolls the connector right away rather than at its first
 * scheduled run: the enrollment token lives only minutes, and a refused token,
 * a wrong API address or a Security Command Center the connector cannot read
 * fails the apply with the reason, where the person installing it is looking.
 *
 * A Cloud Run execution cannot hand Terraform an answer, so the step records
 * its outcome in Firestore (`connector/install`) and exits 0 either way; the
 * module reads the record and fails the apply with the recorded reason. The
 * step exits non-zero only when it could not record anything, and then the
 * apply fails on the execution itself.
 *
 * The roles the same apply granted take a few minutes to apply everywhere, so
 * the step waits for them before it spends the token: until the service
 * account can use the state database, read and add versions of its secret,
 * read Security Command Center and search Cloud Asset Inventory in every
 * root it was installed to read.
 */

import { ComplyTrainUnreachableError } from '@complytrain/control-connector-core';
import type { TriggerMode } from './credentials.ts';
import { APPLY_NEW_TOKEN_AND_MODE, ensureEnrolled } from './credentials.ts';
import { GoogleRestError, STATUS, describeGoogleError, statusCode } from './google-retry.ts';
import { describeParent, installRoots } from './scope.ts';
import type { InstallRecord } from './state.ts';
import { connectorState, credentialStore, enrollmentContext, remainingMs, startWorker, type RunContext, type WorkerDeps } from './worker.ts';

type InstallOutcome =
    | { status: 'enrolled'; producerCode: string; secretFingerprint: string; triggerMode: TriggerMode }
    | { status: 'failed'; reason: string };

export interface InstallOptions {
    /** How long to wait between tries while the apply's grants are not yet in effect. */
    permissionRetryMs?: number;
}

/** How long to wait for a run that holds the lease (a first tick may be enrolling already). */
const LEASE_WAIT_MS = 120_000;
/** How long the apply's role grants may take to come into effect. */
const PERMISSION_WAIT_MS = 360_000;
const DEFAULT_PERMISSION_RETRY_MS = 10_000;
/** Kept back from the task timeout for recording the outcome. */
const RESERVE_MS = 30_000;
const SECRET_PERMISSIONS = ['secretmanager.versions.access', 'secretmanager.versions.add'];
const SHA_SERVICE = 'security-health-analytics';
/** Any searchable type will do to prove the search is allowed; every root holds projects or is one. */
const PROBE_ASSET_TYPE = 'cloudresourcemanager.googleapis.com/Project';

function sleep(ms: number): Promise<void> {
    return new Promise(resolve => setTimeout(resolve, ms));
}

function permissionDenied(error: unknown): boolean {
    if (error instanceof GoogleRestError) return error.status === 'PERMISSION_DENIED';
    return statusCode(error) === STATUS.PERMISSION_DENIED;
}

/** `call`, tried again while Google refuses it for want of a permission, until `giveUpAt`. */
async function untilPermitted<T>(call: () => Promise<T>, giveUpAt: number, retryMs: number): Promise<T> {
    for (;;) {
        try {
            return await call();
        } catch (error) {
            if (!permissionDenied(error) || Date.now() + retryMs >= giveUpAt) throw error;
            await sleep(retryMs);
        }
    }
}

/** The step's whole run: enroll, then record the outcome for the Terraform module. */
export async function runInstallStep(context: RunContext, deps: WorkerDeps, options: InstallOptions = {}): Promise<InstallRecord> {
    let outcome: InstallOutcome;
    try {
        outcome = await enrollAtInstall(context, deps, options.permissionRetryMs ?? DEFAULT_PERMISSION_RETRY_MS);
    } catch (error) {
        outcome = { status: 'failed', reason: (error as Error).message };
    }
    const record: InstallRecord = {
        installKey: deps.env.installKey,
        status: outcome.status,
        reason: outcome.status === 'failed' ? outcome.reason : null,
        producerCode: outcome.status === 'enrolled' ? outcome.producerCode : null,
        secretFingerprint: outcome.status === 'enrolled' ? outcome.secretFingerprint : null,
        triggerMode: outcome.status === 'enrolled' ? outcome.triggerMode : null,
        at: new Date().toISOString()
    };
    if (outcome.status === 'failed') deps.logger.error('The install\'s enrollment step failed', { reason: outcome.reason });
    else deps.logger.info('The install\'s enrollment step enrolled the connector', { producerCode: outcome.producerCode, secretFingerprint: outcome.secretFingerprint });
    await connectorState(deps).recordInstall(record);
    return record;
}

async function enrollAtInstall(context: RunContext, deps: WorkerDeps, retryMs: number): Promise<InstallOutcome> {
    const state = connectorState(deps);
    const store = credentialStore(deps);
    const holder = context.holder;
    const giveUpAt = Math.min(Date.now() + PERMISSION_WAIT_MS, context.endsAt - RESERVE_MS);

    // Never enroll beside a run: both would present the same single-use token.
    const leaseGiveUpAt = Date.now() + LEASE_WAIT_MS;
    while (!await untilPermitted(() => state.acquireLease(holder, context.endsAt + 5_000), giveUpAt, retryMs)) {
        if (Date.now() >= leaseGiveUpAt || remainingMs(context) < RESERVE_MS) {
            return { status: 'failed', reason: 'Another run of the connector kept its lease for two minutes; run terraform apply again.' };
        }
        await sleep(2_000);
    }

    try {
        await secretUsable(deps, giveUpAt, retryMs);
        for (const root of installRoots(deps.env.installScope)) {
            await securityCommandCenterReadable(deps, root, giveUpAt, retryMs);
            await cloudAssetSearchable(deps, root, giveUpAt, retryMs);
        }

        const enrollment = await ensureEnrolled(enrollmentContext(deps, store));
        if (enrollment.status !== 'enrolled') return { status: 'failed', reason: enrollment.message };
        if (enrollment.credentials.triggerMode !== deps.env.triggerMode) {
            return {
                status: 'failed',
                reason: `The connector was enrolled in ${enrollment.credentials.triggerMode} mode, and ComplyTrain records the mode at enrollment. `
                    + `To change trigger_mode to ${deps.env.triggerMode}, issue a new enrollment token in ComplyTrain and ${APPLY_NEW_TOKEN_AND_MODE}.`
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
            // A trigger arrived while enrolling: the run it asked for is a new execution.
            await state.dropLease(holder);
            await startWorker(deps.clients, deps.env.workerJob, 'rerun');
        }
    }
}

/** The service account must read and add versions of its secret before the token is spent: the credentials go there. */
async function secretUsable(deps: WorkerDeps, giveUpAt: number, retryMs: number): Promise<void> {
    for (;;) {
        const [answer] = await deps.clients.secretManager.testIamPermissions(
            { resource: deps.env.secretName, permissions: SECRET_PERMISSIONS }, deps.clients.callOptions);
        const held = answer.permissions ?? [];
        if (SECRET_PERMISSIONS.every(p => held.includes(p))) return;
        if (Date.now() + retryMs >= giveUpAt) {
            throw new Error(`The connector's service account cannot use its secret ${deps.env.secretName}: it holds ${held.length > 0 ? held.join(', ') : 'none'} of ${SECRET_PERMISSIONS.join(', ')}. `
                + 'The Terraform module grants roles/secretmanager.secretAccessor and roles/secretmanager.secretVersionAdder on it; run terraform apply again.');
        }
        await sleep(retryMs);
    }
}

/** Security Command Center must be readable, findings and detector settings alike, in every root the install reads. */
async function securityCommandCenterReadable(deps: WorkerDeps, root: string, giveUpAt: number, retryMs: number): Promise<void> {
    const where = describeParent(root);
    try {
        await untilPermitted(() => deps.clients.securityCenter.listFindings(
            { parent: `${root}/sources/-/locations/${deps.env.findingsLocation}`, pageSize: 1 },
            { ...deps.clients.callOptions, autoPaginate: false }), giveUpAt, retryMs);
    } catch (error) {
        throw readinessError(error, where, 'Security Command Center findings', 'roles/securitycenter.findingsViewer');
    }
    try {
        await untilPermitted(() => deps.clients.management(`${root}/locations/global/securityCenterServices/${SHA_SERVICE}`), giveUpAt, retryMs);
    } catch (error) {
        throw readinessError(error, where, 'the Security Health Analytics settings', 'roles/securitycentermanagement.viewer');
    }
}

/** Cloud Asset Inventory lists what each detector examines: the search must be allowed in every root too. */
async function cloudAssetSearchable(deps: WorkerDeps, root: string, giveUpAt: number, retryMs: number): Promise<void> {
    try {
        await untilPermitted(() => deps.clients.cloudAsset(`${root}:searchAllResources`, { assetTypes: PROBE_ASSET_TYPE, pageSize: '1', readMask: 'name' }), giveUpAt, retryMs);
    } catch (error) {
        if (!permissionDenied(error)) throw error;
        const detail = error instanceof GoogleRestError ? error.message : describeGoogleError(error);
        throw new Error(`The connector's service account may not search the Cloud Asset Inventory of ${describeParent(root)} (${detail}). `
            + 'The Terraform module grants it roles/cloudasset.viewer there and enables the Cloud Asset API in its host project; '
            + 'if both exist, they were not in effect after six minutes: run terraform apply again.');
    }
}

function readinessError(error: unknown, where: string, what: string, role: string): Error {
    const detail = error instanceof GoogleRestError ? error.message : describeGoogleError(error);
    if (permissionDenied(error)) {
        return new Error(`The connector's service account may not read ${what} in ${where} (${detail}). The Terraform module grants it ${role} there; `
            + 'if the grant exists, it was not in effect after six minutes: run terraform apply again.');
    }
    const code = error instanceof GoogleRestError ? error.status : statusCode(error);
    if (code === 'NOT_FOUND' || code === 'FAILED_PRECONDITION' || code === STATUS.NOT_FOUND || code === STATUS.FAILED_PRECONDITION) {
        return new Error(`Security Command Center cannot be read in ${where}: activate it there, or check the install's organization_id, folder_ids and project_ids (${detail}).`);
    }
    return error instanceof Error ? error : new Error(String(error));
}
