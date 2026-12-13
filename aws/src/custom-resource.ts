/**
 * The stack's `Enrollment` custom resource, handled by the worker function.
 *
 * Creating (or updating) the stack enrolls the connector right away rather
 * than at its first scheduled run: the enrollment token lives only minutes,
 * and a refused token, a wrong ApiUrl or a Security Hub that is not enabled
 * here fails the stack with the reason in the CloudFormation console, where
 * the person installing it is looking.
 */

import { GetFindingsCommand } from '@aws-sdk/client-securityhub';
import { ComplyTrainUnreachableError } from '@complytrain/control-connector-core';
import { request as httpRequest } from 'node:http';
import { request as httpsRequest } from 'node:https';
import { ensureEnrolled } from './credentials.ts';
import { functionIdentity } from './environment.ts';
import { ConnectorState } from './state.ts';
import { WakeUps } from './wake-up.ts';
import { enrollmentContext, type LambdaContext, type WorkerDeps } from './worker.ts';

export interface CustomResourceEvent {
    RequestType: 'Create' | 'Update' | 'Delete';
    ResponseURL: string;
    StackId: string;
    RequestId: string;
    LogicalResourceId: string;
    PhysicalResourceId?: string;
    ResourceType: string;
    ResourceProperties?: Record<string, unknown>;
}

export function isCustomResourceEvent(event: unknown): event is CustomResourceEvent {
    const e = event as Partial<CustomResourceEvent> | null;
    return typeof e?.RequestType === 'string' && typeof e.ResponseURL === 'string' && typeof e.StackId === 'string';
}

const PHYSICAL_ID = 'complytrain-enrollment';
/** CloudFormation shows the reason; its whole response must stay under 4 KB. */
const MAX_REASON_CHARS = 1500;
/** How long to wait for a run that holds the lease (a first tick may be enrolling already). */
const LEASE_WAIT_MS = 120_000;

interface Outcome {
    status: 'SUCCESS' | 'FAILED';
    reason?: string;
    data?: Record<string, string>;
}

export async function handleCustomResource(event: CustomResourceEvent, context: LambdaContext, deps: WorkerDeps): Promise<void> {
    let outcome: Outcome;
    try {
        outcome = event.RequestType === 'Delete' ? { status: 'SUCCESS' } : await enroll(context, deps);
    } catch (error) {
        outcome = { status: 'FAILED', reason: (error as Error).message };
    }
    if (outcome.status === 'FAILED') deps.logger.error('The stack\'s enrollment step failed', { reason: outcome.reason });
    await respond(event, context, outcome);
}

/** Answer FAILED without a connector: its configuration could not even be read. CloudFormation would otherwise wait an hour. */
export async function failCustomResource(event: CustomResourceEvent, context: LambdaContext, reason: string): Promise<void> {
    await respond(event, context, { status: event.RequestType === 'Delete' ? 'SUCCESS' : 'FAILED', reason });
}

async function enroll(context: LambdaContext, deps: WorkerDeps): Promise<Outcome> {
    const identity = functionIdentity(context.invokedFunctionArn);
    const state = new ConnectorState(deps.clients.dynamoDb, deps.env.stateTable);
    const holder = context.awsRequestId;

    // Never enroll beside a run: both would present the same single-use token.
    const giveUpAt = Date.now() + LEASE_WAIT_MS;
    while (!await state.acquireLease(holder, Date.now() + context.getRemainingTimeInMillis() + 5_000)) {
        if (Date.now() >= giveUpAt) return { status: 'FAILED', reason: 'Another run of the connector kept its lease for two minutes; try the stack operation again.' };
        await new Promise(resolve => setTimeout(resolve, 2_000));
    }

    try {
        const enrollment = await ensureEnrolled(enrollmentContext(deps, identity.accountId));
        if (enrollment.status !== 'enrolled') return { status: 'FAILED', reason: enrollment.message };
        if (enrollment.credentials.triggerMode !== deps.env.triggerMode) {
            return {
                status: 'FAILED',
                reason: `The connector was enrolled in ${enrollment.credentials.triggerMode} mode, and ComplyTrain records the mode at enrollment. `
                    + `To change TriggerMode to ${deps.env.triggerMode}, issue a new enrollment token in ComplyTrain and update the stack with it and the new mode together.`
            };
        }
        await checkSecurityHub(deps);
        return {
            status: 'SUCCESS',
            data: {
                ProducerCode: enrollment.credentials.producerCode,
                SecretFingerprint: enrollment.credentials.secretFingerprint,
                TriggerMode: enrollment.credentials.triggerMode
            }
        };
    } catch (error) {
        if (error instanceof ComplyTrainUnreachableError) {
            return { status: 'FAILED', reason: `ComplyTrain could not be reached at ${deps.env.apiUrl}: ${error.message}` };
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

function respond(event: CustomResourceEvent, context: LambdaContext, outcome: Outcome): Promise<void> {
    const reason = outcome.reason
        ? (outcome.reason.length > MAX_REASON_CHARS ? `${outcome.reason.slice(0, MAX_REASON_CHARS - 1)}…` : outcome.reason)
        : `See the log stream of request ${context.awsRequestId}`;
    const body = JSON.stringify({
        Status: outcome.status,
        Reason: reason,
        PhysicalResourceId: event.PhysicalResourceId ?? PHYSICAL_ID,
        StackId: event.StackId,
        RequestId: event.RequestId,
        LogicalResourceId: event.LogicalResourceId,
        ...(outcome.data ? { Data: outcome.data } : {})
    });
    const url = new URL(event.ResponseURL);
    const send = url.protocol === 'http:' ? httpRequest : httpsRequest;
    return new Promise<void>((resolve, reject) => {
        // The URL is a pre-signed S3 PUT: no content type, or the signature does not match.
        const req = send(url, { method: 'PUT', headers: { 'content-type': '', 'content-length': Buffer.byteLength(body) }, timeout: 30_000 }, res => {
            res.resume();
            res.on('end', () => (res.statusCode ?? 0) >= 200 && (res.statusCode ?? 0) < 300
                ? resolve()
                : reject(new Error(`CloudFormation's response URL answered HTTP ${res.statusCode}`)));
        });
        req.on('timeout', () => req.destroy(new Error('CloudFormation\'s response URL did not answer within 30 s')));
        req.on('error', reject);
        req.end(body);
    });
}
