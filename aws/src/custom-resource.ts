/**
 * The stack's `Enrollment` custom resource, handled by the worker function.
 *
 * Creating (or updating) the stack enrolls the connector (install-enrollment.ts),
 * so a refused token, a wrong ApiUrl or a Security Hub that is not enabled here (when it reads Security Hub)
 * fails the stack with the reason in the CloudFormation console.
 */

import { request as httpRequest } from 'node:http';
import { request as httpsRequest } from 'node:https';
import { enrollAtInstall } from './install-enrollment.ts';
import type { LambdaContext, WorkerDeps } from './worker.ts';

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
    const enrollment = await enrollAtInstall(context, deps);
    if (enrollment.status === 'failed') return { status: 'FAILED', reason: enrollment.reason };
    return {
        status: 'SUCCESS',
        data: { ProducerCode: enrollment.producerCode, SecretFingerprint: enrollment.secretFingerprint, TriggerMode: enrollment.triggerMode }
    };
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
