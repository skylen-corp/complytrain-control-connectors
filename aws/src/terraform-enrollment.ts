/**
 * The Terraform module's enrollment step, handled by the worker function.
 *
 * Terraform has no custom resources: the module invokes the worker once with
 * `{"action":"enroll"}` (an `aws_lambda_invocation`), on install and whenever
 * a new token, API address, producer code or trigger mode is applied. Success
 * answers the enrolled producer and the secret's fingerprint, which become the
 * module's outputs. A failure is thrown, so the invocation, and with it
 * `terraform apply`, fails with the reason (install-enrollment.ts).
 */

import type { TriggerMode } from './credentials.ts';
import { enrollAtInstall } from './install-enrollment.ts';
import type { LambdaContext, WorkerDeps } from './worker.ts';

export interface EnrollmentAnswer {
    producerCode: string;
    secretFingerprint: string;
    triggerMode: TriggerMode;
}

export function isEnrollInvocation(event: unknown): boolean {
    return (event as { action?: unknown } | null)?.action === 'enroll';
}

/** A reason for the person running Terraform, not a defect: it carries no stack trace into the plan output. */
export class EnrollmentFailedError extends Error {
    constructor(reason: string) {
        super(reason);
        this.name = 'EnrollmentFailed';
        // Lambda reports the stack as the error's trace, and Terraform prints the whole error; frames would bury the reason.
        this.stack = `${this.name}: ${reason}`;
    }
}

export async function handleEnrollInvocation(context: LambdaContext, deps: WorkerDeps): Promise<EnrollmentAnswer> {
    let reason: string;
    try {
        const enrollment = await enrollAtInstall(context, deps);
        if (enrollment.status === 'enrolled') {
            return { producerCode: enrollment.producerCode, secretFingerprint: enrollment.secretFingerprint, triggerMode: enrollment.triggerMode };
        }
        reason = enrollment.reason;
    } catch (error) {
        reason = (error as Error).message;
    }
    deps.logger.error('The Terraform module\'s enrollment step failed', { reason });
    throw new EnrollmentFailedError(reason);
}
