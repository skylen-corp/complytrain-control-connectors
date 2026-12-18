/**
 * One-time EventBridge Scheduler schedules that invoke the worker again later.
 *
 * A re-check that waits for AWS Config to evaluate again cannot wait inside a
 * Lambda invocation (at most 15 minutes, and billed while it waits). The
 * worker records the re-check and asks Scheduler to invoke it at the time to
 * read; Scheduler deletes the schedule once it has run.
 */

import { ConflictException, CreateScheduleCommand, type SchedulerClient } from '@aws-sdk/client-scheduler';
import { randomBytes } from 'node:crypto';

export interface WakeUpTarget {
    /** The schedule group the stack created; the worker may create schedules only in it. */
    groupName: string;
    /** The worker function. */
    functionArn: string;
    /** The role Scheduler assumes to invoke the worker. */
    roleArn: string;
}

/** Scheduler's `at()` takes whole seconds and must lie in the future. */
export function atExpression(at: Date, now: Date): string {
    const earliest = now.getTime() + 60_000;
    const when = new Date(Math.ceil(Math.max(at.getTime(), earliest) / 1000) * 1000);
    return `at(${when.toISOString().slice(0, 19)})`;
}

export class WakeUps {
    private readonly scheduler: SchedulerClient;
    private readonly target: WakeUpTarget;

    constructor(scheduler: SchedulerClient, target: WakeUpTarget) {
        this.scheduler = scheduler;
        this.target = target;
    }

    /** Invoke the worker with `{ action: 'wake', reason }` at (or just after) `at`. */
    async schedule(at: Date, reason: 'recheck' | 'rerun'): Promise<string> {
        const expression = atExpression(at, new Date());
        const name = `${reason}-${expression.slice(3, -1).replace(/[^0-9]/g, '')}-${randomBytes(4).toString('hex')}`;
        try {
            await this.scheduler.send(new CreateScheduleCommand({
                Name: name,
                GroupName: this.target.groupName,
                ScheduleExpression: expression,
                ScheduleExpressionTimezone: 'UTC',
                FlexibleTimeWindow: { Mode: 'OFF' },
                ActionAfterCompletion: 'DELETE',
                Description: reason === 'recheck'
                    ? 'ComplyTrain connector: read a re-check after AWS evaluated again'
                    : 'ComplyTrain connector: run again for work that arrived during a run',
                Target: {
                    Arn: this.target.functionArn,
                    RoleArn: this.target.roleArn,
                    Input: JSON.stringify({ action: 'wake', reason }),
                    RetryPolicy: { MaximumRetryAttempts: 5, MaximumEventAgeInSeconds: 3600 }
                }
            }));
        } catch (error) {
            // The name carries random bytes; a conflict means this very request was retried after it succeeded.
            if (!(error instanceof ConflictException)) throw error;
        }
        return name;
    }
}
