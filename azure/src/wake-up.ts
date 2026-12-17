/**
 * The work queue: the storage queue the worker function is triggered by.
 *
 * The receiver puts an accepted trigger on it. The worker puts its own
 * wake-ups on it, invisible until they are due: a re-check that waits for
 * Azure to evaluate again cannot wait inside a function execution (it would be
 * billed while it waits, and the execution has a time limit), so the worker
 * records the re-check and has the queue hand it a message at the time to
 * read.
 */

import type { QueueClient } from '@azure/storage-queue';

export type WorkMessage =
    | { action: 'trigger' }
    | { action: 'wake'; reason: 'recheck' | 'rerun' };

/** Azure Storage keeps a message invisible for at most seven days. */
export const MAX_DELAY_SECONDS = 7 * 24 * 60 * 60;
/** A wake-up nobody picked up within a day of coming due is answered by the next tick instead. */
const STALE_AFTER_SECONDS = 24 * 60 * 60;

/**
 * The Functions host decodes queue messages from Base64 unless told
 * otherwise (host.json `extensions.queues.messageEncoding`), so messages are
 * written in it.
 */
export function encodeMessage(message: WorkMessage): string {
    return Buffer.from(JSON.stringify(message), 'utf8').toString('base64');
}

export class WorkQueue {
    private readonly queue: QueueClient;

    constructor(queue: QueueClient) {
        this.queue = queue;
    }

    /** Hand the worker `message` at (or just after) `at`; now when `at` is omitted or past. */
    async enqueue(message: WorkMessage, at: Date = new Date()): Promise<void> {
        const delay = Math.min(MAX_DELAY_SECONDS, Math.max(0, Math.ceil((at.getTime() - Date.now()) / 1000)));
        await this.queue.sendMessage(encodeMessage(message), {
            visibilityTimeout: delay,
            messageTimeToLive: delay + STALE_AFTER_SECONDS
        });
    }
}
