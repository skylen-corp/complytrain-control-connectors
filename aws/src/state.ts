/**
 * The little state the connector keeps, in one DynamoDB table of its stack:
 *
 * - trigger nonces, so a captured trigger cannot be replayed within its
 *   timestamp window;
 * - the worker lease, so runs never overlap (a minute's poll arriving while a
 *   long run is still reading would read and report everything twice);
 * - the re-checks waiting for a fresh evaluation, so a later run neither asks
 *   AWS again nor forgets them.
 *
 * Every item expires through the table's TTL attribute `expiresAt`; the code
 * also checks expiry itself, because TTL deletion can lag by days.
 */

import {
    ConditionalCheckFailedException, DeleteItemCommand, GetItemCommand, PutItemCommand, UpdateItemCommand,
    type DynamoDBClient
} from '@aws-sdk/client-dynamodb';

const LEASE_KEY = 'lease';
const PENDING_KEY = 'pending-rechecks';

/** A group of re-checks deferred together: requested at `notBefore`, to be read after `readAfter`. */
export interface PendingSet {
    recheckRequestIds: string[];
    notBefore: string;
    readAfter: string;
    /** After this, ComplyTrain no longer waits for an answer, ISO 8601. */
    expiresAt: string;
}

function epochSeconds(at: number): number {
    return Math.floor(at / 1000);
}

export class ConnectorState {
    private readonly dynamoDb: DynamoDBClient;
    private readonly table: string;

    constructor(dynamoDb: DynamoDBClient, table: string) {
        this.dynamoDb = dynamoDb;
        this.table = table;
    }

    /** True the first time a nonce is seen; false when it was used before. */
    async claimNonce(nonce: string, keepUntilMs: number): Promise<boolean> {
        try {
            await this.dynamoDb.send(new PutItemCommand({
                TableName: this.table,
                Item: { pk: { S: `nonce#${nonce}` }, expiresAt: { N: String(epochSeconds(keepUntilMs)) } },
                ConditionExpression: 'attribute_not_exists(pk)'
            }));
            return true;
        } catch (error) {
            if (error instanceof ConditionalCheckFailedException) return false;
            throw error;
        }
    }

    /** Take the lease until `untilMs`, unless another run holds one that has not expired. */
    async acquireLease(holder: string, untilMs: number): Promise<boolean> {
        try {
            await this.dynamoDb.send(new PutItemCommand({
                TableName: this.table,
                Item: {
                    pk: { S: LEASE_KEY }, holder: { S: holder },
                    expiresAt: { N: String(epochSeconds(untilMs)) }, rerun: { BOOL: false }
                },
                ConditionExpression: 'attribute_not_exists(pk) OR expiresAt < :now',
                ExpressionAttributeValues: { ':now': { N: String(epochSeconds(Date.now())) } }
            }));
            return true;
        } catch (error) {
            if (error instanceof ConditionalCheckFailedException) return false;
            throw error;
        }
    }

    /**
     * Ask the run holding the lease to run once more before it lets go, for
     * work that arrived after it listed its own. False when no run holds it.
     */
    async requestRerun(): Promise<boolean> {
        try {
            await this.dynamoDb.send(new UpdateItemCommand({
                TableName: this.table,
                Key: { pk: { S: LEASE_KEY } },
                UpdateExpression: 'SET rerun = :true',
                ConditionExpression: 'attribute_exists(pk) AND expiresAt >= :now',
                ExpressionAttributeValues: { ':true': { BOOL: true }, ':now': { N: String(epochSeconds(Date.now())) } }
            }));
            return true;
        } catch (error) {
            if (error instanceof ConditionalCheckFailedException) return false;
            throw error;
        }
    }

    /**
     * Let go of the lease, unless a rerun was asked for: then the request is
     * taken (cleared) and `rerun` is returned, and the holder keeps the lease
     * to run again.
     */
    async releaseLease(holder: string): Promise<'released' | 'rerun'> {
        try {
            await this.dynamoDb.send(new DeleteItemCommand({
                TableName: this.table,
                Key: { pk: { S: LEASE_KEY } },
                ConditionExpression: 'holder = :me AND rerun = :false',
                ExpressionAttributeValues: { ':me': { S: holder }, ':false': { BOOL: false } }
            }));
            return 'released';
        } catch (error) {
            if (!(error instanceof ConditionalCheckFailedException)) throw error;
        }
        try {
            await this.dynamoDb.send(new UpdateItemCommand({
                TableName: this.table,
                Key: { pk: { S: LEASE_KEY } },
                UpdateExpression: 'SET rerun = :false',
                ConditionExpression: 'holder = :me AND rerun = :true',
                ExpressionAttributeValues: { ':me': { S: holder }, ':true': { BOOL: true }, ':false': { BOOL: false } }
            }));
            return 'rerun';
        } catch (error) {
            // The lease expired and another run took it: nothing of ours to release.
            if (error instanceof ConditionalCheckFailedException) return 'released';
            throw error;
        }
    }

    /** Give the lease up regardless of a rerun request, which the caller then answers another way. */
    async dropLease(holder: string): Promise<void> {
        try {
            await this.dynamoDb.send(new DeleteItemCommand({
                TableName: this.table,
                Key: { pk: { S: LEASE_KEY } },
                ConditionExpression: 'holder = :me',
                ExpressionAttributeValues: { ':me': { S: holder } }
            }));
        } catch (error) {
            if (!(error instanceof ConditionalCheckFailedException)) throw error;
        }
    }

    /** The re-checks still waiting, expired ones left out. Read and written only under the lease. */
    async pendingRechecks(): Promise<PendingSet[]> {
        const answer = await this.dynamoDb.send(new GetItemCommand({
            TableName: this.table,
            Key: { pk: { S: PENDING_KEY } },
            ConsistentRead: true
        }));
        const raw = answer.Item?.['sets']?.S;
        if (!raw) return [];
        const sets = JSON.parse(raw) as PendingSet[];
        const now = Date.now();
        return sets.filter(set => Date.parse(set.expiresAt) > now && set.recheckRequestIds.length > 0);
    }

    async savePendingRechecks(sets: PendingSet[]): Promise<void> {
        const live = sets.filter(set => set.recheckRequestIds.length > 0);
        if (live.length === 0) {
            await this.dynamoDb.send(new DeleteItemCommand({ TableName: this.table, Key: { pk: { S: PENDING_KEY } } }));
            return;
        }
        const latest = Math.max(...live.map(set => Date.parse(set.expiresAt)));
        await this.dynamoDb.send(new PutItemCommand({
            TableName: this.table,
            Item: {
                pk: { S: PENDING_KEY },
                sets: { S: JSON.stringify(live) },
                expiresAt: { N: String(epochSeconds(latest)) }
            }
        }));
    }
}
