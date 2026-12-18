import type { Logger, RetryPolicy } from '@complytrain/control-connector-core';
import { AwsClients } from '../../src/aws-clients.ts';
import { ReplayHandler, fixture, type Reply } from './replay.ts';

/** Short waits, so retry tests take milliseconds. The back-off formula is the core's either way. */
export const FAST_RETRY: RetryPolicy = { maxAttempts: 3, baseDelayMs: 1, maxDelayMs: 5 };

export const HOME_ACCOUNT = '123456789012';
export const HOME_REGION = 'us-east-1';

/** AWS's own documentation example credentials; the replay never sends them anywhere. */
const EXAMPLE_CREDENTIALS = { accessKeyId: 'AKIAIOSFODNN7EXAMPLE', secretAccessKey: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY' };

export function replayedClients(handler: ReplayHandler, retryPolicy: RetryPolicy = FAST_RETRY): AwsClients {
    return new AwsClients({ region: HOME_REGION, requestHandler: handler, credentials: EXAMPLE_CREDENTIALS, retryPolicy });
}

export interface CapturedLog {
    level: 'info' | 'warn' | 'error';
    message: string;
    fields?: Record<string, unknown>;
}

export function capturingLogger(): Logger & { lines: CapturedLog[] } {
    const lines: CapturedLog[] = [];
    return {
        lines,
        info: (message, fields) => { lines.push({ level: 'info', message, ...(fields ? { fields } : {}) }); },
        warn: (message, fields) => { lines.push({ level: 'warn', message, ...(fields ? { fields } : {}) }); },
        error: (message, fields) => { lines.push({ level: 'error', message, ...(fields ? { fields } : {}) }); }
    };
}

/** A documented control finding (test/fixtures/aws-docs). */
export function finding(name: string): Record<string, unknown> {
    return fixture(`aws-docs/${name}`) as Record<string, unknown>;
}

/** A GetFindings answer: the shape of the documented `aws securityhub get-findings` output. */
export function findingsPage(findings: unknown[], nextToken?: string): Reply {
    return { status: 200, body: { Findings: findings, ...(nextToken ? { NextToken: nextToken } : {}) } };
}

/** DynamoDB answers, from the API reference examples (test/fixtures/SOURCES.md). */
export const dynamo = {
    /** PutItem / UpdateItem without ReturnValues: the documented empty object. */
    written: (): Reply => ({ status: 200, body: fixture('aws-docs/dynamodb-put-item.json') }),
    updated: (): Reply => ({ status: 200, body: fixture('aws-docs/dynamodb-update-item-return-values-none.json') }),
    deleted: (): Reply => ({ status: 200, body: fixture('aws-docs/dynamodb-delete-item.json') }),
    /** GetItem with no such item: no `Item` element, as the API reference states. */
    noItem: (): Reply => ({ status: 200, body: {} }),
    /** The documented GetItem answer, carrying this item. */
    item: (item: Record<string, unknown>): Reply => ({ status: 200, body: { ...(fixture('aws-docs/dynamodb-get-item.json') as object), Item: item } }),
    /** The documented error shape, with the ConditionalCheckFailedException type and message the developer guide gives. */
    conditionFailed: (): Reply => ({
        status: 400,
        body: { __type: 'com.amazonaws.dynamodb.v20120810#ConditionalCheckFailedException', message: 'The conditional request failed' }
    })
};

/** The documented GetSecretValue answer, carrying this secret string. */
export function secretValue(secretString: string): Reply {
    return { status: 200, body: { ...(fixture('aws-docs/secretsmanager-get-secret-value.json') as object), SecretString: secretString } };
}

export const secretWritten = (): Reply => ({ status: 200, body: fixture('aws-docs/secretsmanager-put-secret-value.json') });

/** A secret created without a value has no current version. */
export const secretWithoutValue = (): Reply => ({
    status: 400, body: { __type: 'ResourceNotFoundException', message: 'Secrets Manager can\'t find the resource that you asked for.' }
});

export const WORKER_ARN = `arn:aws:lambda:${HOME_REGION}:${HOME_ACCOUNT}:function:complytrain-worker-example`;
export const SCHEDULER_ROLE_ARN = `arn:aws:iam::${HOME_ACCOUNT}:role/ComplyTrainControlConnector-SchedulerRole-EXAMPLE`;
export const SECRET_ARN = `arn:aws:secretsmanager:${HOME_REGION}:${HOME_ACCOUNT}:secret:ComplyTrainConnectorSecret-a1b2c3`;
export const TRIGGER_URL = 'https://abcdefg.lambda-url.us-east-1.on.aws/';

/** A Lambda context with `remainingMs` left, counting down in real time. */
export function lambdaContext(remainingMs = 300_000, requestId = `request-${Math.random().toString(16).slice(2)}`) {
    const endsAt = Date.now() + remainingMs;
    return {
        invokedFunctionArn: WORKER_ARN,
        awsRequestId: requestId,
        getRemainingTimeInMillis: () => Math.max(0, endsAt - Date.now())
    };
}
