/**
 * The HTTP exchange with AWS, replayed.
 *
 * The connector's real AWS SDK v3 clients are given this as their request
 * handler. Everything up to the wire stays the SDK's own: it serialises and
 * signs each request, and parses, retries and paginates on the responses. Only
 * the network round trip is replaced, by AWS's documented example responses
 * (see test/fixtures/SOURCES.md), queued per operation by the test.
 *
 * Every request is recorded with its operation name and decoded body, so a
 * test can assert what the connector asked AWS for.
 */

import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

export interface ReplayedRequest {
    /** e.g. `GetFindings`, `PutItem`, `StartConfigRulesEvaluation`. */
    operation: string;
    hostname: string;
    method: string;
    path: string;
    headers: Record<string, string>;
    body: string;
    /** The body parsed as JSON, or null when it is not JSON. */
    json: Record<string, unknown> | null;
}

export interface Reply {
    status: number;
    body?: unknown;
    headers?: Record<string, string>;
}

interface SdkRequest {
    method: string;
    hostname: string;
    path: string;
    headers: Record<string, string>;
    body?: unknown;
}

/** Operations of REST protocols, named by method and path (JSON protocols name theirs in X-Amz-Target). */
const REST_OPERATIONS: Array<[string, RegExp, string]> = [
    ['POST', /^\/findings$/, 'GetFindings'],
    ['POST', /^\/securityControls\/batchGet$/, 'BatchGetSecurityControls'],
    ['POST', /^\/schedules\/[^/]+$/, 'CreateSchedule'],
    ['POST', /^\/2015-03-31\/functions\/[^/]+\/invocations$/, 'Invoke']
];

function operationOf(request: SdkRequest): string {
    const target = Object.entries(request.headers).find(([k]) => k.toLowerCase() === 'x-amz-target')?.[1];
    if (target) return target.split('.').pop() as string;
    for (const [method, path, name] of REST_OPERATIONS) {
        if (request.method === method && path.test(request.path)) return name;
    }
    throw new Error(`The replay does not know the request ${request.method} ${request.hostname}${request.path}`);
}

function bodyText(body: unknown): string {
    if (body === undefined || body === null) return '';
    if (typeof body === 'string') return body;
    // The bytes as the SDK's HTTP handler would write them (its JSON bodies are a Uint8Array subclass).
    if (body instanceof Uint8Array) return Buffer.from(body.buffer, body.byteOffset, body.byteLength).toString('utf8');
    throw new Error('The replay cannot read a streamed request body');
}

const FIXTURES = fileURLToPath(new URL('../fixtures/', import.meta.url));

/** A documented example payload from test/fixtures, parsed. */
export function fixture(name: string): unknown {
    return JSON.parse(readFileSync(`${FIXTURES}${name}`, 'utf8'));
}

export class ReplayHandler {
    readonly requests: ReplayedRequest[] = [];
    private readonly queues = new Map<string, Reply[]>();

    /** Queue replies for an operation, answered in order. */
    reply(operation: string, ...replies: Reply[]): this {
        this.queues.set(operation, [...(this.queues.get(operation) ?? []), ...replies]);
        return this;
    }

    /** Replies still queued, by operation: a test asserts none were left unused. */
    unused(): Record<string, number> {
        return Object.fromEntries([...this.queues].filter(([, q]) => q.length > 0).map(([op, q]) => [op, q.length]));
    }

    calls(operation: string): ReplayedRequest[] {
        return this.requests.filter(r => r.operation === operation);
    }

    async handle(request: SdkRequest): Promise<{ response: { statusCode: number; headers: Record<string, string>; body: Uint8Array } }> {
        const operation = operationOf(request);
        const body = bodyText(request.body);
        let json: Record<string, unknown> | null = null;
        try {
            json = body ? JSON.parse(body) as Record<string, unknown> : null;
        } catch {
            json = null;
        }
        this.requests.push({ operation, hostname: request.hostname, method: request.method, path: request.path, headers: request.headers, body, json });

        const reply = this.queues.get(operation)?.shift();
        if (!reply) throw new Error(`No reply queued for ${operation}`);
        const payload = reply.body === undefined ? '' : typeof reply.body === 'string' ? reply.body : JSON.stringify(reply.body);
        return {
            response: {
                statusCode: reply.status,
                headers: { 'content-type': 'application/json', 'x-amzn-requestid': 'replayed-request', ...reply.headers },
                body: Buffer.from(payload, 'utf8')
            }
        };
    }

    updateHttpClientConfig(): void {
        // Nothing to configure: there is no connection.
    }

    httpHandlerConfigs(): Record<string, never> {
        return {};
    }
}

/** An AWS JSON-protocol error (DynamoDB, Secrets Manager, Config, Organizations), in AWS's documented shape. */
export function jsonError(status: number, type: string, message: string): Reply {
    return { status, body: { __type: type, message } };
}

/** A REST-JSON error (Security Hub, Scheduler, Lambda): the type in X-Amzn-ErrorType, the message in the body. */
export function restError(status: number, type: string, message: string): Reply {
    return { status, headers: { 'x-amzn-errortype': type }, body: { Code: type, Message: message } };
}
