/**
 * The HTTP exchange with Google Cloud, replayed.
 *
 * The connector's real Google Cloud client libraries are pointed at this
 * local server (their `apiEndpoint`, over plain http), with their REST
 * transport, the one they use in Cloud Run too. Everything up to the wire
 * stays the libraries' own: they build, authenticate and encode each request,
 * and decode, retry and paginate on the answers. Only the network round trip
 * is replaced, by Google's documented example answers (see
 * test/fixtures/SOURCES.md), queued per operation by the test.
 *
 * Every request is recorded with its operation name and decoded body, so a
 * test can assert what the connector asked Google for.
 */

import { readFileSync } from 'node:fs';
import { createServer, type IncomingMessage, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { fileURLToPath } from 'node:url';

export interface ReplayedRequest {
    /** e.g. `ListFindings`, `Commit`, `RunJob`. */
    operation: string;
    method: string;
    /** The decoded path, e.g. `/v2/organizations/123/sources/-/locations/global/findings`. */
    path: string;
    query: Record<string, string>;
    /** Every value of each query parameter, for the repeated ones (`assetTypes`). */
    queryLists: Record<string, string[]>;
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

/** Operations by method and path, as the APIs' REST references define them. */
const OPERATIONS: Array<[string, RegExp, string]> = [
    ['GET', /^\/v2\/(organizations|folders|projects)\/[^/]+\/sources\/[^/]+\/locations\/[^/]+\/findings$/, 'ListFindings'],
    ['GET', /^\/v1\/(organizations|folders|projects)\/[^/]+\/locations\/global\/securityCenterServices\/[^/]+$/, 'GetSecurityCenterService'],
    ['GET', /^\/v1\/(organizations|folders|projects)\/[^/:]+:searchAllResources$/, 'SearchAllResources'],
    ['GET', /^\/v1\/projects\/[^/]+\/secrets\/[^/]+\/versions\/[^/]+:access$/, 'AccessSecretVersion'],
    ['POST', /^\/v1\/projects\/[^/]+\/secrets\/[^/]+:addVersion$/, 'AddSecretVersion'],
    ['POST', /^\/v1\/projects\/[^/]+\/secrets\/[^/]+:testIamPermissions$/, 'TestIamPermissions'],
    ['POST', /^\/v1\/projects\/[^/]+\/databases\/[^/]+\/documents:commit$/, 'Commit'],
    ['GET', /^\/v1\/projects\/[^/]+\/databases\/[^/]+\/documents\/.+$/, 'GetDocument'],
    ['POST', /^\/v2\/projects\/[^/]+\/locations\/[^/]+\/jobs\/[^/]+:run$/, 'RunJob']
];

const FIXTURES = fileURLToPath(new URL('../fixtures/', import.meta.url));

/** A documented example payload from test/fixtures, parsed. */
export function fixture(name: string): unknown {
    return JSON.parse(readFileSync(`${FIXTURES}${name}`, 'utf8'));
}

function readBody(req: IncomingMessage): Promise<string> {
    return new Promise((resolve, reject) => {
        const chunks: Buffer[] = [];
        req.on('data', (chunk: Buffer) => chunks.push(chunk));
        req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
        req.on('error', reject);
    });
}

export class GoogleReplay {
    readonly requests: ReplayedRequest[] = [];
    /** Requests the replay did not know, or had no reply queued for. */
    readonly unanswered: string[] = [];
    private readonly queues = new Map<string, Reply[]>();
    private server: Server | null = null;
    private origin = '';

    /** The http origin the clients are pointed at. */
    get url(): string {
        if (!this.server) throw new Error('The replay is not started');
        return this.origin;
    }

    async start(): Promise<this> {
        const server = createServer(async (req, res) => {
            const url = new URL(req.url ?? '/', 'http://replay');
            const body = await readBody(req);
            const path = decodeURIComponent(url.pathname);
            const operation = OPERATIONS.find(([method, pattern]) => req.method === method && pattern.test(path))?.[2] ?? null;
            let json: Record<string, unknown> | null = null;
            try {
                json = body ? JSON.parse(body) as Record<string, unknown> : null;
            } catch {
                json = null;
            }
            const headers = Object.fromEntries(Object.entries(req.headers).map(([k, v]) => [k, Array.isArray(v) ? v.join(', ') : v ?? '']));
            const queryLists: Record<string, string[]> = {};
            for (const [key, value] of url.searchParams) queryLists[key] = [...(queryLists[key] ?? []), value];
            this.requests.push({ operation: operation ?? 'unknown', method: req.method ?? '', path, query: Object.fromEntries(url.searchParams), queryLists, headers, body, json });

            const reply = operation ? this.queues.get(operation)?.shift() : undefined;
            if (!reply) {
                this.unanswered.push(`${req.method} ${path}${operation ? ` (${operation}: no reply queued)` : ''}`);
                // Google's error shape with a code no client retries, so the test fails at once.
                res.writeHead(501, { 'content-type': 'application/json' });
                res.end(JSON.stringify({ error: { code: 501, message: 'Not replayed', status: 'UNIMPLEMENTED' } }));
                return;
            }
            res.writeHead(reply.status, { 'content-type': 'application/json; charset=UTF-8', ...reply.headers });
            res.end(reply.body === undefined ? '' : typeof reply.body === 'string' ? reply.body : JSON.stringify(reply.body));
        });
        await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
        this.server = server;
        this.origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
        return this;
    }

    async close(): Promise<void> {
        const server = this.server;
        if (!server) return;
        this.server = null;
        server.closeAllConnections();
        await new Promise<void>(resolve => server.close(() => resolve()));
    }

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
}

/**
 * A Google API error, in the documented shape (https://cloud.google.com/apis/design/errors):
 * `{"error": {"code": <HTTP status>, "message": …, "status": <google.rpc.Code name>}}`.
 */
export function googleError(httpStatus: number, status: string, message: string): Reply {
    const documented = fixture('google-docs/google-api-error-resource-exhausted.json') as { error: Record<string, unknown> };
    return { status: httpStatus, body: { error: { ...documented.error, code: httpStatus, message, status, details: [] } } };
}
