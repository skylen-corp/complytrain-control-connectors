/**
 * The HTTP exchange with Azure, replayed.
 *
 * The connector's real Azure SDK clients are given this as their HTTP client.
 * Everything up to the wire stays the SDK's own: it serialises and
 * authenticates each request, and parses, retries and pages on the responses.
 * Only the network round trip is replaced, by Microsoft's documented example
 * responses (see test/fixtures/SOURCES.md), queued per operation by the test.
 *
 * Every request is recorded with its operation name and decoded body, so a
 * test can assert what the connector asked Azure for.
 */

import { createHttpHeaders, type HttpClient, type PipelineRequest, type PipelineResponse } from '@azure/core-rest-pipeline';
import type { HttpOperationResponse, IHttpClient, WebResource } from '@azure/storage-queue';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import type { AzureTransport } from '../../src/azure-clients.ts';

export interface ReplayedRequest {
    /** e.g. `Resources`, `GetSecret`, `InsertEntity`, `PutMessage`. */
    operation: string;
    method: string;
    url: URL;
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

interface Exchange {
    method: string;
    url: string;
    headers: Record<string, string>;
    body: string;
}

/** The documented tenant of Key Vault's challenge answer, and the vault the documentation's examples use. */
export const EXAMPLE_TENANT = '72f988bf-86f1-41af-91ab-2d7cd011db47';
export const EXAMPLE_VAULT_URL = 'https://myvault.vault.azure.net/';

/** Operations, named as Microsoft's REST references name them, by host, method and path. */
const OPERATIONS: Array<[RegExp, string, RegExp, string | ((headers: Record<string, string>) => string)]> = [
    [/^management\.azure\.com$/, 'POST', /^\/providers\/Microsoft\.ResourceGraph\/resources$/i, 'Resources'],
    [/^management\.azure\.com$/, 'POST', /\/providers\/Microsoft\.PolicyInsights\/policyStates\/latest\/queryResults$/i, 'PolicyStates_ListQueryResults'],
    // A next page is fetched from the answer's @odata.nextLink, with GET; it answers the same query.
    [/^management\.azure\.com$/, 'GET', /\/providers\/Microsoft\.PolicyInsights\/policyStates\/latest\/queryResults$/i, 'PolicyStates_ListQueryResults'],
    [/^management\.azure\.com$/, 'POST', /\/providers\/Microsoft\.PolicyInsights\/policyStates\/latest\/triggerEvaluation$/i, 'PolicyStates_TriggerSubscriptionEvaluation'],
    [/\.vault\.azure\.net$/, 'GET', /^\/secrets\/[^/]+\/?[^/]*$/, 'GetSecret'],
    [/\.vault\.azure\.net$/, 'PUT', /^\/secrets\/[^/]+$/, 'SetSecret'],
    [/\.table\.core\.windows\.net$/, 'POST', /^\/[A-Za-z][A-Za-z0-9]+$/, 'InsertEntity'],
    [/\.table\.core\.windows\.net$/, 'GET', /^\/[A-Za-z][A-Za-z0-9]+\(\)$/, 'QueryEntities'],
    [/\.table\.core\.windows\.net$/, 'GET', /^\/[A-Za-z][A-Za-z0-9]+\(PartitionKey=.+\)$/, 'GetEntity'],
    // Without If-Match, Table storage inserts or replaces (the Update Entity reference, Remarks).
    [/\.table\.core\.windows\.net$/, 'PUT', /^\/[A-Za-z][A-Za-z0-9]+\(PartitionKey=.+\)$/, headers => headers['if-match'] ? 'UpdateEntity' : 'InsertOrReplaceEntity'],
    [/\.table\.core\.windows\.net$/, 'DELETE', /^\/[A-Za-z][A-Za-z0-9]+\(PartitionKey=.+\)$/, 'DeleteEntity'],
    [/\.queue\.core\.windows\.net$/, 'POST', /^\/[a-z0-9-]+\/messages$/, 'PutMessage']
];

function operationOf(exchange: Exchange, url: URL): string {
    const path = decodeURIComponent(url.pathname);
    for (const [host, method, pattern, name] of OPERATIONS) {
        if (host.test(url.hostname) && exchange.method === method && pattern.test(path)) return typeof name === 'string' ? name : name(exchange.headers);
    }
    throw new Error(`The replay does not know the request ${exchange.method} ${url.href}`);
}

function bodyText(body: unknown): string {
    if (body === undefined || body === null) return '';
    if (typeof body === 'string') return body;
    if (body instanceof Uint8Array) return Buffer.from(body.buffer, body.byteOffset, body.byteLength).toString('utf8');
    throw new Error('The replay cannot read a streamed request body');
}

function lowerCased(headers: Record<string, string>): Record<string, string> {
    return Object.fromEntries(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), v]));
}

const FIXTURES = fileURLToPath(new URL('../fixtures/', import.meta.url));

/** A documented example from test/fixtures, parsed. */
export function fixture(name: string): unknown {
    return JSON.parse(readFileSync(`${FIXTURES}${name}`, 'utf8'));
}

/** A documented example as text, e.g. the XML of a storage queue answer. */
export function fixtureText(name: string): string {
    return readFileSync(`${FIXTURES}${name}`, 'utf8');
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

    /** The HTTP clients to give AzureClients. */
    transport(): AzureTransport {
        return { httpClient: this.httpClient(), storageHttpClient: this.storageHttpClient() };
    }

    private exchange(exchange: Exchange): Reply {
        const url = new URL(exchange.url);
        const headers = lowerCased(exchange.headers);
        // Key Vault answers a request without a token with its documented challenge, which names
        // the tenant and resource to get one for; the SDK asks every new client's first request
        // without one. Answered here rather than queued, because it is the same for every vault.
        if (/\.vault\.azure\.net$/.test(url.hostname) && !headers['authorization']) {
            this.requests.push({ operation: 'KeyVaultChallenge', method: exchange.method, url, headers, body: exchange.body, json: null });
            return {
                status: 401,
                headers: { 'www-authenticate': `Bearer authorization="https://login.microsoftonline.com/${EXAMPLE_TENANT}", resource="https://vault.azure.net"` }
            };
        }
        const operation = operationOf({ ...exchange, headers }, url);
        let json: Record<string, unknown> | null = null;
        try {
            json = exchange.body ? JSON.parse(exchange.body) as Record<string, unknown> : null;
        } catch {
            json = null;
        }
        this.requests.push({ operation, method: exchange.method, url, headers, body: exchange.body, json });
        const reply = this.queues.get(operation)?.shift();
        if (!reply) throw new Error(`No reply queued for ${operation} (${exchange.method} ${url.pathname})`);
        return reply;
    }

    private static payload(reply: Reply): { text: string; headers: Record<string, string> } {
        const isText = typeof reply.body === 'string';
        const text = reply.body === undefined ? '' : isText ? reply.body as string : JSON.stringify(reply.body);
        const contentType = isText && (reply.body as string).trimStart().startsWith('<') ? 'application/xml' : 'application/json';
        return {
            text,
            headers: { ...(reply.body === undefined ? {} : { 'content-type': contentType }), 'x-ms-request-id': 'replayed-request', ...reply.headers }
        };
    }

    private httpClient(): HttpClient {
        return {
            sendRequest: async (request: PipelineRequest): Promise<PipelineResponse> => {
                const reply = this.exchange({
                    method: request.method, url: request.url, headers: request.headers.toJSON({ preserveCase: true }), body: bodyText(request.body)
                });
                const payload = ReplayHandler.payload(reply);
                return { request, status: reply.status, headers: createHttpHeaders(payload.headers), bodyAsText: payload.text };
            }
        };
    }

    /** The Storage Queue client takes a client of the older request-policy shape. */
    private storageHttpClient(): IHttpClient {
        return {
            sendRequest: async (request: WebResource): Promise<HttpOperationResponse> => {
                const reply = this.exchange({
                    method: request.method, url: request.url, headers: request.headers.toJson({ preserveCase: true }), body: bodyText(request.body)
                });
                const payload = ReplayHandler.payload(reply);
                const headers = createHttpHeaders(payload.headers);
                const compatHeaders = {
                    get: (name: string) => headers.get(name),
                    contains: (name: string) => headers.has(name),
                    toJson: () => headers.toJSON({ preserveCase: true }),
                    rawHeaders: () => headers.toJSON({ preserveCase: true }),
                    headerNames: () => [...headers].map(([name]) => name),
                    headerValues: () => [...headers].map(([, value]) => value),
                    headersArray: () => [...headers].map(([name, value]) => ({ name, value })),
                    set: (name: string, value: string | number) => headers.set(name, value),
                    remove: (name: string) => {
                        const had = headers.has(name);
                        headers.delete(name);
                        return had;
                    },
                    clone: () => compatHeaders
                };
                return { request, status: reply.status, headers: compatHeaders, bodyAsText: payload.text } as unknown as HttpOperationResponse;
            }
        };
    }
}

/** An Azure Resource Manager error, in its documented `{ error: { code, message } }` shape. */
export function armError(status: number, code: string, message: string): Reply {
    return { status, body: { error: { code, message } } };
}

/** A Table storage error, in the documented JSON error body. */
export function tableError(status: number, code: string, message: string): Reply {
    return { status, body: { 'odata.error': { code, message: { lang: 'en-US', value: message } } } };
}
