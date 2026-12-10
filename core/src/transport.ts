/**
 * One HTTP exchange, over node:http(s) rather than fetch, because fetch cannot
 * connect to an address other than the one the URL's host resolves to.
 *
 * `connectAddress` is curl's `--resolve`: the request still names the URL's
 * host (Host header and TLS server name, so the certificate is checked against
 * it), but the connection goes to the given IP address. ComplyTrain identifies
 * the tenant by host, so this is how a connector reaches its tenant through a
 * private endpoint or split DNS.
 *
 * Redirects are never followed: a signed request is valid for one address only.
 */

import { request as httpRequest, type IncomingHttpHeaders } from 'node:http';
import { request as httpsRequest } from 'node:https';
import { isIP, type LookupFunction } from 'node:net';

/** A larger response is not something ComplyTrain sends; it is refused rather than buffered. */
const MAX_RESPONSE_BYTES = 8 * 1024 * 1024;

export interface HttpExchange {
    url: URL;
    method: 'GET' | 'POST';
    headers: Record<string, string>;
    body: string;
    timeoutMs: number;
    connectAddress?: string;
}

export interface HttpResult {
    status: number;
    headers: IncomingHttpHeaders;
    body: string;
}

export class TransportError extends Error {
    constructor(message: string, options?: { cause?: unknown }) {
        super(message, options);
        this.name = 'TransportError';
    }
}

function pinnedLookup(address: string): LookupFunction {
    const family = isIP(address);
    return ((_hostname: string, options: { all?: boolean }, callback: (...args: unknown[]) => void) => {
        if (options?.all) callback(null, [{ address, family }]);
        else callback(null, address, family);
    }) as LookupFunction;
}

export function exchange(args: HttpExchange): Promise<HttpResult> {
    if (args.connectAddress !== undefined && isIP(args.connectAddress) === 0) {
        return Promise.reject(new TransportError(`connectAddress must be an IP address, got "${args.connectAddress}"`));
    }
    const send = args.url.protocol === 'https:' ? httpsRequest : httpRequest;
    const payload = Buffer.from(args.body, 'utf8');

    return new Promise<HttpResult>((resolve, reject) => {
        const req = send(args.url, {
            method: args.method,
            headers: {
                ...args.headers,
                ...(args.method === 'POST' ? { 'Content-Length': String(payload.length) } : {})
            },
            timeout: args.timeoutMs,
            ...(args.connectAddress !== undefined ? { lookup: pinnedLookup(args.connectAddress) } : {})
        }, res => {
            const chunks: Buffer[] = [];
            let size = 0;
            res.on('data', (chunk: Buffer) => {
                size += chunk.length;
                if (size > MAX_RESPONSE_BYTES) {
                    req.destroy(new TransportError(`Response from ${args.url.host} exceeded ${MAX_RESPONSE_BYTES} bytes`));
                    return;
                }
                chunks.push(chunk);
            });
            res.on('end', () => resolve({
                status: res.statusCode ?? 0,
                headers: res.headers,
                body: Buffer.concat(chunks).toString('utf8')
            }));
            res.on('error', error => reject(new TransportError(`Reading the response from ${args.url.host} failed`, { cause: error })));
        });
        req.on('timeout', () => req.destroy(new TransportError(`No response from ${args.url.host} within ${args.timeoutMs} ms`)));
        req.on('error', error => reject(error instanceof TransportError
            ? error
            : new TransportError(`Request to ${args.url.host} failed: ${error.message}`, { cause: error })));
        if (args.method === 'POST') req.end(payload);
        else req.end();
    });
}
