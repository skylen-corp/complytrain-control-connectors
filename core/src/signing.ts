/**
 * The HMAC request signature, both directions.
 *
 *   X-CT-Timestamp  unix seconds
 *   X-CT-Nonce      single use, 8-200 characters of [A-Za-z0-9._:-]
 *   X-CT-Signature  hex HMAC-SHA256, keyed with the secret string as UTF-8, over
 *                   METHOD + "." + path + "." + timestamp + "." + nonce + "." + body
 *
 * The body is the exact text sent. A GET signs the empty string. The path is the
 * route without its query string.
 */

import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';

export const HEADERS = {
    producer: 'X-CT-Producer',
    timestamp: 'X-CT-Timestamp',
    nonce: 'X-CT-Nonce',
    signature: 'X-CT-Signature',
    event: 'X-CT-Event'
} as const;

/** ComplyTrain refuses a timestamp further than this from its clock, either way. */
export const TIMESTAMP_WINDOW_SECONDS = 300;

const SIGNATURE_HEX = /^[0-9a-f]{64}$/;
const NONCE = /^[A-Za-z0-9._:-]{8,200}$/;
const TIMESTAMP = /^\d{1,15}$/;

export function signingString(method: string, path: string, timestamp: string, nonce: string, body: string): string {
    return `${method.toUpperCase()}.${path}.${timestamp}.${nonce}.${body}`;
}

export function computeSignature(
    secret: string, method: string, path: string, timestamp: string, nonce: string, body: string
): string {
    return createHmac('sha256', secret)
        .update(signingString(method, path, timestamp, nonce, body), 'utf8')
        .digest('hex');
}

export function generateNonce(): string {
    return randomBytes(16).toString('hex');
}

/** SHA-256 of the secret, hex: what ComplyTrain shows as the secret's fingerprint. */
export function fingerprintSecret(secret: string): string {
    return createHash('sha256').update(secret, 'utf8').digest('hex');
}

/**
 * Headers for one request. Every attempt needs its own: the nonce is single use,
 * so a retry signs again rather than resending these.
 */
export function signRequest(args: {
    secret: string;
    producerCode: string;
    method: string;
    path: string;
    body: string;
    nowSeconds: number;
}): Record<string, string> {
    const timestamp = String(Math.floor(args.nowSeconds));
    const nonce = generateNonce();
    return {
        [HEADERS.producer]: args.producerCode,
        [HEADERS.timestamp]: timestamp,
        [HEADERS.nonce]: nonce,
        [HEADERS.signature]: computeSignature(args.secret, args.method, args.path, timestamp, nonce, args.body)
    };
}

export type TriggerVerification =
    | { ok: true }
    | { ok: false; reason: 'EVENT_UNKNOWN' | 'HEADERS_MALFORMED' | 'TIMESTAMP_OUT_OF_WINDOW' | 'SIGNATURE_INVALID' };

/**
 * Verify a `control.check_now` trigger ComplyTrain posted to this connector.
 *
 * `path` is the path of the trigger URL this connector registered, never the
 * path the request arrived on: a proxy or a Function URL may rewrite the
 * latter, and ComplyTrain signed the former.
 *
 * A replay inside the timestamp window is not refused here. It can only make
 * the connector fetch its work list again, which is safe to repeat: the
 * trigger's payload is never trusted, the work list is.
 */
export function verifyTrigger(args: {
    secret: string;
    path: string;
    headers: Record<string, string | undefined>;
    body: string;
    nowSeconds: number;
}): TriggerVerification {
    const header = (name: string): string => {
        const wanted = name.toLowerCase();
        for (const [key, value] of Object.entries(args.headers)) {
            if (key.toLowerCase() === wanted) return (value ?? '').trim();
        }
        return '';
    };

    if (header(HEADERS.event) !== 'control.check_now') return { ok: false, reason: 'EVENT_UNKNOWN' };

    const timestamp = header(HEADERS.timestamp);
    const nonce = header(HEADERS.nonce);
    const signature = header(HEADERS.signature).toLowerCase();
    if (!TIMESTAMP.test(timestamp) || !NONCE.test(nonce) || !SIGNATURE_HEX.test(signature)) {
        return { ok: false, reason: 'HEADERS_MALFORMED' };
    }

    if (Math.abs(args.nowSeconds - Number(timestamp)) > TIMESTAMP_WINDOW_SECONDS) {
        return { ok: false, reason: 'TIMESTAMP_OUT_OF_WINDOW' };
    }

    const expected = computeSignature(args.secret, 'POST', args.path, timestamp, nonce, args.body);
    const match = timingSafeEqual(Buffer.from(expected, 'hex'), Buffer.from(signature, 'hex'));
    return match ? { ok: true } : { ok: false, reason: 'SIGNATURE_INVALID' };
}
