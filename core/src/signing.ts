/**
 * The HMAC request signature, both directions.
 *
 *   X-CT-Timestamp   unix seconds
 *   X-CT-Nonce       single use, 8-200 characters of [A-Za-z0-9._:-]
 *   X-CT-Signature   on requests to ComplyTrain: `v2=<hex HMAC-SHA-384>`, keyed with the secret
 *                    string as UTF-8, over METHOD + "." + path + "." + timestamp + "." + nonce + "." + body
 *   X-CT-Signatures  on ComplyTrain's triggers: one `v<N>=<hex>` per algorithm its outbound webhook
 *                    policy accepts (v1 = HMAC-SHA-256, v2 = HMAC-SHA-384, v3 = HMAC-SHA-512), comma
 *                    separated. A bare HMAC-SHA-256 X-CT-Signature comes as well while that algorithm
 *                    is accepted; a trigger verifies when any signature it carries matches.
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
    signatures: 'X-CT-Signatures',
    event: 'X-CT-Event'
} as const;

/** ComplyTrain refuses a timestamp further than this from its clock, either way. */
export const TIMESTAMP_WINDOW_SECONDS = 300;

/** The signature versions ComplyTrain names, with their digest and hex length. */
export const SIGNATURE_VERSIONS = {
    v1: { digest: 'sha256', hexLength: 64 },
    v2: { digest: 'sha384', hexLength: 96 },
    v3: { digest: 'sha512', hexLength: 128 }
} as const;
export type SignatureVersion = keyof typeof SIGNATURE_VERSIONS;

/** What requests to ComplyTrain are signed with: HMAC-SHA-384, which its inbound policy accepts by default. */
export const SIGNING_VERSION: SignatureVersion = 'v2';

const HEX = /^[0-9a-f]+$/;
const NONCE = /^[A-Za-z0-9._:-]{8,200}$/;
const TIMESTAMP = /^\d{1,15}$/;

export function signingString(method: string, path: string, timestamp: string, nonce: string, body: string): string {
    return `${method.toUpperCase()}.${path}.${timestamp}.${nonce}.${body}`;
}

/** The hex HMAC of the signing string under `version` (default the one requests are signed with). */
export function computeSignature(
    secret: string, method: string, path: string, timestamp: string, nonce: string, body: string,
    version: SignatureVersion = SIGNING_VERSION
): string {
    return createHmac(SIGNATURE_VERSIONS[version].digest, secret)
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
        [HEADERS.signature]: `${SIGNING_VERSION}=${computeSignature(args.secret, args.method, args.path, timestamp, nonce, args.body)}`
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
    const candidates = triggerSignatures(header(HEADERS.signatures), header(HEADERS.signature));
    if (!TIMESTAMP.test(timestamp) || !NONCE.test(nonce) || candidates.length === 0) {
        return { ok: false, reason: 'HEADERS_MALFORMED' };
    }

    if (Math.abs(args.nowSeconds - Number(timestamp)) > TIMESTAMP_WINDOW_SECONDS) {
        return { ok: false, reason: 'TIMESTAMP_OUT_OF_WINDOW' };
    }

    const match = candidates.some(({ version, hex }) => timingSafeEqual(
        Buffer.from(computeSignature(args.secret, 'POST', args.path, timestamp, nonce, args.body, version), 'hex'),
        Buffer.from(hex, 'hex')));
    return match ? { ok: true } : { ok: false, reason: 'SIGNATURE_INVALID' };
}

/**
 * The signatures a trigger carries in a version this connector knows, each with the hex length its
 * version gives: every `v<N>=<hex>` of X-CT-Signatures, then the legacy bare HMAC-SHA-256
 * X-CT-Signature. Unknown versions are skipped, so a newer platform's extra signature never fails
 * a trigger that also carries one this connector checks.
 */
function triggerSignatures(signatures: string, legacy: string): Array<{ version: SignatureVersion; hex: string }> {
    const found: Array<{ version: SignatureVersion; hex: string }> = [];
    for (const entry of signatures.split(',')) {
        const [tag, value] = entry.trim().split('=', 2);
        const hex = (value ?? '').toLowerCase();
        if (tag !== undefined && Object.hasOwn(SIGNATURE_VERSIONS, tag) && HEX.test(hex)
            && hex.length === SIGNATURE_VERSIONS[tag as SignatureVersion].hexLength) {
            found.push({ version: tag as SignatureVersion, hex });
        }
    }
    const bare = legacy.toLowerCase();
    if (HEX.test(bare) && bare.length === SIGNATURE_VERSIONS.v1.hexLength) found.push({ version: 'v1', hex: bare });
    return found;
}
