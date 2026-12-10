import { strict as assert } from 'node:assert';
import { execFileSync } from 'node:child_process';
import { describe, it } from 'node:test';
import { computeSignature, fingerprintSecret, HEADERS, signingString, signRequest, verifyTrigger } from '../src/signing.ts';

/** The digest an independent implementation computes: openssl, as ComplyTrain's reference signer does. */
function opensslHmac(secret: string, message: string): string {
    const out = execFileSync('openssl', ['dgst', '-sha256', '-hmac', secret, '-r'], { input: message }).toString();
    return out.trim().split(/\s+/)[0] as string;
}

describe('request signing', () => {
    it('signs METHOD.path.timestamp.nonce.body with the secret string as the key', () => {
        // Arrange
        const secret = 'a3f1c2d4e5b6978877665544332211ffeeddccbbaa99887766554433221100aa';
        const body = '{"idempotencyKey":"occurrence:1","examined":3,"passed":2,"note":"åäö ✓"}';

        // Act
        const signature = computeSignature(secret, 'post', '/v1/control-reports/b1', '1765400000', 'nonce-123', body);

        // Assert
        assert.equal(signingString('post', '/v1/control-reports/b1', '1765400000', 'nonce-123', body),
            `POST./v1/control-reports/b1.1765400000.nonce-123.${body}`);
        assert.equal(signature, opensslHmac(secret, `POST./v1/control-reports/b1.1765400000.nonce-123.${body}`));
    });

    it('signs a GET over the empty body', () => {
        const secret = 'secret-for-get';
        assert.equal(computeSignature(secret, 'GET', '/v1/control-work', '1765400000', 'abcdefgh', ''),
            opensslHmac(secret, 'GET./v1/control-work.1765400000.abcdefgh.'));
    });

    it('gives every request its own nonce and the headers ComplyTrain reads', () => {
        // Act
        const first = signRequest({ secret: 's', producerCode: 'aws-prod', method: 'GET', path: '/v1/control-work', body: '', nowSeconds: 1765400000.9 });
        const second = signRequest({ secret: 's', producerCode: 'aws-prod', method: 'GET', path: '/v1/control-work', body: '', nowSeconds: 1765400000.9 });

        // Assert
        assert.equal(first[HEADERS.producer], 'aws-prod');
        assert.equal(first[HEADERS.timestamp], '1765400000');
        assert.match(first[HEADERS.nonce] as string, /^[0-9a-f]{32}$/);
        assert.notEqual(first[HEADERS.nonce], second[HEADERS.nonce]);
        assert.equal(first[HEADERS.signature],
            opensslHmac('s', `GET./v1/control-work.1765400000.${first[HEADERS.nonce]}.`));
    });

    it('fingerprints a secret as hex SHA-256', () => {
        const expected = execFileSync('openssl', ['dgst', '-sha256', '-r'], { input: 'the-secret' }).toString().trim().split(/\s+/)[0];
        assert.equal(fingerprintSecret('the-secret'), expected);
    });
});

describe('trigger verification', () => {
    const secret = 'trigger-secret';
    const path = '/';
    const body = '{"event":"control.check_now","scope":{"kind":"binding"},"bindingIds":["b1"],"workUrl":"/v1/control-work"}';
    const now = 1765400000;

    function signedHeaders(overrides: Record<string, string> = {}, signedPath = path, signedBody = body): Record<string, string> {
        const timestamp = overrides['X-CT-Timestamp'] ?? String(now);
        const nonce = overrides['X-CT-Nonce'] ?? '0123456789abcdef';
        return {
            'x-ct-event': 'control.check_now',
            'x-ct-timestamp': timestamp,
            'x-ct-nonce': nonce,
            'x-ct-signature': opensslHmac(secret, `POST.${signedPath}.${timestamp}.${nonce}.${signedBody}`),
            ...Object.fromEntries(Object.entries(overrides).map(([k, v]) => [k.toLowerCase(), v]))
        };
    }

    it('accepts a trigger signed over its registered path, whatever the header case', () => {
        const headers = Object.fromEntries(Object.entries(signedHeaders()).map(([k, v]) => [k.toUpperCase(), v]));
        assert.deepEqual(verifyTrigger({ secret, path, headers, body, nowSeconds: now }), { ok: true });
    });

    it('refuses a signature made with another secret', () => {
        const headers = { ...signedHeaders(), 'x-ct-signature': opensslHmac('other', `POST./.${now}.0123456789abcdef.${body}`) };
        assert.deepEqual(verifyTrigger({ secret, path, headers, body, nowSeconds: now }), { ok: false, reason: 'SIGNATURE_INVALID' });
    });

    it('refuses a body that differs by one byte from the one signed', () => {
        assert.deepEqual(verifyTrigger({ secret, path, headers: signedHeaders(), body: `${body} `, nowSeconds: now }),
            { ok: false, reason: 'SIGNATURE_INVALID' });
    });

    it('refuses a trigger signed for another path', () => {
        assert.deepEqual(verifyTrigger({ secret, path, headers: signedHeaders({}, '/other'), body, nowSeconds: now }),
            { ok: false, reason: 'SIGNATURE_INVALID' });
    });

    it('accepts the edges of the timestamp window and refuses past them, either way', () => {
        for (const [offset, ok] of [[300, true], [-300, true], [301, false], [-301, false]] as const) {
            const result = verifyTrigger({ secret, path, headers: signedHeaders(), body, nowSeconds: now + offset });
            assert.deepEqual(result, ok ? { ok: true } : { ok: false, reason: 'TIMESTAMP_OUT_OF_WINDOW' }, `offset ${offset}`);
        }
    });

    it('refuses another event and malformed headers before computing anything', () => {
        assert.deepEqual(verifyTrigger({ secret, path, headers: signedHeaders({ 'X-CT-Event': 'control.other' }), body, nowSeconds: now }),
            { ok: false, reason: 'EVENT_UNKNOWN' });
        const malformed: Array<Record<string, string>> = [{ 'X-CT-Timestamp': '17654e5' }, { 'X-CT-Nonce': 'short' }, { 'X-CT-Nonce': 'has space here' }, { 'X-CT-Signature': 'abc' }];
        for (const bad of malformed) {
            assert.deepEqual(verifyTrigger({ secret, path, headers: signedHeaders(bad), body, nowSeconds: now }),
                { ok: false, reason: 'HEADERS_MALFORMED' }, JSON.stringify(bad));
        }
        const { 'x-ct-signature': _dropped, ...unsigned } = signedHeaders();
        assert.deepEqual(verifyTrigger({ secret, path, headers: unsigned, body, nowSeconds: now }), { ok: false, reason: 'HEADERS_MALFORMED' });
    });
});
