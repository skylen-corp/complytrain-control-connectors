/**
 * The install's enrollment step (template/enroll.sh, run by the template's deployment script and
 * the Terraform module's) against the connector's real enroll endpoint: the endpoint's handler is
 * served over HTTP on this machine, with Azure replayed and ComplyTrain played by the core's
 * stand-in, and the script runs in bash with curl and jq, as in Azure's AzureCLI image.
 */

import { strict as assert } from 'node:assert';
import { spawn } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, existsSync } from 'node:fs';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, it } from 'node:test';
import { fingerprintSecret } from '@complytrain/control-connector-core';
import { startComplyTrainStandIn, type ComplyTrainStandIn } from '../../core/test/support/complytrain-stand-in.ts';
import { CREDENTIALS_SECRET } from '../src/credentials.ts';
import { answerEnrollRequest } from '../src/install-enrollment.ts';
import { invocation, type WorkerDeps } from '../src/worker.ts';
import { ReplayHandler } from './support/replay.ts';
import { table, vault } from './support/setup.ts';
import { ENROLLMENT_TOKEN, PRODUCER, SIGNING_SECRET, workerDeps } from './support/worker-setup.ts';

const SCRIPT = fileURLToPath(new URL('../template/enroll.sh', import.meta.url));

/** Serves the enroll endpoint's handler at /api/enroll, with the dependencies of the n-th request. */
async function serveEnroll(depsFor: (request: number) => WorkerDeps): Promise<{ url: string; requests: () => number; close: () => Promise<void> }> {
    let count = 0;
    const server: Server = createServer((request, response) => {
        const deps = depsFor(count++);
        request.resume();
        request.on('end', () => {
            answerEnrollRequest(request.method ?? 'GET', invocation(`install-${count}`), deps).then(answer => {
                response.writeHead(answer.status, { 'content-type': 'application/json' });
                response.end(JSON.stringify(answer.jsonBody));
            }, (error: Error) => {
                response.writeHead(500);
                response.end(error.message);
            });
        });
    });
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address() as AddressInfo;
    return {
        url: `http://127.0.0.1:${port}/api/enroll`,
        requests: () => count,
        close: () => new Promise<void>(resolve => server.close(() => resolve()))
    };
}

/** Runs the script with these environment variables, writing the deployment's outputs into a temporary file. */
async function runScript(env: Record<string, string>): Promise<{ code: number | null; stdout: string; stderr: string; outputs: string | null }> {
    const dir = mkdtempSync(join(tmpdir(), 'enroll-script-'));
    const outputPath = join(dir, 'outputs.json');
    try {
        const child = spawn('bash', [SCRIPT], { env: { PATH: process.env['PATH'] ?? '', AZ_SCRIPTS_OUTPUT_PATH: outputPath, ...env } });
        let stdout = '';
        let stderr = '';
        child.stdout.on('data', chunk => { stdout += String(chunk); });
        child.stderr.on('data', chunk => { stderr += String(chunk); });
        const code = await new Promise<number | null>(resolve => child.on('close', resolve));
        return { code, stdout, stderr, outputs: existsSync(outputPath) ? readFileSync(outputPath, 'utf8') : null };
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
}

/** The replies of one enrollment under the worker lease: lease taken, vault read, lease dropped. */
function enrollment(holder: string, vaultReplies: Parameters<ReplayHandler['reply']>[1][], written: boolean): ReplayHandler {
    const handler = new ReplayHandler()
        .reply('GetEntity', table.notFound())
        .reply('InsertEntity', table.inserted())
        .reply('GetSecret', ...vaultReplies);
    if (written) handler.reply('SetSecret', vault.written());
    return handler
        .reply('GetEntity', table.entity('connector', 'lease', { holder, expiresAt: Date.now() + 60_000, rerun: false }))
        .reply('DeleteEntity', table.deleted());
}

async function withStandIn(enrollmentToken: string | undefined, test: (standIn: ComplyTrainStandIn) => Promise<void>): Promise<void> {
    const standIn = await startComplyTrainStandIn({ producerCode: PRODUCER, secret: SIGNING_SECRET, ...(enrollmentToken ? { enrollmentToken } : {}) });
    try {
        await test(standIn);
    } finally {
        await standIn.close();
    }
}

describe('the install\'s enrollment step', () => {
    it('enrolls and writes the producer code and the secret\'s fingerprint as the deployment\'s outputs, never the secret', async () => {
        await withStandIn(ENROLLMENT_TOKEN, async standIn => {
            // Arrange
            const handler = enrollment('install-1', [vault.secret(ENROLLMENT_TOKEN), vault.notFound(CREDENTIALS_SECRET)], true);
            const endpoint = await serveEnroll(() => workerDeps(handler, standIn.url));
            try {
                // Act
                const run = await runScript({ ENROLL_URL: endpoint.url });

                // Assert
                assert.equal(run.code, 0, run.stderr);
                assert.deepEqual(JSON.parse(run.outputs ?? 'null'), { secretFingerprint: fingerprintSecret(SIGNING_SECRET), producerCode: PRODUCER, triggerMode: 'poll' });
                assert.equal(run.stdout.trim(), `Enrolled with ComplyTrain as producer ${PRODUCER}.`);
                assert.equal(`${run.stdout}${run.stderr}${run.outputs}`.includes(SIGNING_SECRET), false);
                assert.deepEqual(handler.unused(), {});
            } finally {
                await endpoint.close();
            }
        });
    });

    it('fails the deployment at once with ComplyTrain\'s reason when the token is refused', async () => {
        await withStandIn(undefined, async standIn => {
            // Arrange
            const handler = enrollment('install-1', [vault.secret(ENROLLMENT_TOKEN), vault.notFound(CREDENTIALS_SECRET)], true);
            const endpoint = await serveEnroll(() => workerDeps(handler, standIn.url));
            try {
                // Act
                const run = await runScript({ ENROLL_URL: endpoint.url, ENROLL_RETRY_SECONDS: '0' });

                // Assert
                assert.equal(run.code, 1);
                assert.match(run.stderr, /^The connector could not enroll with ComplyTrain: .*CONTROL_ENROLLMENT_TOKEN_INVALID/);
                assert.equal(endpoint.requests(), 1, 'a refusal is not asked again');
                assert.equal(run.outputs, null);
            } finally {
                await endpoint.close();
            }
        });
    });

    it('asks again while the Function App cannot reach its vault yet, then enrolls', async () => {
        await withStandIn(ENROLLMENT_TOKEN, async standIn => {
            // Arrange: the identity's vault role has not reached Azure's authorization caches on the first request.
            const forbidden = { status: 403, body: { error: { code: 'Forbidden', message: 'Caller is not authorized to perform action on resource.' } } };
            const notReady = enrollment('install-1', [forbidden], false);
            const ready = enrollment('install-2', [vault.secret(ENROLLMENT_TOKEN), vault.notFound(CREDENTIALS_SECRET)], true);
            const endpoint = await serveEnroll(n => workerDeps(n === 0 ? notReady : ready, standIn.url));
            try {
                // Act
                const run = await runScript({ ENROLL_URL: endpoint.url, ENROLL_RETRY_SECONDS: '0' });

                // Assert
                assert.equal(run.code, 0, run.stderr);
                assert.equal(endpoint.requests(), 2);
                assert.equal(JSON.parse(run.outputs ?? 'null').producerCode, PRODUCER);
                assert.deepEqual(notReady.unused(), {});
                assert.deepEqual(ready.unused(), {});
            } finally {
                await endpoint.close();
            }
        });
    });

    it('gives up at its deadline with the last answer', async () => {
        // Arrange
        const handler = enrollment('install-1', [{ status: 403, body: { error: { code: 'Forbidden', message: 'Caller is not authorized to perform action on resource.' } } }], false);
        const endpoint = await serveEnroll(() => workerDeps(handler, 'https://127.0.0.1:9'));
        try {
            // Act
            const run = await runScript({ ENROLL_URL: endpoint.url, ENROLL_DEADLINE_SECONDS: '0' });

            // Assert
            assert.equal(run.code, 1);
            assert.match(run.stderr, /^The connector's enroll endpoint did not become ready in time \(last answer: HTTP 503 \{"status":"not_ready"/);
            assert.equal(endpoint.requests(), 1);
        } finally {
            await endpoint.close();
        }
    });

    it('treats an unreachable Function App as not ready yet', async () => {
        // Act: nothing listens on port 9.
        const run = await runScript({ ENROLL_URL: 'http://127.0.0.1:9/api/enroll', ENROLL_DEADLINE_SECONDS: '0' });

        // Assert
        assert.equal(run.code, 1);
        assert.match(run.stderr, /did not become ready in time \(last answer: HTTP 000/);
    });

    it('refuses to run without the address of the enroll endpoint', async () => {
        const run = await runScript({});
        assert.notEqual(run.code, 0);
        assert.match(run.stderr, /ENROLL_URL is not set/);
    });
});
