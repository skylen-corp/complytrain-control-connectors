/**
 * A local HTTP server answering the producer endpoints the way ComplyTrain
 * does, for tests of connector code that runs against it: it checks every
 * signature with the core's own scheme, keeps a work list, removes what a
 * report answers, and records what it received.
 *
 * It stands in for ComplyTrain only. The protocol itself is proven against the
 * real ComplyTrain API by ComplyTrain's contract test, which runs a pinned core
 * release against the application.
 */

import { createServer, type IncomingMessage, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { computeSignature, fingerprintSecret, HEADERS, SIGNATURE_VERSIONS, type SignatureVersion } from '../../src/signing.ts';
import type { ControlReport, EnrollRequest, WorkItem } from '../../src/protocol.ts';

export interface ReceivedReport {
    bindingId: string;
    report: ControlReport;
}

export interface StandInOptions {
    producerCode: string;
    secret: string;
    /** The token enrollment accepts, once. */
    enrollmentToken?: string;
    work?: WorkItem[];
}

export interface ComplyTrainStandIn {
    url: string;
    work: WorkItem[];
    reports: ReceivedReport[];
    enrollments: EnrollRequest[];
    workListRequests: number;
    /** Make the next N work-list requests answer 503. */
    failWorkList(times: number): void;
    close(): Promise<void>;
}

function readBody(req: IncomingMessage): Promise<string> {
    return new Promise((resolve, reject) => {
        const chunks: Buffer[] = [];
        req.on('data', (chunk: Buffer) => chunks.push(chunk));
        req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
        req.on('error', reject);
    });
}

export async function startComplyTrainStandIn(options: StandInOptions): Promise<ComplyTrainStandIn> {
    const seenNonces = new Set<string>();
    let tokenUsed = false;
    let workListFailures = 0;
    const state = {
        work: [...(options.work ?? [])],
        reports: [] as ReceivedReport[],
        enrollments: [] as EnrollRequest[],
        workListRequests: 0
    };

    const signed = (req: IncomingMessage, path: string, body: string): string | null => {
        const header = (name: string) => String(req.headers[name.toLowerCase()] ?? '');
        if (header(HEADERS.producer) !== options.producerCode) return 'CONTROL_REPORT_PRODUCER_UNKNOWN';
        const timestamp = header(HEADERS.timestamp);
        const nonce = header(HEADERS.nonce);
        if (Math.abs(Date.now() / 1000 - Number(timestamp)) > 300) return 'CONTROL_REPORT_TIMESTAMP_OUT_OF_WINDOW';
        if (seenNonces.has(nonce)) return 'CONTROL_REPORT_NONCE_REPLAYED';
        // As ComplyTrain reads it (#5493): `v<N>=<hex>`, or bare hex told by its length.
        const sent = header(HEADERS.signature);
        const [tag, hex] = sent.includes('=') ? sent.split('=', 2) as [string, string] : [undefined, sent];
        const version = (Object.keys(SIGNATURE_VERSIONS) as SignatureVersion[])
            .find(v => (tag === undefined || tag === v) && SIGNATURE_VERSIONS[v].hexLength === hex.length);
        if (!version || computeSignature(options.secret, req.method ?? '', path, timestamp, nonce, body, version) !== hex) {
            return 'CONTROL_REPORT_SIGNATURE_INVALID';
        }
        seenNonces.add(nonce);
        return null;
    };

    const server: Server = createServer(async (req, res) => {
        const send = (status: number, payload: unknown) => {
            res.writeHead(status, { 'content-type': 'application/json' });
            res.end(JSON.stringify(payload));
        };
        const url = new URL(req.url ?? '/', 'http://stand-in');
        const body = await readBody(req);

        if (req.method === 'POST' && url.pathname === '/v1/control-producers/enroll') {
            const request = JSON.parse(body) as EnrollRequest;
            state.enrollments.push(request);
            if (options.enrollmentToken === undefined || request.token !== options.enrollmentToken) {
                return send(401, { error: 'CONTROL_ENROLLMENT_TOKEN_INVALID', message: 'The token is not an enrollment token of this organisation' });
            }
            if (tokenUsed) return send(410, { error: 'CONTROL_ENROLLMENT_TOKEN_USED', message: 'The enrollment token was already used' });
            tokenUsed = true;
            return send(200, {
                producerCode: options.producerCode,
                secret: options.secret,
                secretFingerprint: fingerprintSecret(options.secret),
                triggerMode: request.triggerUrl ? 'webhook' : 'poll'
            });
        }

        if (req.method === 'GET' && url.pathname === '/v1/control-work') {
            state.workListRequests++;
            if (workListFailures > 0) {
                workListFailures--;
                return send(503, { error: 'SERVICE_UNAVAILABLE', message: 'Try again' });
            }
            const refusal = signed(req, url.pathname, '');
            if (refusal) return send(401, { error: refusal, message: 'refused' });
            const work = url.searchParams.get('include') === 'rechecks' ? state.work : state.work.filter(w => w.kind !== 'recheck');
            return send(200, { work, total: work.length, producerCode: options.producerCode });
        }

        const report = /^\/v1\/control-reports\/([^/]+)$/.exec(url.pathname);
        if (req.method === 'POST' && report) {
            const refusal = signed(req, url.pathname, body);
            if (refusal) return send(401, { error: refusal, message: 'refused' });
            const bindingId = decodeURIComponent(report[1] as string);
            const parsed = JSON.parse(body) as ControlReport;
            const duplicate = state.reports.some(r => r.report.idempotencyKey === parsed.idempotencyKey);
            if (!duplicate) state.reports.push({ bindingId, report: parsed });
            state.work = state.work.filter(w => !(w.bindingId === bindingId && (
                (w.kind === 'occurrence' && w.occurrenceId === parsed.occurrenceId)
                || (w.kind === 'recheck' && w.recheckRequestId === parsed.recheckRequestId))));
            const passRate = parsed.examined === 0 ? null : Math.round((parsed.passed / parsed.examined) * 1000) / 10;
            return send(200, {
                outcome: duplicate ? 'duplicate' : 'accepted',
                reportId: `report-${state.reports.length}`,
                testId: `test-${state.reports.length}`,
                operatingResult: passRate === null ? 'not_assessed' : passRate >= 100 ? 'effective' : 'ineffective',
                designResult: null,
                passRatePercent: passRate,
                passThresholdPercent: 100,
                partialThresholdPercent: 80,
                occurrenceId: parsed.occurrenceId ?? null
            });
        }

        send(404, { error: 'NOT_FOUND', message: `${req.method} ${url.pathname}` });
    });

    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address() as AddressInfo;
    return {
        url: `http://127.0.0.1:${port}`,
        get work() { return state.work; },
        set work(items: WorkItem[]) { state.work = items; },
        get reports() { return state.reports; },
        get enrollments() { return state.enrollments; },
        get workListRequests() { return state.workListRequests; },
        failWorkList(times: number) { workListFailures = times; },
        close: () => new Promise<void>((resolve, reject) => server.close(error => (error ? reject(error) : resolve())))
    };
}
