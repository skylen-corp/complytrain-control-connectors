import { ComplyTrainClient, fingerprintSecret, type Logger, type OccurrenceWorkItem, type RecheckWorkItem } from '@complytrain/control-connector-core';
import { randomUUID } from 'node:crypto';
import { loadCatalogue } from '../../src/catalogue.ts';
import type { EnrolledCredentials } from '../../src/credentials.ts';
import type { WorkerEnvironment } from '../../src/environment.ts';
import { parseInstallScope } from '../../src/scope.ts';
import type { RunContext, WorkerDeps } from '../../src/worker.ts';
import type { GoogleReplay } from './replay.ts';
import { DATABASE, FAST_RETRY, HOST_PROJECT, ORGANIZATION, SECRET_NAME, TRIGGER_URL, WORKER_JOB, capturingLogger, replayedClients } from './setup.ts';

export const PRODUCER = 'gcp-prod';
export const SIGNING_SECRET = 'c2lnbmluZy1zZWNyZXQtZm9yLXRoZS1nY3AtY29ubmVjdG9yLXRlc3Rz';
export const ENROLLMENT_TOKEN = 'ctet_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';
export const INSTALL_KEY = '3f2a9c1d7e5b4a60';

const SHIPPED = loadCatalogue();

/** A routing catalogue for the tests: ComplyTrain controls on the detectors the documented examples show, counted as the shipped catalogue counts them. */
export const TEST_CATALOGUE = loadCatalogue({
    schemaVersion: 1,
    pack: { code: 'gcp-security-controls', version: '1.0.0' },
    routes: ['API_KEY_APIS_UNRESTRICTED', 'OPEN_FIREWALL', 'ADMIN_SERVICE_ACCOUNT', 'ALLOYDB_AUTO_BACKUP_DISABLED'].map(category => ({
        implementationCode: `GCP-${category}`,
        checks: [{ engine: 'security-command-center', checkId: category, availability: SHIPPED.availability.get(category), assets: SHIPPED.counting.get(category) }],
        targetKinds: ['gcp'],
        scopeDimensions: [],
        optionalDimensions: ['gcp_folder', 'gcp_project']
    }))
});

export function workerEnv(overrides: Partial<WorkerEnvironment> = {}): WorkerEnvironment {
    return {
        apiUrl: 'https://acme.api.complytrain.net',
        producerCode: PRODUCER,
        triggerMode: 'poll',
        triggerUrl: null,
        installScope: parseInstallScope({ organizationId: ORGANIZATION }),
        activation: { level: 'organization', parentHasStandardLegacy: false },
        hostProjectId: HOST_PROJECT,
        accountId: ORGANIZATION,
        secretName: SECRET_NAME,
        database: DATABASE,
        workerJob: WORKER_JOB,
        taskTimeoutSeconds: 900,
        findingsLocation: 'global',
        installKey: INSTALL_KEY,
        ...overrides
    };
}

export type TestDeps = WorkerDeps & { logger: Logger & { lines: ReturnType<typeof capturingLogger>['lines'] } };

export function workerDeps(replay: GoogleReplay, complyTrainUrl: string, env: Partial<WorkerEnvironment> = {}): TestDeps {
    return {
        env: workerEnv(env),
        clients: replayedClients(replay, FAST_RETRY),
        complyTrain: new ComplyTrainClient({ baseUrl: complyTrainUrl, userAgent: 'complytrain-gcp-connector/test', retry: FAST_RETRY }),
        catalogue: TEST_CATALOGUE,
        connectorVersion: '1.0.0',
        logger: capturingLogger()
    };
}

/** A run with `remainingMs` left of its task timeout. */
export function runContext(remainingMs = 900_000, holder = `complytrain-worker-1a2b3c-${Math.random().toString(16).slice(2, 7)}/0`): RunContext {
    return { holder, endsAt: Date.now() + remainingMs };
}

export function enrolled(overrides: Partial<EnrolledCredentials> = {}): string {
    const credentials: EnrolledCredentials = {
        producerCode: PRODUCER,
        secret: SIGNING_SECRET,
        secretFingerprint: fingerprintSecret(SIGNING_SECRET),
        triggerMode: 'poll',
        triggerUrl: null,
        enrolledAt: '2026-12-17T08:00:00.000Z',
        ...overrides
    };
    return JSON.stringify(credentials);
}

const base = {
    controlName: 'API keys should be restricted to the APIs the application needs',
    objective: null,
    controlCode: 'CLOUD-API-KEY-RESTRICTION',
    implementationName: 'Security Command Center',
    scheduleType: 'daily',
    targetCode: 'gcp-organisation',
    targetName: 'Google Cloud organisation',
    targetKind: 'gcp'
};

export function occurrence(implementationCode: string, dimensions: Record<string, string>): OccurrenceWorkItem {
    return { ...base, bindingId: randomUUID(), implementationCode, targetDimensions: dimensions, kind: 'occurrence', occurrenceId: randomUUID(), scheduledDate: new Date().toISOString().slice(0, 10), daysOpen: 0 };
}

export function recheck(implementationCode: string, dimensions: Record<string, string>, expiresInMs = 3_600_000): RecheckWorkItem {
    return {
        ...base, bindingId: randomUUID(), implementationCode, targetDimensions: dimensions, kind: 'recheck', recheckRequestId: randomUUID(),
        requestedAt: new Date().toISOString(), expiresAt: new Date(Date.now() + expiresInMs).toISOString()
    };
}

export { TRIGGER_URL };
