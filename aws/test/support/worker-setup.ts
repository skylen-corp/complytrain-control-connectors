import { ComplyTrainClient, fingerprintSecret, type Logger, type OccurrenceWorkItem, type RecheckWorkItem } from '@complytrain/control-connector-core';
import { randomUUID } from 'node:crypto';
import { loadCatalogues } from '../../src/catalogue.ts';
import type { EnrolledCredentials } from '../../src/credentials.ts';
import type { WorkerEnvironment } from '../../src/environment.ts';
import { AccountResolver, parseStackScope } from '../../src/scope.ts';
import type { WorkerDeps } from '../../src/worker.ts';
import type { ReplayHandler } from './replay.ts';
import { FAST_RETRY, HOME_REGION, SCHEDULER_ROLE_ARN, SECRET_ARN, TRIGGER_URL, capturingLogger, replayedClients } from './setup.ts';

export const PRODUCER = 'aws-prod';
export const SIGNING_SECRET = 'c2lnbmluZy1zZWNyZXQtZm9yLXRoZS1hd3MtY29ubmVjdG9yLXRlc3Rz';
export const ENROLLMENT_TOKEN = 'ctet_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';

/** A routing catalogue for the tests: two ComplyTrain controls on Security Hub controls. */
export const TEST_CATALOGUES = loadCatalogues([{
    schemaVersion: 1,
    pack: { code: 'aws-security-controls', version: '0.9.0' },
    routes: [
        { implementationCode: 'AWS-CLOUDTRAIL-2', checks: [{ engine: 'security-hub', checkId: 'CloudTrail.2' }], targetKinds: ['aws'], scopeDimensions: ['aws_account'] },
        { implementationCode: 'AWS-IAM-4', checks: [{ engine: 'security-hub', checkId: 'IAM.4' }], targetKinds: ['aws'], scopeDimensions: [] }
    ]
}]);

export function workerEnv(overrides: Partial<WorkerEnvironment> = {}): WorkerEnvironment {
    return {
        region: HOME_REGION,
        apiUrl: 'https://acme.api.complytrain.net',
        producerCode: PRODUCER,
        triggerMode: 'poll',
        triggerUrl: null,
        stackScope: parseStackScope({}),
        secretId: SECRET_ARN,
        stateTable: 'ComplyTrainControlConnector-StateTable-EXAMPLE',
        scheduleGroup: 'ComplyTrainControlConnector-ScheduleGroup-EXAMPLE',
        schedulerRoleArn: SCHEDULER_ROLE_ARN,
        recheckWaitSeconds: 600,
        installedWith: 'cloudformation',
        readSecurityHub: true,
        assurance: null,
        ...overrides
    };
}

export function workerDeps(handler: ReplayHandler, complyTrainUrl: string, env: Partial<WorkerEnvironment> = {}): WorkerDeps & { logger: Logger & { lines: ReturnType<typeof capturingLogger>['lines'] } } {
    const clients = replayedClients(handler, FAST_RETRY);
    return {
        env: workerEnv(env),
        clients,
        complyTrain: new ComplyTrainClient({ baseUrl: complyTrainUrl, userAgent: 'complytrain-aws-connector/test', retry: FAST_RETRY }),
        catalogues: TEST_CATALOGUES,
        connectorVersion: '0.10.0',
        logger: capturingLogger(),
        resolver: new AccountResolver(clients.organizations)
    };
}

export function enrolled(overrides: Partial<EnrolledCredentials> = {}): string {
    const credentials: EnrolledCredentials = {
        producerCode: PRODUCER,
        secret: SIGNING_SECRET,
        secretFingerprint: fingerprintSecret(SIGNING_SECRET),
        triggerMode: 'poll',
        triggerUrl: null,
        enrolledAt: '2026-12-11T08:00:00.000Z',
        ...overrides
    };
    return JSON.stringify(credentials);
}

const base = {
    controlName: 'CloudTrail should have encryption at-rest enabled',
    objective: null,
    controlCode: 'CLOUD-AUDIT-LOG-ENCRYPTION',
    implementationName: 'Security Hub CSPM',
    scheduleType: 'daily',
    targetCode: 'aws-prod-account',
    targetName: 'Production account',
    targetKind: 'aws'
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
