import { ComplyTrainClient, fingerprintSecret, type Logger, type OccurrenceWorkItem, type RecheckWorkItem } from '@complytrain/control-connector-core';
import { randomUUID } from 'node:crypto';
import { loadCatalogue } from '../../src/catalogue.ts';
import { tokenHash, type EnrolledCredentials } from '../../src/credentials.ts';
import type { ConnectorEnvironment } from '../../src/environment.ts';
import { SubscriptionResolver, parseInstallScope } from '../../src/scope.ts';
import type { WorkerDeps } from '../../src/worker.ts';
import { EXAMPLE_VAULT_URL, type ReplayHandler } from './replay.ts';
import {
    ASSESSMENT_KEY, FAST_RETRY, INSTALL_GROUP, POLICY_DEFINITION, QUEUE_ENDPOINT, STATE_TABLE, TABLE_ENDPOINT, WORK_QUEUE,
    capturingLogger, replayedClients
} from './setup.ts';

export const PRODUCER = 'azure-prod';
export const TENANT_ID = '72f988bf-86f1-41af-91ab-2d7cd011db47';
export const SIGNING_SECRET = 'c2lnbmluZy1zZWNyZXQtZm9yLXRoZS1henVyZS1jb25uZWN0b3ItdGVzdHM';
export const ENROLLMENT_TOKEN = 'ctet_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';
export const TRIGGER_URL = 'https://ct-connector-abc123.azurewebsites.net/api/trigger';

/** A routing catalogue for the tests: one control on a Defender for Cloud recommendation alone, one with its policy too. */
export const TEST_CATALOGUE = loadCatalogue({
    schemaVersion: 1,
    pack: { code: 'azure-security-controls', version: '1.0.0' },
    routes: [
        {
            implementationCode: `AZ-${ASSESSMENT_KEY}`, checks: [{ engine: 'defender-for-cloud', checkId: ASSESSMENT_KEY }],
            targetKinds: ['azure'], scopeDimensions: [], optionalDimensions: ['azure_management_group', 'azure_subscription']
        },
        {
            implementationCode: 'AZ-POLICY-BACKED', checks: [{ engine: 'defender-for-cloud', checkId: ASSESSMENT_KEY }, { engine: 'azure-policy', checkId: POLICY_DEFINITION }],
            targetKinds: ['azure'], scopeDimensions: [], optionalDimensions: ['azure_management_group', 'azure_subscription']
        }
    ]
});

export function connectorEnv(overrides: Partial<ConnectorEnvironment> = {}): ConnectorEnvironment {
    return {
        apiUrl: 'https://acme.api.complytrain.net',
        producerCode: PRODUCER,
        triggerMode: 'poll',
        triggerUrl: null,
        tenantId: TENANT_ID,
        installScope: parseInstallScope({ managementGroupId: INSTALL_GROUP }),
        keyVaultUrl: EXAMPLE_VAULT_URL,
        tableEndpoint: TABLE_ENDPOINT,
        stateTable: STATE_TABLE,
        queueEndpoint: QUEUE_ENDPOINT,
        workQueue: WORK_QUEUE,
        recheckWaitSeconds: 900,
        policyEvaluation: true,
        installedWith: 'bicep',
        ...overrides
    };
}

export function workerDeps(handler: ReplayHandler, complyTrainUrl: string, env: Partial<ConnectorEnvironment> = {}): WorkerDeps & { logger: Logger & { lines: ReturnType<typeof capturingLogger>['lines'] } } {
    const clients = replayedClients(handler, FAST_RETRY);
    const environment = connectorEnv(env);
    return {
        env: environment,
        clients,
        complyTrain: new ComplyTrainClient({ baseUrl: complyTrainUrl, userAgent: 'complytrain-azure-connector/test', retry: FAST_RETRY }),
        catalogue: TEST_CATALOGUE,
        connectorVersion: '1.0.0',
        logger: capturingLogger(),
        resolver: new SubscriptionResolver(clients.resourceGraph, environment.installScope.managementGroupId)
    };
}

/** The connector-credentials secret after enrolling with `token`. */
export function enrolled(overrides: Partial<EnrolledCredentials> = {}, token = ENROLLMENT_TOKEN): string {
    const credentials: EnrolledCredentials = {
        producerCode: PRODUCER,
        secret: SIGNING_SECRET,
        secretFingerprint: fingerprintSecret(SIGNING_SECRET),
        triggerMode: 'poll',
        triggerUrl: null,
        enrolledAt: '2026-12-17T08:00:00.000Z',
        tokenSha256: tokenHash(token),
        ...overrides
    };
    return JSON.stringify(credentials);
}

const base = {
    controlName: 'Install endpoint protection solution on virtual machine scale sets',
    objective: null,
    controlCode: 'CLOUD-ENDPOINT-PROTECTION',
    implementationName: 'Defender for Cloud',
    scheduleType: 'daily',
    targetCode: 'azure-production',
    targetName: 'Production subscriptions',
    targetKind: 'azure'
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
