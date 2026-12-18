import { strict as assert } from 'node:assert';
import { readFileSync } from 'node:fs';
import { describe, it } from 'node:test';
import { ConfigurationError, receiverEnvironment, workerEnvironment } from '../src/environment.ts';
import { securityCenterEndpoint } from '../src/google-clients.ts';
import { main, runContext } from '../src/index.ts';
import { DATABASE, HOST_PROJECT, SECRET_NAME, TRIGGER_URL, WORKER_JOB } from './support/setup.ts';

/** The environment the Terraform module gives the worker job. */
const JOB_ENV = {
    COMPLYTRAIN_API_URL: 'https://acme.api.complytrain.net',
    COMPLYTRAIN_PRODUCER_CODE: 'gcp-prod',
    TRIGGER_MODE: 'poll',
    TRIGGER_URL: '',
    SCOPE_ORGANIZATION_ID: '595779152576',
    SCOPE_FOLDER_IDS: '',
    SCOPE_PROJECT_IDS: '',
    SCC_ACTIVATION: 'organization',
    PARENT_HAS_STANDARD_LEGACY: 'false',
    HOST_PROJECT_ID: HOST_PROJECT,
    SECRET_NAME,
    FIRESTORE_DATABASE: DATABASE,
    WORKER_JOB,
    TASK_TIMEOUT_SECONDS: '900',
    FINDINGS_LOCATION: 'global',
    INSTALL_KEY: '3f2a9c1d7e5b4a60'
};

describe('configuration', () => {
    it('reads the worker job\'s environment', () => {
        // Act
        const env = workerEnvironment(JOB_ENV);

        // Assert
        assert.equal(env.apiUrl, 'https://acme.api.complytrain.net');
        assert.equal(env.triggerMode, 'poll');
        assert.equal(env.triggerUrl, null);
        assert.deepEqual(env.installScope, { organizationId: '595779152576', folderIds: [], projectIds: [] });
        assert.deepEqual(env.activation, { level: 'organization', parentHasStandardLegacy: false });
        assert.equal(env.accountId, '595779152576');
        assert.equal(env.taskTimeoutSeconds, 900);
    });

    it('enrolls the host project when the install names no organisation', () => {
        // Act
        const env = workerEnvironment({ ...JOB_ENV, SCOPE_ORGANIZATION_ID: '', SCOPE_PROJECT_IDS: 'acme-prod' });

        // Assert
        assert.equal(env.accountId, HOST_PROJECT);
    });

    it('reads a project-level activation of listed projects, and whether their organisation has Standard-legacy', () => {
        // Act
        const env = workerEnvironment({ ...JOB_ENV, SCOPE_ORGANIZATION_ID: '', SCOPE_PROJECT_IDS: 'acme-prod', SCC_ACTIVATION: 'project', PARENT_HAS_STANDARD_LEGACY: 'true' });

        // Assert
        assert.deepEqual(env.activation, { level: 'project', parentHasStandardLegacy: true });
    });

    it('refuses an activation the install\'s scope contradicts', () => {
        // Act / Assert
        assert.throws(() => workerEnvironment({ ...JOB_ENV, SCC_ACTIVATION: 'project' }),
            /scc_activation is project, but the install names an organisation or folders, which only an organization-level activation covers/);
        assert.throws(() => workerEnvironment({ ...JOB_ENV, SCOPE_ORGANIZATION_ID: '', SCOPE_FOLDER_IDS: '111', SCC_ACTIVATION: 'project' }), /scc_activation is project/);
        assert.throws(() => workerEnvironment({ ...JOB_ENV, PARENT_HAS_STANDARD_LEGACY: 'true' }),
            /parent_has_standard_legacy applies only to a project-level activation/);
        assert.throws(() => workerEnvironment({ ...JOB_ENV, SCC_ACTIVATION: '' }), /scc_activation must be organization or project, got ""/);
        assert.throws(() => workerEnvironment({ ...JOB_ENV, PARENT_HAS_STANDARD_LEGACY: 'yes' }), /parent_has_standard_legacy must be true or false, got "yes"/);
    });

    it('keeps the receiver\'s URL in webhook mode, and needs it there', () => {
        // Act / Assert
        assert.equal(workerEnvironment({ ...JOB_ENV, TRIGGER_MODE: 'webhook', TRIGGER_URL }).triggerUrl, TRIGGER_URL);
        assert.throws(() => workerEnvironment({ ...JOB_ENV, TRIGGER_MODE: 'webhook' }), /TRIGGER_URL must be the receiver service's https URL in webhook mode/);
    });

    it('names the setting that is wrong', () => {
        // Act / Assert
        assert.throws(() => workerEnvironment({ ...JOB_ENV, COMPLYTRAIN_API_URL: 'http://acme.api.complytrain.net' }), /api_url must be an https origin/);
        assert.throws(() => workerEnvironment({ ...JOB_ENV, COMPLYTRAIN_API_URL: 'https://acme.api.complytrain.net/v1' }), /api_url must be an https origin/);
        assert.throws(() => workerEnvironment({ ...JOB_ENV, COMPLYTRAIN_API_URL: 'acme' }), /api_url "acme" is not a URL/);
        assert.throws(() => workerEnvironment({ ...JOB_ENV, TRIGGER_MODE: 'push' }), /trigger_mode must be webhook or poll, got "push"/);
        assert.throws(() => workerEnvironment({ ...JOB_ENV, SCOPE_ORGANIZATION_ID: '' }), /The install reads nothing/);
        assert.throws(() => workerEnvironment({ ...JOB_ENV, SECRET_NAME: 'complytrain-connector' }), /SECRET_NAME must be a secret name/);
        assert.throws(() => workerEnvironment({ ...JOB_ENV, FIRESTORE_DATABASE: '(default)' }), /FIRESTORE_DATABASE must be a Firestore database name/);
        assert.throws(() => workerEnvironment({ ...JOB_ENV, WORKER_JOB: 'complytrain-worker' }), /WORKER_JOB must be a Cloud Run job name/);
        assert.throws(() => workerEnvironment({ ...JOB_ENV, TASK_TIMEOUT_SECONDS: '30' }), /TASK_TIMEOUT_SECONDS must be a whole number of seconds from 120 to 3600/);
        assert.throws(() => workerEnvironment({ ...JOB_ENV, FINDINGS_LOCATION: 'EU' }), /FINDINGS_LOCATION must be a Security Command Center location/);
        assert.throws(() => workerEnvironment({ ...JOB_ENV, INSTALL_KEY: undefined }), new ConfigurationError('The environment variable INSTALL_KEY is not set'));
    });

    it('reads the receiver service\'s environment', () => {
        // Act
        const env = receiverEnvironment({ SECRET_NAME, FIRESTORE_DATABASE: DATABASE, WORKER_JOB, PORT: '8080' });

        // Assert
        assert.deepEqual(env, { secretName: SECRET_NAME, database: DATABASE, workerJob: WORKER_JOB, port: 8080 });
        assert.throws(() => receiverEnvironment({ SECRET_NAME, FIRESTORE_DATABASE: DATABASE, WORKER_JOB, PORT: '0' }), /PORT must be a TCP port/);
    });
});

/** The environment variable names a Terraform file sets on its container. */
function terraformEnv(file: string): string[] {
    const text = readFileSync(new URL(`../terraform/${file}`, import.meta.url), 'utf8');
    return [...text.matchAll(/env \{\s+name\s+= "([A-Z_]+)"/g)].map(m => m[1] as string).sort();
}

describe('Terraform module', () => {
    it('gives the worker job the environment the worker reads', () => {
        // Act / Assert
        assert.deepEqual(terraformEnv('worker.tf'), Object.keys(JOB_ENV).sort());
    });

    it('gives the receiver service the environment the receiver reads, besides the PORT Cloud Run sets', () => {
        // Act / Assert
        assert.deepEqual(terraformEnv('receiver.tf'), ['FIRESTORE_DATABASE', 'SECRET_NAME', 'WORKER_JOB']);
    });
});

describe('Security Command Center endpoint', () => {
    it('reads findings under data residency from the location\'s regional endpoint', () => {
        // Act / Assert
        assert.equal(securityCenterEndpoint('global'), 'securitycenter.googleapis.com');
        assert.equal(securityCenterEndpoint('eu'), 'securitycenter.eu.rep.googleapis.com');
        assert.equal(securityCenterEndpoint('me-central2'), 'securitycenter.me-central2.rep.googleapis.com');
    });
});

describe('entry point', () => {
    it('takes the run\'s identity and end from Cloud Run\'s task environment', () => {
        // Act
        const context = runContext({ CLOUD_RUN_EXECUTION: 'complytrain-worker-1a2b3c-x7k2p', CLOUD_RUN_TASK_ATTEMPT: '1' }, 900, 1_000_000);

        // Assert
        assert.deepEqual(context, { holder: 'complytrain-worker-1a2b3c-x7k2p/1', endsAt: 1_900_000 });
        assert.match(runContext({}, 900).holder, /^local-[0-9a-f-]{36}$/);
    });

    it('exits 1 on a configuration it cannot run with, and 2 on an unknown command', async () => {
        // Act / Assert
        assert.equal(await main(['worker', 'tick'], { ...JOB_ENV, TRIGGER_MODE: 'push' }), 1);
        assert.equal(await main(['deploy'], {}), 2);
        assert.equal(await main(['worker'], {}), 2);
    });

    it('exits 1 on a worker action it does not know, before building anything', async () => {
        // Act / Assert
        assert.equal(await main(['worker', 'sweep'], JOB_ENV), 1);
    });

    it('builds every client and the shipped catalogue in its check, without calling anything', async () => {
        // Act / Assert
        assert.equal(await main(['check'], {}), 0);
    });
});
