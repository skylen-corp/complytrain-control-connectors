import { strict as assert } from 'node:assert';
import { readFileSync } from 'node:fs';
import { describe, it } from 'node:test';
import { ConfigurationError, connectorEnvironment } from '../src/environment.ts';
import { FUNCTION_TIMEOUT_MS } from '../src/worker.ts';
import { MAX_DELAY_SECONDS, WorkQueue, encodeMessage } from '../src/wake-up.ts';
import { ReplayHandler } from './support/replay.ts';
import { messagePut, replayedClients } from './support/setup.ts';

/** The app settings as the template sets them. */
const APP_SETTINGS = {
    COMPLYTRAIN_API_URL: 'https://acme.api.complytrain.net',
    COMPLYTRAIN_PRODUCER_CODE: 'azure-prod',
    TRIGGER_MODE: 'poll',
    WEBSITE_HOSTNAME: 'ct-connector-abc123.azurewebsites.net',
    INSTALLED_WITH: 'bicep',
    POLICY_EVALUATION: 'enabled',
    SCOPE_MANAGEMENT_GROUP_ID: 'myManagementGroup',
    SCOPE_SUBSCRIPTION_IDS: '',
    COMPLYTRAIN_AZURE_TENANT_ID: '72f988bf-86f1-41af-91ab-2d7cd011db47',
    KEY_VAULT_URL: 'https://ctkv-abc123.vault.azure.net/',
    STORAGE_TABLE_ENDPOINT: 'https://ctconnectorabc123.table.core.windows.net/',
    STORAGE_QUEUE_ENDPOINT: 'https://ctconnectorabc123.queue.core.windows.net/',
    STATE_TABLE: 'connectorstate',
    WORK_QUEUE: 'connector-work',
    RECHECK_WAIT_SECONDS: '900'
};

describe('function configuration', () => {
    it('reads the app settings as the template sets them', () => {
        const env = connectorEnvironment(APP_SETTINGS);
        assert.deepEqual(env, {
            apiUrl: 'https://acme.api.complytrain.net',
            producerCode: 'azure-prod',
            triggerMode: 'poll',
            triggerUrl: null,
            tenantId: '72f988bf-86f1-41af-91ab-2d7cd011db47',
            installScope: { managementGroupId: 'myManagementGroup', subscriptionIds: [] },
            keyVaultUrl: 'https://ctkv-abc123.vault.azure.net/',
            tableEndpoint: 'https://ctconnectorabc123.table.core.windows.net/',
            stateTable: 'connectorstate',
            queueEndpoint: 'https://ctconnectorabc123.queue.core.windows.net/',
            workQueue: 'connector-work',
            recheckWaitSeconds: 900,
            policyEvaluation: true,
            installedWith: 'bicep'
        });
        assert.equal(connectorEnvironment({ ...APP_SETTINGS, INSTALLED_WITH: 'terraform', POLICY_EVALUATION: 'disabled' }).policyEvaluation, false);
    });

    it('builds the receiver\'s URL from the host name Azure gives the Function App in webhook mode', () => {
        const env = connectorEnvironment({ ...APP_SETTINGS, TRIGGER_MODE: 'webhook' });
        assert.equal(env.triggerUrl, 'https://ct-connector-abc123.azurewebsites.net/api/trigger');
        assert.throws(() => connectorEnvironment({ ...APP_SETTINGS, TRIGGER_MODE: 'webhook', WEBSITE_HOSTNAME: undefined }), /WEBSITE_HOSTNAME is not set/);
        assert.throws(() => connectorEnvironment({ ...APP_SETTINGS, TRIGGER_MODE: 'webhook', WEBSITE_HOSTNAME: 'evil.example/path' }), ConfigurationError);
    });

    it('refuses an API address that is not an https origin, and other broken values', () => {
        for (const apiUrl of ['http://acme.api.complytrain.net', 'https://acme.api.complytrain.net/v1', 'not a url']) {
            assert.throws(() => connectorEnvironment({ ...APP_SETTINGS, COMPLYTRAIN_API_URL: apiUrl }), ConfigurationError, apiUrl);
        }
        assert.throws(() => connectorEnvironment({ ...APP_SETTINGS, TRIGGER_MODE: 'push' }), /triggerMode must be webhook or poll, got "push"/);
        assert.throws(() => connectorEnvironment({ ...APP_SETTINGS, RECHECK_WAIT_SECONDS: '30' }), /RECHECK_WAIT_SECONDS must be a whole number of seconds from 60 to 3600, got "30"/);
        assert.throws(() => connectorEnvironment({ ...APP_SETTINGS, SCOPE_SUBSCRIPTION_IDS: 'prod' }), /Subscription id "prod" is not valid/);
        assert.throws(() => connectorEnvironment({ ...APP_SETTINGS, SCOPE_MANAGEMENT_GROUP_ID: '' }), ConfigurationError);
        assert.throws(() => connectorEnvironment({ ...APP_SETTINGS, COMPLYTRAIN_AZURE_TENANT_ID: 'contoso.onmicrosoft.com' }), /COMPLYTRAIN_AZURE_TENANT_ID must be a Microsoft Entra tenant id/);
        assert.throws(() => connectorEnvironment({ ...APP_SETTINGS, KEY_VAULT_URL: 'http://ctkv-abc123.vault.azure.net/' }), /KEY_VAULT_URL must be an https endpoint/);
        assert.throws(() => connectorEnvironment({ ...APP_SETTINGS, STATE_TABLE: 'connector-state' }), /STATE_TABLE must be an Azure Storage table name/);
        assert.throws(() => connectorEnvironment({ ...APP_SETTINGS, WORK_QUEUE: 'Connector_Work' }), /WORK_QUEUE must be an Azure Storage queue name/);
        assert.throws(() => connectorEnvironment({ ...APP_SETTINGS, POLICY_EVALUATION: 'yes' }), /POLICY_EVALUATION must be enabled or disabled, got "yes"/);
        assert.throws(() => connectorEnvironment({ ...APP_SETTINGS, INSTALLED_WITH: 'pulumi' }), /INSTALLED_WITH must be bicep or terraform, got "pulumi"/);
        assert.throws(() => connectorEnvironment({ ...APP_SETTINGS, COMPLYTRAIN_PRODUCER_CODE: ' ' }), /COMPLYTRAIN_PRODUCER_CODE is not set/);
    });

    it('stops an execution where the Functions host does', () => {
        const host = JSON.parse(readFileSync(new URL('../host.json', import.meta.url), 'utf8')) as { functionTimeout: string; extensions: { queues: { messageEncoding: string; batchSize: number } } };
        const [hours, minutes, secs] = host.functionTimeout.split(':').map(Number);
        assert.equal(((hours! * 60 + minutes!) * 60 + secs!) * 1000, FUNCTION_TIMEOUT_MS);
        // The worker writes Base64 messages and handles one at a time; the lease keeps runs apart.
        assert.equal(host.extensions.queues.messageEncoding, 'base64');
        assert.equal(host.extensions.queues.batchSize, 1);
    });
});

describe('wake-ups', () => {
    it('are Base64 JSON, as the Functions host decodes them', () => {
        assert.equal(Buffer.from(encodeMessage({ action: 'wake', reason: 'recheck' }), 'base64').toString(), '{"action":"wake","reason":"recheck"}');
    });

    it('stay invisible for at most the seven days Azure Storage allows, and expire a day after they come due', async () => {
        // Arrange
        const handler = new ReplayHandler().reply('PutMessage', messagePut(), messagePut());
        const queue = new WorkQueue(replayedClients(handler).workQueue);

        // Act
        await queue.enqueue({ action: 'wake', reason: 'recheck' }, new Date(Date.now() + 30 * 24 * 3_600_000));
        await queue.enqueue({ action: 'wake', reason: 'rerun' }, new Date(Date.now() - 60_000));

        // Assert
        const [far, past] = handler.calls('PutMessage').map(r => r.url.searchParams);
        assert.equal(far?.get('visibilitytimeout'), String(MAX_DELAY_SECONDS));
        assert.equal(far?.get('messagettl'), String(MAX_DELAY_SECONDS + 86_400));
        assert.equal(past?.get('visibilitytimeout'), '0');
        assert.equal(past?.get('messagettl'), '86400');
        assert.deepEqual(handler.unused(), {});
    });
});
