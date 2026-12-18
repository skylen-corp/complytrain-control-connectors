/**
 * The Function App's configuration, which the template (or the Terraform
 * module) passes as app settings. Read once per cold start and checked, so a
 * broken install fails at its first run with a message that names the
 * setting.
 */

import type { TriggerMode } from './credentials.ts';
import { INSTALLERS, type Installer } from './installer.ts';
import { parseInstallScope, type InstallScope } from './scope.ts';

export class ConfigurationError extends Error {
    constructor(message: string) {
        super(message);
        this.name = 'ConfigurationError';
    }
}

type Env = Record<string, string | undefined>;

const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
/** An Azure Storage table name. */
const TABLE_NAME = /^[A-Za-z][A-Za-z0-9]{2,62}$/;
/** An Azure Storage queue name. */
const QUEUE_NAME = /^[a-z0-9](?:[a-z0-9]|-(?=[a-z0-9])){2,62}$/;
/** The host name Azure gives the Function App, e.g. `ct-connector-abc.azurewebsites.net`. */
const HOST_NAME = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$/;

/** The route of the trigger receiver, under the Functions host's `/api` prefix. */
export const TRIGGER_ROUTE = 'trigger';

function required(env: Env, name: string): string {
    const value = env[name]?.trim();
    if (!value) throw new ConfigurationError(`The app setting ${name} is not set`);
    return value;
}

function seconds(env: Env, name: string, min: number, max: number): number {
    const raw = required(env, name);
    const value = Number(raw);
    if (!Number.isInteger(value) || value < min || value > max) {
        throw new ConfigurationError(`${name} must be a whole number of seconds from ${min} to ${max}, got "${raw}"`);
    }
    return value;
}

function httpsEndpoint(env: Env, name: string): string {
    const raw = required(env, name);
    let url: URL;
    try {
        url = new URL(raw);
    } catch {
        throw new ConfigurationError(`${name} "${raw}" is not a URL`);
    }
    if (url.protocol !== 'https:' || url.search || url.hash || url.username) throw new ConfigurationError(`${name} must be an https endpoint, got "${raw}"`);
    return url.href;
}

function matching(env: Env, name: string, pattern: RegExp, what: string): string {
    const value = required(env, name);
    if (!pattern.test(value)) throw new ConfigurationError(`${name} must be ${what}, got "${value}"`);
    return value;
}

export interface ConnectorEnvironment {
    apiUrl: string;
    producerCode: string;
    triggerMode: TriggerMode;
    /** The receiver's URL ComplyTrain posts triggers to; set in webhook mode only. */
    triggerUrl: string | null;
    /** The Microsoft Entra tenant the connector reads, sent at enrollment as the account id. */
    tenantId: string;
    installScope: InstallScope;
    keyVaultUrl: string;
    tableEndpoint: string;
    stateTable: string;
    queueEndpoint: string;
    workQueue: string;
    recheckWaitSeconds: number;
    /** Whether the install granted the identity the right to start Azure Policy evaluation scans. */
    policyEvaluation: boolean;
    /** The Bicep template or the Terraform module, so messages name the right setting. */
    installedWith: Installer;
}

export function connectorEnvironment(env: Env): ConnectorEnvironment {
    const apiUrl = required(env, 'COMPLYTRAIN_API_URL');
    let origin: URL;
    try {
        origin = new URL(apiUrl);
    } catch {
        throw new ConfigurationError(`apiUrl "${apiUrl}" is not a URL`);
    }
    if (origin.protocol !== 'https:' || origin.pathname !== '/' || origin.search || origin.hash || origin.username) {
        throw new ConfigurationError(`apiUrl must be an https origin such as https://acme.api.complytrain.net, got "${apiUrl}"`);
    }
    const triggerMode = required(env, 'TRIGGER_MODE');
    if (triggerMode !== 'webhook' && triggerMode !== 'poll') throw new ConfigurationError(`triggerMode must be webhook or poll, got "${triggerMode}"`);
    // Azure sets WEBSITE_HOSTNAME on every Function App. The template cannot know the host name of a
    // Flex Consumption app before it exists, so the receiver's URL is built from it here.
    const triggerUrl = triggerMode === 'webhook'
        ? `https://${matching(env, 'WEBSITE_HOSTNAME', HOST_NAME, 'the Function App\'s host name')}/api/${TRIGGER_ROUTE}`
        : null;
    const installedWith = required(env, 'INSTALLED_WITH');
    if (!(INSTALLERS as readonly string[]).includes(installedWith)) {
        throw new ConfigurationError(`INSTALLED_WITH must be ${INSTALLERS.join(' or ')}, got "${installedWith}"`);
    }
    const policyEvaluation = required(env, 'POLICY_EVALUATION');
    if (policyEvaluation !== 'enabled' && policyEvaluation !== 'disabled') {
        throw new ConfigurationError(`POLICY_EVALUATION must be enabled or disabled, got "${policyEvaluation}"`);
    }
    let installScope: InstallScope;
    try {
        installScope = parseInstallScope({
            managementGroupId: env['SCOPE_MANAGEMENT_GROUP_ID'],
            subscriptionIds: env['SCOPE_SUBSCRIPTION_IDS']
        });
    } catch (error) {
        throw new ConfigurationError((error as Error).message);
    }
    return {
        apiUrl: origin.origin,
        producerCode: required(env, 'COMPLYTRAIN_PRODUCER_CODE'),
        triggerMode,
        triggerUrl,
        tenantId: matching(env, 'COMPLYTRAIN_AZURE_TENANT_ID', GUID, 'a Microsoft Entra tenant id'),
        installScope,
        keyVaultUrl: httpsEndpoint(env, 'KEY_VAULT_URL'),
        tableEndpoint: httpsEndpoint(env, 'STORAGE_TABLE_ENDPOINT'),
        stateTable: matching(env, 'STATE_TABLE', TABLE_NAME, 'an Azure Storage table name'),
        queueEndpoint: httpsEndpoint(env, 'STORAGE_QUEUE_ENDPOINT'),
        workQueue: matching(env, 'WORK_QUEUE', QUEUE_NAME, 'an Azure Storage queue name'),
        recheckWaitSeconds: seconds(env, 'RECHECK_WAIT_SECONDS', 60, 3600),
        policyEvaluation: policyEvaluation === 'enabled',
        installedWith: installedWith as Installer
    };
}
