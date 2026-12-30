/**
 * The functions' configuration, which the template (or the Terraform module)
 * passes as environment variables. Read once per cold start and checked, so a
 * broken install fails at its first run with a message that names the setting.
 */

import type { AssuranceSettings } from './assurance-engine.ts';
import { parseStackScope, type StackScope } from './scope.ts';
import type { TriggerMode } from './credentials.ts';
import { INSTALLERS, type Installer } from './installer.ts';

export class ConfigurationError extends Error {
    constructor(message: string) {
        super(message);
        this.name = 'ConfigurationError';
    }
}

type Env = Record<string, string | undefined>;

function required(env: Env, name: string): string {
    const value = env[name]?.trim();
    if (!value) throw new ConfigurationError(`The environment variable ${name} is not set`);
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

export interface WorkerEnvironment {
    region: string;
    apiUrl: string;
    producerCode: string;
    triggerMode: TriggerMode;
    /** The Function URL ComplyTrain posts triggers to; set in webhook mode only. */
    triggerUrl: string | null;
    stackScope: StackScope;
    secretId: string;
    stateTable: string;
    scheduleGroup: string;
    schedulerRoleArn: string;
    recheckWaitSeconds: number;
    /** The CloudFormation template or the Terraform module, so messages name the right setting. */
    installedWith: Installer;
    /** Whether the connector reads Security Hub (the SecurityHub setting `read`), or only Assurance (`off`). */
    readSecurityHub: boolean;
    /** The AWS Assurance environment and project, or null when the install names none. */
    assurance: (AssuranceSettings & { region: string }) | null;
}

export interface ReceiverEnvironment {
    region: string;
    secretId: string;
    stateTable: string;
    workerFunctionArn: string;
}

export function workerEnvironment(env: Env): WorkerEnvironment {
    const apiUrl = required(env, 'COMPLYTRAIN_API_URL');
    let origin: URL;
    try {
        origin = new URL(apiUrl);
    } catch {
        throw new ConfigurationError(`ApiUrl "${apiUrl}" is not a URL`);
    }
    if (origin.protocol !== 'https:' || origin.pathname !== '/' || origin.search || origin.hash || origin.username) {
        throw new ConfigurationError(`ApiUrl must be an https origin such as https://acme.api.complytrain.net, got "${apiUrl}"`);
    }
    const triggerMode = required(env, 'TRIGGER_MODE');
    if (triggerMode !== 'webhook' && triggerMode !== 'poll') throw new ConfigurationError(`TriggerMode must be webhook or poll, got "${triggerMode}"`);
    const triggerUrl = env['TRIGGER_URL']?.trim() || null;
    if (triggerMode === 'webhook' && (triggerUrl === null || !triggerUrl.startsWith('https://'))) {
        throw new ConfigurationError('TRIGGER_URL must be the connector\'s https Function URL in webhook mode');
    }
    const installedWith = required(env, 'INSTALLED_WITH');
    if (!(INSTALLERS as readonly string[]).includes(installedWith)) {
        throw new ConfigurationError(`INSTALLED_WITH must be ${INSTALLERS.join(' or ')}, got "${installedWith}"`);
    }
    let stackScope: StackScope;
    try {
        stackScope = parseStackScope({
            organizationalUnitIds: env['SCOPE_ORGANIZATIONAL_UNIT_IDS'],
            accountIds: env['SCOPE_ACCOUNT_IDS'],
            regions: env['SCOPE_REGIONS']
        });
    } catch (error) {
        throw new ConfigurationError((error as Error).message);
    }
    return {
        region: required(env, 'AWS_REGION'),
        apiUrl: origin.origin,
        producerCode: required(env, 'COMPLYTRAIN_PRODUCER_CODE'),
        triggerMode,
        triggerUrl: triggerMode === 'webhook' ? triggerUrl : null,
        stackScope,
        secretId: required(env, 'SECRET_ARN'),
        stateTable: required(env, 'STATE_TABLE'),
        scheduleGroup: required(env, 'SCHEDULE_GROUP'),
        schedulerRoleArn: required(env, 'SCHEDULER_ROLE_ARN'),
        recheckWaitSeconds: seconds(env, 'RECHECK_WAIT_SECONDS', 60, 3600),
        installedWith: installedWith as Installer,
        ...readSources(env)
    };
}

/** What the connector reads: Security Hub unless installed not to, AWS Assurance when named, and at least one. */
function readSources(env: Env): Pick<WorkerEnvironment, 'readSecurityHub' | 'assurance'> {
    const securityHub = required(env, 'SECURITY_HUB');
    if (securityHub !== 'read' && securityHub !== 'off') throw new ConfigurationError(`SECURITY_HUB must be read or off, got "${securityHub}"`);
    const assurance = assuranceSettings(env);
    if (securityHub === 'off' && assurance === null) {
        throw new ConfigurationError('SecurityHub is off and no AWS Assurance environment is named: the connector would read nothing. Set SecurityHub to read, or name the AssuranceEnvironmentArn and AssuranceProject');
    }
    return { readSecurityHub: securityHub === 'read', assurance };
}

/** `arn:<partition>:assurance:<region>:<account>:environment/<id>`. */
const ASSURANCE_ENVIRONMENT_ARN = /^arn:aws[a-z-]*:assurance:([a-z0-9-]+):\d{12}:environment\/[A-Za-z0-9-]+$/;

function assuranceSettings(env: Env): (AssuranceSettings & { region: string }) | null {
    const environmentArn = env['ASSURANCE_ENVIRONMENT_ARN']?.trim() || null;
    const project = env['ASSURANCE_PROJECT']?.trim() || null;
    if (environmentArn === null && project === null) return null;
    if (environmentArn === null || project === null) {
        throw new ConfigurationError('AssuranceEnvironmentArn and AssuranceProject are set together or not at all');
    }
    const region = ASSURANCE_ENVIRONMENT_ARN.exec(environmentArn)?.[1];
    if (!region) {
        throw new ConfigurationError(`AssuranceEnvironmentArn must be an AWS Assurance environment ARN such as arn:aws:assurance:eu-west-1:111122223333:environment/a1b2c3d4-5678-90ab-cdef-EXAMPLE11111, got "${environmentArn}"`);
    }
    return { environmentArn, project, region };
}

export function receiverEnvironment(env: Env): ReceiverEnvironment {
    return {
        region: required(env, 'AWS_REGION'),
        secretId: required(env, 'SECRET_ARN'),
        stateTable: required(env, 'STATE_TABLE'),
        workerFunctionArn: required(env, 'WORKER_FUNCTION_ARN')
    };
}

/** The account and partition a function runs in, from its own ARN. */
export function functionIdentity(functionArn: string): { partition: string; accountId: string; functionArn: string } {
    const parts = functionArn.split(':');
    const [arn, partition, service, , accountId, kind, name] = parts;
    if (arn !== 'arn' || service !== 'lambda' || kind !== 'function' || !partition || !accountId || !/^\d{12}$/.test(accountId) || !name) {
        throw new ConfigurationError(`Not a Lambda function ARN: ${functionArn}`);
    }
    // Without a version or alias qualifier, so a schedule invokes $LATEST as the stack deployed it.
    return { partition, accountId, functionArn: parts.slice(0, 7).join(':') };
}
