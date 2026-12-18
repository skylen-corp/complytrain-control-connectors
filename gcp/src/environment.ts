/**
 * The job's and the service's configuration, which the Terraform module passes
 * as environment variables. Read once at start and checked, so a broken
 * install fails at its first run with a message that names the setting.
 */

import { parseActivation, type SccActivation } from './activation.ts';
import type { TriggerMode } from './credentials.ts';
import { parseInstallScope, type InstallScope } from './scope.ts';

export class ConfigurationError extends Error {
    constructor(message: string) {
        super(message);
        this.name = 'ConfigurationError';
    }
}

type Env = Record<string, string | undefined>;

const SECRET_NAME = /^projects\/[^/]+\/secrets\/[A-Za-z0-9_-]{1,255}$/;
const DATABASE_NAME = /^projects\/[^/]+\/databases\/[a-z][a-z0-9-]{2,62}$/;
const JOB_NAME = /^projects\/[^/]+\/locations\/[a-z0-9-]+\/jobs\/[a-z][a-z0-9-]{0,62}$/;
/** Security Command Center's findings locations: global, or a data residency location. */
const LOCATION = /^[a-z][a-z0-9-]{1,30}$/;

function required(env: Env, name: string): string {
    const value = env[name]?.trim();
    if (!value) throw new ConfigurationError(`The environment variable ${name} is not set`);
    return value;
}

function matching(env: Env, name: string, pattern: RegExp, what: string): string {
    const value = required(env, name);
    if (!pattern.test(value)) throw new ConfigurationError(`${name} must be ${what}, got "${value}"`);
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
    apiUrl: string;
    producerCode: string;
    triggerMode: TriggerMode;
    /** The receiver's URL ComplyTrain posts triggers to; set in webhook mode only. */
    triggerUrl: string | null;
    installScope: InstallScope;
    /** How Security Command Center is activated where the install reads, as the module derives or the customer declares it. */
    activation: SccActivation;
    /** The project the connector runs in. */
    hostProjectId: string;
    /** The account sent at enrollment: the organisation id, or the host project id when no organisation is given. */
    accountId: string;
    /** `projects/<project>/secrets/<id>`. */
    secretName: string;
    /** `projects/<project>/databases/<id>`. */
    database: string;
    /** `projects/<project>/locations/<region>/jobs/<name>`: the worker's own job, run again for work left over. */
    workerJob: string;
    /** The job's task timeout: a run plans its work within it. */
    taskTimeoutSeconds: number;
    /** Security Command Center's findings location. */
    findingsLocation: string;
    /** The module's hash of the apply's enrollment inputs, echoed in the install record. */
    installKey: string;
}

export interface ReceiverEnvironment {
    secretName: string;
    database: string;
    workerJob: string;
    port: number;
}

export function workerEnvironment(env: Env): WorkerEnvironment {
    const apiUrl = required(env, 'COMPLYTRAIN_API_URL');
    let origin: URL;
    try {
        origin = new URL(apiUrl);
    } catch {
        throw new ConfigurationError(`api_url "${apiUrl}" is not a URL`);
    }
    if (origin.protocol !== 'https:' || origin.pathname !== '/' || origin.search || origin.hash || origin.username) {
        throw new ConfigurationError(`api_url must be an https origin such as https://acme.api.complytrain.net, got "${apiUrl}"`);
    }
    const triggerMode = required(env, 'TRIGGER_MODE');
    if (triggerMode !== 'webhook' && triggerMode !== 'poll') throw new ConfigurationError(`trigger_mode must be webhook or poll, got "${triggerMode}"`);
    const triggerUrl = env['TRIGGER_URL']?.trim() || null;
    if (triggerMode === 'webhook' && (triggerUrl === null || !triggerUrl.startsWith('https://'))) {
        throw new ConfigurationError('TRIGGER_URL must be the receiver service\'s https URL in webhook mode');
    }
    let installScope: InstallScope;
    let activation: SccActivation;
    try {
        installScope = parseInstallScope({
            organizationId: env['SCOPE_ORGANIZATION_ID'],
            folderIds: env['SCOPE_FOLDER_IDS'],
            projectIds: env['SCOPE_PROJECT_IDS']
        });
        activation = parseActivation(installScope, { level: env['SCC_ACTIVATION'], parentHasStandardLegacy: env['PARENT_HAS_STANDARD_LEGACY'] });
    } catch (error) {
        throw new ConfigurationError((error as Error).message);
    }
    const hostProjectId = required(env, 'HOST_PROJECT_ID');
    return {
        apiUrl: origin.origin,
        producerCode: required(env, 'COMPLYTRAIN_PRODUCER_CODE'),
        triggerMode,
        triggerUrl: triggerMode === 'webhook' ? triggerUrl : null,
        installScope,
        activation,
        hostProjectId,
        accountId: installScope.organizationId ?? hostProjectId,
        secretName: matching(env, 'SECRET_NAME', SECRET_NAME, 'a secret name, projects/<project>/secrets/<id>'),
        database: matching(env, 'FIRESTORE_DATABASE', DATABASE_NAME, 'a Firestore database name, projects/<project>/databases/<id>'),
        workerJob: matching(env, 'WORKER_JOB', JOB_NAME, 'a Cloud Run job name, projects/<project>/locations/<region>/jobs/<name>'),
        taskTimeoutSeconds: seconds(env, 'TASK_TIMEOUT_SECONDS', 120, 3600),
        findingsLocation: matching(env, 'FINDINGS_LOCATION', LOCATION, 'a Security Command Center location such as global or eu'),
        installKey: required(env, 'INSTALL_KEY')
    };
}

export function receiverEnvironment(env: Env): ReceiverEnvironment {
    const port = Number(required(env, 'PORT'));
    if (!Number.isInteger(port) || port < 1 || port > 65535) throw new ConfigurationError(`PORT must be a TCP port, got "${env['PORT']}"`);
    return {
        secretName: matching(env, 'SECRET_NAME', SECRET_NAME, 'a secret name, projects/<project>/secrets/<id>'),
        database: matching(env, 'FIRESTORE_DATABASE', DATABASE_NAME, 'a Firestore database name, projects/<project>/databases/<id>'),
        workerJob: matching(env, 'WORKER_JOB', JOB_NAME, 'a Cloud Run job name, projects/<project>/locations/<region>/jobs/<name>'),
        port
    };
}
