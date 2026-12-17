/**
 * The container's entry point. One image, run three ways:
 *
 *   node connector.mjs worker <tick|trigger|rerun|enroll>   an execution of the worker job
 *   node connector.mjs receiver                             the trigger receiver service (webhook mode)
 *   node connector.mjs check                                load every client and the catalogue, then exit
 *
 * `check` is the image build's smoke test: it proves the bundle loads, which
 * the client libraries' lazily required protocol files would otherwise show
 * only at the first real run.
 *
 * A worker execution exits 0 when it did its work, found another run holding
 * the lease, or recorded why it is not enrolled; it exits 1 only when it
 * failed, so Cloud Run reports the execution as failed.
 */

import { randomUUID } from 'node:crypto';
import { pathToFileURL } from 'node:url';
import { ComplyTrainClient } from '@complytrain/control-connector-core';
import { OAuth2Client } from 'google-auth-library';
import { loadCatalogue } from './catalogue.ts';
import { CredentialStore } from './credentials.ts';
import { receiverEnvironment, workerEnvironment } from './environment.ts';
import { GoogleClients } from './google-clients.ts';
import { runInstallStep } from './install-enrollment.ts';
import { cloudLoggingLogger } from './logger.ts';
import { TriggerReceiver, serveReceiver } from './receiver.ts';
import { ConnectorState } from './state.ts';
import { CONNECTOR_VERSION, USER_AGENT } from './version.ts';
import { parseWorkerAction, runWorker, type RunContext, type WorkerDeps } from './worker.ts';

type Env = Record<string, string | undefined>;

const USAGE = 'Usage: connector.mjs worker <tick|trigger|rerun|enroll> | receiver | check';

/** This execution's identity and end, from what Cloud Run sets in a job's tasks. */
export function runContext(env: Env, taskTimeoutSeconds: number, startedAt = Date.now()): RunContext {
    const execution = env['CLOUD_RUN_EXECUTION']?.trim();
    const attempt = env['CLOUD_RUN_TASK_ATTEMPT']?.trim() ?? '0';
    return {
        holder: execution ? `${execution}/${attempt}` : `local-${randomUUID()}`,
        endsAt: startedAt + taskTimeoutSeconds * 1000
    };
}

export function buildWorkerDeps(env: Env): WorkerDeps {
    const workerEnv = workerEnvironment(env);
    return {
        env: workerEnv,
        clients: new GoogleClients({ findingsLocation: workerEnv.findingsLocation }),
        complyTrain: new ComplyTrainClient({ baseUrl: workerEnv.apiUrl, userAgent: USER_AGENT }),
        catalogue: loadCatalogue(),
        connectorVersion: CONNECTOR_VERSION,
        logger: cloudLoggingLogger
    };
}

export async function worker(action: string | undefined, env: Env): Promise<number> {
    const log = cloudLoggingLogger;
    try {
        const workerAction = action === 'enroll' ? 'enroll' : parseWorkerAction(action);
        const deps = buildWorkerDeps(env);
        const context = runContext(env, deps.env.taskTimeoutSeconds);
        if (workerAction === 'enroll') {
            await runInstallStep(context, deps);
            return 0;
        }
        const result = await runWorker(workerAction, context, deps);
        if (result.status === 'done') log.info('The run finished', { passes: result.passes, items: result.outcomes.length });
        return 0;
    } catch (error) {
        log.error('The worker failed', { error: (error as Error).message, name: (error as Error).name });
        return 1;
    }
}

export async function receiver(env: Env): Promise<void> {
    const receiverEnv = receiverEnvironment(env);
    const clients = new GoogleClients();
    const triggerReceiver = new TriggerReceiver({
        store: new CredentialStore(clients.secretManager, receiverEnv.secretName, clients.callOptions),
        state: new ConnectorState(clients.firestore, receiverEnv.database, clients.callOptions),
        clients,
        workerJob: receiverEnv.workerJob,
        logger: cloudLoggingLogger
    });
    const server = await serveReceiver(triggerReceiver, receiverEnv.port, cloudLoggingLogger);
    // Cloud Run sends SIGTERM before it stops an instance: finish the requests in flight.
    process.once('SIGTERM', () => server.close());
    cloudLoggingLogger.info('The trigger receiver is listening', { port: receiverEnv.port });
}

/**
 * Builds what both commands use, without calling anything. The clients get an
 * auth client without credentials: the default one starts looking for the
 * metadata server, which a build machine does not have.
 */
export function check(): number {
    const catalogue = loadCatalogue();
    const clients = new GoogleClients({ authClient: new OAuth2Client() });
    console.log(JSON.stringify({
        version: CONNECTOR_VERSION,
        routes: catalogue.routes.length,
        clients: [clients.securityCenter, clients.secretManager, clients.firestore, clients.jobs].map(c => c.constructor.name)
    }));
    return 0;
}

export async function main(argv: string[], env: Env): Promise<number | null> {
    const [command, action] = argv;
    if (command === 'worker' && action !== undefined) return worker(action, env);
    if (command === 'check') return check();
    if (command === 'receiver') {
        await receiver(env);
        // The server keeps the process alive.
        return null;
    }
    console.error(USAGE);
    return 2;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
    main(process.argv.slice(2), process.env).then(
        code => {
            if (code !== null) process.exitCode = code;
        },
        error => {
            cloudLoggingLogger.error('The connector could not start', { error: (error as Error).message });
            process.exitCode = 1;
        }
    );
}
