/**
 * The Function App's functions, registered with the Azure Functions Node.js
 * programming model (v4). One bundle, four functions:
 *
 * - `tick`: the timer, every minute in poll mode and every 15 minutes in
 *   webhook mode (the app setting TICK_SCHEDULE);
 * - `worker`: the work queue, fed by accepted triggers and by the worker's own
 *   wake-ups;
 * - `trigger`: the receiver ComplyTrain posts triggers to, in webhook mode;
 * - `enroll`: the install's enrollment step.
 *
 * Everything built from the configuration is built once per cold start.
 */

import { app, type HttpRequest, type HttpResponseInit, type InvocationContext, type Timer } from '@azure/functions';
import { ManagedIdentityCredential } from '@azure/identity';
import { ComplyTrainClient, jsonLogger } from '@complytrain/control-connector-core';
import { AzureClients } from './azure-clients.ts';
import { loadCatalogue } from './catalogue.ts';
import { CredentialStore } from './credentials.ts';
import { ConfigurationError, TRIGGER_ROUTE, connectorEnvironment } from './environment.ts';
import { answerEnrollRequest } from './install-enrollment.ts';
import { MAX_BODY_BYTES, TriggerReceiver } from './receiver.ts';
import { SubscriptionResolver } from './scope.ts';
import { ConnectorState } from './state.ts';
import { CONNECTOR_VERSION, USER_AGENT } from './version.ts';
import { WorkQueue } from './wake-up.ts';
import { invocation, parseWorkerAction, runWorker, type WorkerDeps, type WorkerResult } from './worker.ts';

export const ENROLL_ROUTE = 'enroll';

let workerDeps: WorkerDeps | null = null;
let triggerReceiver: TriggerReceiver | null = null;

function deps(): WorkerDeps {
    if (workerDeps === null) {
        const env = connectorEnvironment(process.env);
        const clients = new AzureClients({
            // The Function App's system-assigned identity, the one the install granted its roles to.
            credential: new ManagedIdentityCredential(),
            keyVaultUrl: env.keyVaultUrl,
            tableEndpoint: env.tableEndpoint,
            stateTable: env.stateTable,
            queueEndpoint: env.queueEndpoint,
            workQueue: env.workQueue,
            userAgent: USER_AGENT
        });
        workerDeps = {
            env,
            clients,
            complyTrain: new ComplyTrainClient({ baseUrl: env.apiUrl, userAgent: USER_AGENT }),
            catalogue: loadCatalogue(),
            connectorVersion: CONNECTOR_VERSION,
            logger: jsonLogger,
            resolver: new SubscriptionResolver(clients.resourceGraph, env.installScope.managementGroupId)
        };
    }
    return workerDeps;
}

function json(status: number, body: Record<string, unknown>): HttpResponseInit {
    return { status, jsonBody: body };
}

export async function tick(_timer: Timer, context: InvocationContext): Promise<WorkerResult> {
    return runWorker('tick', invocation(context.invocationId), deps());
}

export async function worker(message: unknown, context: InvocationContext): Promise<WorkerResult> {
    return runWorker(parseWorkerAction(message), invocation(context.invocationId), deps());
}

export async function trigger(request: HttpRequest, _context: InvocationContext): Promise<HttpResponseInit> {
    // Refused before the body is read, so a large body costs nothing.
    if (Number(request.headers.get('content-length') ?? '0') > MAX_BODY_BYTES) return json(413, { error: 'BODY_TOO_LARGE' });
    try {
        if (triggerReceiver === null) {
            const { clients, logger } = deps();
            triggerReceiver = new TriggerReceiver({
                store: new CredentialStore(clients.secrets),
                state: new ConnectorState(clients.state),
                queue: new WorkQueue(clients.workQueue),
                logger
            });
        }
        const answer = await triggerReceiver.handle({
            method: request.method,
            headers: Object.fromEntries(request.headers.entries()),
            body: await request.text(),
            sourceIp: request.headers.get('x-forwarded-for')?.split(',')[0]?.trim() ?? null
        });
        return json(answer.status, answer.jsonBody);
    } catch (error) {
        jsonLogger.error('The trigger receiver failed', { error: (error as Error).message });
        return json(500, { error: 'INTERNAL' });
    }
}

export async function enroll(request: HttpRequest, context: InvocationContext): Promise<HttpResponseInit> {
    let workerDependencies: WorkerDeps;
    try {
        workerDependencies = deps();
    } catch (error) {
        // A broken configuration does not heal by waiting: the deployment fails with it at once.
        const reason = error instanceof ConfigurationError ? `The connector's configuration is not valid: ${error.message}` : (error as Error).message;
        jsonLogger.error('The connector\'s configuration is not valid', { error: reason });
        return json(422, { status: 'failed', reason });
    }
    const answer = await answerEnrollRequest(request.method, invocation(context.invocationId), workerDependencies);
    return json(answer.status, answer.jsonBody);
}

app.timer('tick', { schedule: '%TICK_SCHEDULE%', handler: tick });
app.storageQueue('worker', { queueName: '%WORK_QUEUE%', connection: 'AzureWebJobsStorage', handler: worker });
app.http('trigger', { methods: ['POST'], authLevel: 'anonymous', route: TRIGGER_ROUTE, handler: trigger });
app.http('enroll', { methods: ['POST'], authLevel: 'anonymous', route: ENROLL_ROUTE, handler: enroll });
