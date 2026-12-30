/**
 * The Lambda entry points. One bundle, two functions:
 *
 * - `worker`: scheduled ticks, accepted triggers, wake-ups and the install's
 *   enrollment step (the stack's custom resource, or the Terraform module's
 *   invocation);
 * - `receiver`: the Function URL in webhook mode.
 *
 * Everything built from the environment is built once per cold start.
 */

import { ComplyTrainClient, jsonLogger } from '@complytrain/control-connector-core';
import { AwsClients } from './aws-clients.ts';
import { loadCatalogues } from './catalogue.ts';
import { CredentialStore } from './credentials.ts';
import { failCustomResource, handleCustomResource, isCustomResourceEvent } from './custom-resource.ts';
import { receiverEnvironment, workerEnvironment } from './environment.ts';
import { TriggerReceiver, type FunctionUrlEvent, type FunctionUrlResult } from './receiver.ts';
import { AccountResolver } from './scope.ts';
import { ConnectorState } from './state.ts';
import { handleEnrollInvocation, isEnrollInvocation, type EnrollmentAnswer } from './terraform-enrollment.ts';
import { CONNECTOR_VERSION, USER_AGENT } from './version.ts';
import { parseWorkerAction, runWorker, type LambdaContext, type WorkerDeps, type WorkerResult } from './worker.ts';

let workerDeps: WorkerDeps | null = null;
let triggerReceiver: TriggerReceiver | null = null;

function buildWorkerDeps(): WorkerDeps {
    const env = workerEnvironment(process.env);
    const clients = new AwsClients({ region: env.region });
    return {
        env,
        clients,
        complyTrain: new ComplyTrainClient({ baseUrl: env.apiUrl, userAgent: USER_AGENT }),
        catalogues: loadCatalogues(),
        connectorVersion: CONNECTOR_VERSION,
        logger: jsonLogger,
        resolver: new AccountResolver(clients.organizations)
    };
}

export async function worker(event: unknown, context: LambdaContext): Promise<WorkerResult | EnrollmentAnswer | void> {
    if (isCustomResourceEvent(event)) {
        try {
            workerDeps ??= buildWorkerDeps();
        } catch (error) {
            jsonLogger.error('The connector\'s configuration is not valid', { error: (error as Error).message });
            return failCustomResource(event, context, (error as Error).message);
        }
        return handleCustomResource(event, context, workerDeps);
    }
    workerDeps ??= buildWorkerDeps();
    if (isEnrollInvocation(event)) return handleEnrollInvocation(context, workerDeps);
    return runWorker(parseWorkerAction(event), context, workerDeps);
}

export async function receiver(event: FunctionUrlEvent): Promise<FunctionUrlResult> {
    if (triggerReceiver === null) {
        const env = receiverEnvironment(process.env);
        const clients = new AwsClients({ region: env.region });
        triggerReceiver = new TriggerReceiver({
            store: new CredentialStore(clients.secretsManager, env.secretId),
            state: new ConnectorState(clients.dynamoDb, env.stateTable),
            lambda: clients.lambda,
            workerFunctionArn: env.workerFunctionArn,
            logger: jsonLogger
        });
    }
    try {
        return await triggerReceiver.handle(event);
    } catch (error) {
        jsonLogger.error('The trigger receiver failed', { error: (error as Error).message });
        return { statusCode: 500, headers: { 'content-type': 'application/json' }, body: JSON.stringify({ error: 'INTERNAL' }) };
    }
}
