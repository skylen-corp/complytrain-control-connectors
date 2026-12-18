import type { Logger, RetryPolicy } from '@complytrain/control-connector-core';
import { AzureClients } from '../../src/azure-clients.ts';
import { EXAMPLE_VAULT_URL, ReplayHandler, fixture, fixtureText, tableError, type Reply } from './replay.ts';

/** Short waits, so retry tests take milliseconds. */
export const FAST_RETRY: RetryPolicy = { maxAttempts: 3, baseDelayMs: 1, maxDelayMs: 5 };

/** The storage account and Key Vault Microsoft's REST references use in their examples. */
export const TABLE_ENDPOINT = 'https://myaccount.table.core.windows.net/';
export const QUEUE_ENDPOINT = 'https://myaccount.queue.core.windows.net/';
export const STATE_TABLE = 'connectorstate';
export const WORK_QUEUE = 'connector-work';
export const INSTALL_GROUP = 'myManagementGroup';
/** The subscription of the documented Defender for Cloud assessments. */
export const SUBSCRIPTION = '20ff7fc3-e762-44dd-bd96-b71116dcdc23';
/** The subscription of the documented Azure Policy states and Resource Graph rows. */
export const OTHER_SUBSCRIPTION = 'fffedd8f-ffff-fffd-fffd-fffed2f84852';
export const ASSESSMENT_KEY = '21300918-b2e3-0346-785f-c77ff57d243b';
export const POLICY_DEFINITION = '022d9357-5a90-46f7-9554-21d30ce4c32d';

/**
 * In Azure the Function App's managed identity answers with a token for each
 * resource. The replay never sends it anywhere, so any token string does.
 */
export const EXAMPLE_CREDENTIAL = {
    getToken: async () => ({ token: 'replayed-access-token', expiresOnTimestamp: Date.now() + 3_600_000 })
};

export function replayedClients(handler: ReplayHandler, retryPolicy: RetryPolicy = FAST_RETRY): AzureClients {
    return new AzureClients({
        credential: EXAMPLE_CREDENTIAL,
        keyVaultUrl: EXAMPLE_VAULT_URL,
        tableEndpoint: TABLE_ENDPOINT,
        stateTable: STATE_TABLE,
        queueEndpoint: QUEUE_ENDPOINT,
        workQueue: WORK_QUEUE,
        userAgent: 'complytrain-azure-connector/test',
        retryPolicy,
        transport: handler.transport()
    });
}

export interface CapturedLog {
    level: 'info' | 'warn' | 'error';
    message: string;
    fields?: Record<string, unknown>;
}

export function capturingLogger(): Logger & { lines: CapturedLog[] } {
    const lines: CapturedLog[] = [];
    return {
        lines,
        info: (message, fields) => { lines.push({ level: 'info', message, ...(fields ? { fields } : {}) }); },
        warn: (message, fields) => { lines.push({ level: 'warn', message, ...(fields ? { fields } : {}) }); },
        error: (message, fields) => { lines.push({ level: 'error', message, ...(fields ? { fields } : {}) }); }
    };
}

function example(name: string): Record<string, unknown> {
    return fixture(`azure-rest-api-specs/${name}`) as Record<string, unknown>;
}

/** The documented 200 answer of an azure-rest-api-specs example. */
export function documentedBody(name: string): Record<string, unknown> {
    return (example(name)['responses'] as Record<string, { body: Record<string, unknown> }>)['200']!.body;
}

/** Resource Graph answers: the documented management group answer's envelope, carrying these rows. */
export const graph = {
    page: (rows: unknown[], skipToken?: string): Reply => {
        const documented = documentedBody(skipToken ? 'resourcegraph-ResourcesNextPageQuery.json' : 'resourcegraph-ResourcesMgBasicQuery.json');
        return {
            status: 200,
            body: { ...documented, data: rows, count: rows.length, totalRecords: rows.length, ...(skipToken ? { $skipToken: skipToken } : {}) }
        };
    },
    /** The documented management group answer, unchanged. */
    documented: (): Reply => ({ status: 200, body: documentedBody('resourcegraph-ResourcesMgBasicQuery.json') }),
    /** Subscriptions as `resourcecontainers` rows, the columns the connector projects. */
    subscriptions: (...ids: string[]): Reply => graph.page(ids.map(id => ({ id: `/subscriptions/${id}`, subscriptionId: id })))
};

/**
 * The documented Defender for Cloud assessments, as Resource Graph rows: the
 * same resources (Resource Graph returns a resource in its Resource Manager
 * shape), with the `subscriptionId` column every Resource Graph row carries.
 */
export function assessmentRows(): Array<Record<string, unknown>> {
    const value = documentedBody('security-ListAssessments_example.json')['value'] as Array<Record<string, unknown>>;
    return value.map(row => ({
        id: row['id'],
        name: row['name'],
        subscriptionId: /^\/subscriptions\/([^/]+)/.exec(row['id'] as string)?.[1],
        properties: row['properties']
    }));
}

/** A documented assessment row with another status the API defines (Healthy, Unhealthy, NotApplicable). */
export function withStatus(row: Record<string, unknown>, status: Record<string, unknown>): Record<string, unknown> {
    return { ...row, properties: { ...(row['properties'] as object), status } };
}

/** Azure Policy answers, from the documented examples. */
export const policy = {
    managementGroupStates: (nextLink?: string): Reply => {
        const body = documentedBody('policyinsights-PolicyStates_QueryManagementGroupScope.json');
        return { status: 200, body: nextLink ? { ...body, '@odata.nextLink': nextLink } : body };
    },
    managementGroupNextPage: (): Reply => ({ status: 200, body: documentedBody('policyinsights-PolicyStates_QueryManagementGroupScopeNextLink.json') }),
    subscriptionStates: (): Reply => ({ status: 200, body: documentedBody('policyinsights-PolicyStates_QuerySubscriptionScope.json') }),
    /** The documented 202 of a started evaluation scan, with its status address. */
    triggered: (): Reply => {
        const responses = example('policyinsights-PolicyStates_TriggerSubscriptionEvaluation.json')['responses'] as Record<string, { headers: Record<string, string> }>;
        return { status: 202, headers: responses['202']!.headers };
    }
};

/** Key Vault answers, from the documented examples. */
export const vault = {
    secret: (value: string): Reply => ({ status: 200, body: { ...documentedBody('keyvault-GetSecret-example.json'), value } }),
    written: (): Reply => ({ status: 200, body: documentedBody('keyvault-SetSecret-example.json') }),
    /** No such secret: 404 with Key Vault's error body (KeyVaultError in the API's swagger). */
    notFound: (name: string): Reply => ({
        status: 404, body: { error: { code: 'SecretNotFound', message: `A secret with (name/id) ${name} was not found in this key vault.` } }
    })
};

/** Table storage answers, from the documented examples and error codes. */
export const table = {
    /** Insert Entity with `Prefer: return-no-content`, as the SDK sends it: 204 and the new ETag. */
    inserted: (etag = 'W/"0x5B168C7B6E589D2"'): Reply => ({ status: 204, headers: { etag } }),
    /** The documented Get Entity answer, carrying these properties. */
    entity: (partitionKey: string, rowKey: string, properties: Record<string, unknown>, etag = 'W/"0x5B168C7B6E589D2"'): Reply => ({
        status: 200,
        body: { ...documentedBody('tables-TableQueryEntityWithPartitionAndRowKey.json'), PartitionKey: partitionKey, RowKey: rowKey, 'odata.etag': etag, CustomerSince: undefined, 'CustomerSince@odata.type': undefined, ...properties }
    }),
    /** The documented Query Entities answer, carrying these entities. */
    query: (entities: Array<Record<string, unknown>>): Reply => ({
        status: 200, body: { ...documentedBody('tables-TableQueryEntities.json'), value: entities }
    }),
    /** Update Entity and Insert Or Replace Entity: 204 and the new ETag. */
    updated: (etag = 'W/"0x5B168C7B6E589D3"'): Reply => ({ status: 204, headers: { etag } }),
    deleted: (): Reply => ({ status: 204 }),
    exists: (): Reply => tableError(409, 'EntityAlreadyExists', 'The specified entity already exists.'),
    notFound: (): Reply => tableError(404, 'ResourceNotFound', 'The specified resource does not exist.'),
    changed: (): Reply => tableError(412, 'UpdateConditionNotSatisfied', 'The update condition specified in the request was not satisfied.')
};

/** The documented Put Message answer. */
export const messagePut = (): Reply => ({ status: 201, body: fixtureText('learn/storage-queue-put-message-response.xml') });
