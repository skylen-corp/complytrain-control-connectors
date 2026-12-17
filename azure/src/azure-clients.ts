/**
 * The Azure SDK clients the connector uses, built in one place so every one
 * of them authenticates with the Function App's managed identity, retries
 * with the core's policy, and names the connector in its User-Agent, and so a
 * test can give them all one HTTP client.
 */

import { PolicyInsightsClient } from '@azure/arm-policyinsights';
import { ResourceGraphClient } from '@azure/arm-resourcegraph';
import type { TokenCredential } from '@azure/identity';
import type { HttpClient } from '@azure/core-rest-pipeline';
import { TableClient } from '@azure/data-tables';
import { SecretClient } from '@azure/keyvault-secrets';
import { QueueClient, type IHttpClient } from '@azure/storage-queue';
import { DEFAULT_RETRY_POLICY, type RetryPolicy } from '@complytrain/control-connector-core';

export interface AzureTransport {
    /** The HTTP exchange of the clients built on @azure/core-rest-pipeline: Resource Graph, Policy Insights, Key Vault, Tables. */
    httpClient: HttpClient;
    /** The same exchange for the Storage Queue client, which still takes the older request-policy shape. */
    storageHttpClient: IHttpClient;
}

export interface AzureClientOptions {
    /** In Azure the Function App's system-assigned managed identity. */
    credential: TokenCredential;
    keyVaultUrl: string;
    tableEndpoint: string;
    stateTable: string;
    queueEndpoint: string;
    workQueue: string;
    userAgent: string;
    retryPolicy?: RetryPolicy;
    /** Tests only: replaces the HTTP exchange with Azure. Serialisation, authentication and parsing stay the SDK's. */
    transport?: AzureTransport;
}

function withSlash(endpoint: string): string {
    return endpoint.endsWith('/') ? endpoint : `${endpoint}/`;
}

export class AzureClients {
    readonly credential: TokenCredential;
    readonly resourceGraph: ResourceGraphClient;
    readonly policyInsights: PolicyInsightsClient;
    readonly secrets: SecretClient;
    readonly state: TableClient;
    readonly workQueue: QueueClient;

    constructor(options: AzureClientOptions) {
        const policy = options.retryPolicy ?? DEFAULT_RETRY_POLICY;
        // The SDK decides whether an answer is worth another attempt (a 408, 429 or 5xx, a dropped
        // connection) and honours Retry-After; the core's policy sets how often and how long it waits.
        const retryOptions = { maxRetries: policy.maxAttempts - 1, retryDelayInMs: policy.baseDelayMs, maxRetryDelayInMs: policy.maxDelayMs };
        const common = {
            retryOptions,
            userAgentOptions: { userAgentPrefix: options.userAgent },
            ...(options.transport ? { httpClient: options.transport.httpClient } : {})
        };
        this.credential = options.credential;
        this.resourceGraph = new ResourceGraphClient(options.credential, common);
        this.policyInsights = new PolicyInsightsClient(options.credential, common);
        this.secrets = new SecretClient(options.keyVaultUrl, options.credential, common);
        this.state = new TableClient(withSlash(options.tableEndpoint), options.stateTable, options.credential, common);
        this.workQueue = new QueueClient(`${withSlash(options.queueEndpoint)}${options.workQueue}`, options.credential, {
            retryOptions: { maxTries: policy.maxAttempts, retryDelayInMs: policy.baseDelayMs, maxRetryDelayInMs: policy.maxDelayMs },
            userAgentOptions: { userAgentPrefix: options.userAgent },
            ...(options.transport ? { httpClient: options.transport.storageHttpClient } : {})
        });
    }
}
