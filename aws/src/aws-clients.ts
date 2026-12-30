/**
 * The AWS SDK clients the connector uses, built in one place so every one of
 * them retries with the core's policy, and so a test can give them all one
 * request handler.
 */

import { AssuranceClient } from '@aws-sdk/client-assurance';
import { ConfigServiceClient } from '@aws-sdk/client-config-service';
import { DynamoDBClient } from '@aws-sdk/client-dynamodb';
import { LambdaClient } from '@aws-sdk/client-lambda';
import { OrganizationsClient } from '@aws-sdk/client-organizations';
import { SchedulerClient } from '@aws-sdk/client-scheduler';
import { SecretsManagerClient } from '@aws-sdk/client-secrets-manager';
import { SecurityHubClient, type SecurityHubClientConfig } from '@aws-sdk/client-securityhub';
import { DEFAULT_RETRY_POLICY, type RetryPolicy } from '@complytrain/control-connector-core';
import { CoreRetryStrategy } from './aws-retry.ts';

export type AwsRequestHandler = NonNullable<SecurityHubClientConfig['requestHandler']>;
export type AwsCredentials = NonNullable<SecurityHubClientConfig['credentials']>;

export interface AwsClientOptions {
    /** The region the connector runs in: the Security Hub aggregation region. */
    region: string;
    retryPolicy?: RetryPolicy;
    /** Tests only: replaces the HTTP exchange with AWS. Serialisation, signing and parsing stay the SDK's. */
    requestHandler?: AwsRequestHandler;
    /** Tests only. In Lambda the SDK takes the function role's credentials from the environment. */
    credentials?: AwsCredentials;
}

export class AwsClients {
    readonly region: string;
    readonly securityHub: SecurityHubClient;
    readonly secretsManager: SecretsManagerClient;
    readonly dynamoDb: DynamoDBClient;
    readonly scheduler: SchedulerClient;
    readonly lambda: LambdaClient;
    readonly organizations: OrganizationsClient;
    private readonly options: AwsClientOptions;
    private readonly configClients = new Map<string, ConfigServiceClient>();
    private readonly assuranceClients = new Map<string, AssuranceClient>();

    constructor(options: AwsClientOptions) {
        this.options = options;
        this.region = options.region;
        const common = this.common(options.region);
        this.securityHub = new SecurityHubClient(common);
        this.secretsManager = new SecretsManagerClient(common);
        this.dynamoDb = new DynamoDBClient(common);
        this.scheduler = new SchedulerClient(common);
        this.lambda = new LambdaClient(common);
        // Organizations has one endpoint per partition; the SDK resolves it from any region.
        this.organizations = new OrganizationsClient(common);
    }

    /** AWS Config is regional: a rule is re-evaluated in the region it lives in. */
    config(region: string): ConfigServiceClient {
        let client = this.configClients.get(region);
        if (!client) {
            client = new ConfigServiceClient(this.common(region, ['LimitExceededException']));
            this.configClients.set(region, client);
        }
        return client;
    }

    /** AWS Assurance answers in its environment's Region, which need not be the connector's. */
    assurance(region: string): AssuranceClient {
        let client = this.assuranceClients.get(region);
        if (!client) {
            client = new AssuranceClient(this.common(region));
            this.assuranceClients.set(region, client);
        }
        return client;
    }

    private common(region: string, final: readonly string[] = []) {
        const policy = this.options.retryPolicy ?? DEFAULT_RETRY_POLICY;
        return {
            region,
            maxAttempts: policy.maxAttempts,
            retryStrategy: new CoreRetryStrategy(policy, { final }),
            ...(this.options.requestHandler ? { requestHandler: this.options.requestHandler } : {}),
            ...(this.options.credentials ? { credentials: this.options.credentials } : {})
        };
    }
}
