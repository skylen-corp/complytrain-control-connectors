/**
 * The Google Cloud clients the connector uses, built in one place so every one
 * of them retries with the core's policy, talks REST, and can be pointed at
 * one local endpoint by a test.
 *
 * The client libraries run with their REST transport (`fallback`), in Cloud
 * Run and in the tests alike: requests are HTTP/1.1 JSON, so the tests replay
 * Google's documented JSON answers through the very code path production uses.
 */

import { v1 as firestore } from '@google-cloud/firestore-api';
import run from '@google-cloud/run';
import { SecretManagerServiceClient } from '@google-cloud/secret-manager';
import { v2 as securityCenter } from '@google-cloud/security-center';
import { DEFAULT_RETRY_POLICY, type RetryPolicy } from '@complytrain/control-connector-core';
import { GoogleAuth, type AuthClient } from 'google-auth-library';
import { gaxCallOptions, getJsonWithRetry, type AuthorizedRequester } from './google-retry.ts';
import { CONNECTOR_VERSION, USER_AGENT } from './version.ts';

const CLOUD_PLATFORM_SCOPE = 'https://www.googleapis.com/auth/cloud-platform';
const MANAGEMENT_ENDPOINT = 'https://securitycentermanagement.googleapis.com';
const CLOUD_ASSET_ENDPOINT = 'https://cloudasset.googleapis.com';

/** Query parameters; a list is sent as the parameter repeated, as Google's REST APIs take repeated fields. */
export type RestQuery = Record<string, string | string[]>;

export type FirestoreClient = InstanceType<typeof firestore.FirestoreClient>;
export type JobsClient = InstanceType<typeof run.v2.JobsClient>;
export type SecurityCenterClient = InstanceType<typeof securityCenter.SecurityCenterClient>;

export interface GoogleClientOptions {
    retryPolicy?: RetryPolicy;
    /**
     * Where Security Command Center keeps the findings: `global`, or the data
     * residency location (`eu`, `us`, `me-central2`). Findings under data
     * residency are served only by that location's regional endpoint.
     */
    findingsLocation?: string;
    /** Tests only: an http origin that answers for every Google API, instead of googleapis.com. */
    endpoint?: string;
    /** Tests only. On Cloud Run the libraries take the service account's token from the metadata server. */
    authClient?: AuthClient;
}

/**
 * The Security Command Center API's host for a findings location. Data
 * residency puts findings behind `securitycenter.LOCATION.rep.googleapis.com`,
 * and a regional endpoint serves only its own location
 * (https://cloud.google.com/security-command-center/docs/regional-endpoints).
 */
export function securityCenterEndpoint(location: string): string {
    return location === 'global' ? 'securitycenter.googleapis.com' : `securitycenter.${location}.rep.googleapis.com`;
}

export class GoogleClients {
    readonly securityCenter: SecurityCenterClient;
    readonly secretManager: SecretManagerServiceClient;
    readonly firestore: FirestoreClient;
    readonly jobs: JobsClient;
    /** Passed to every client library call. */
    readonly callOptions: ReturnType<typeof gaxCallOptions>;
    private readonly options: GoogleClientOptions;
    private readonly requester: AuthorizedRequester;
    private readonly managementEndpoint: string;
    private readonly cloudAssetEndpoint: string;

    constructor(options: GoogleClientOptions = {}) {
        this.options = options;
        this.callOptions = gaxCallOptions(options.retryPolicy ?? DEFAULT_RETRY_POLICY);
        const common = this.common();
        this.securityCenter = new securityCenter.SecurityCenterClient({
            ...common,
            ...(options.endpoint ? {} : { apiEndpoint: securityCenterEndpoint(options.findingsLocation ?? 'global') })
        });
        this.secretManager = new SecretManagerServiceClient(common);
        this.firestore = new firestore.FirestoreClient(common);
        this.jobs = new run.v2.JobsClient(common);
        this.requester = options.authClient ?? new GoogleAuth({ scopes: [CLOUD_PLATFORM_SCOPE] });
        this.managementEndpoint = options.endpoint ?? MANAGEMENT_ENDPOINT;
        this.cloudAssetEndpoint = options.endpoint ?? CLOUD_ASSET_ENDPOINT;
    }

    /**
     * A Security Center Management resource, e.g.
     * `projects/acme-prod/locations/global/securityCenterServices/security-health-analytics`.
     * Its API has no client library in the connector's dependencies; it is a
     * plain authenticated GET.
     */
    async management(path: string, query: RestQuery = {}): Promise<unknown> {
        return this.get(this.managementEndpoint, path, query);
    }

    /**
     * A Cloud Asset Inventory method, e.g. `projects/acme-prod:searchAllResources`.
     * Like Security Center Management, a plain authenticated GET: no client
     * library is needed for the one method the connector calls.
     */
    async cloudAsset(path: string, query: RestQuery = {}): Promise<unknown> {
        return this.get(this.cloudAssetEndpoint, path, query);
    }

    private async get(endpoint: string, path: string, query: RestQuery): Promise<unknown> {
        const url = new URL(`/v1/${path}`, endpoint);
        for (const [key, value] of Object.entries(query)) {
            for (const item of Array.isArray(value) ? value : [value]) url.searchParams.append(key, item);
        }
        return getJsonWithRetry(this.requester, url.toString(), USER_AGENT, this.options.retryPolicy ?? DEFAULT_RETRY_POLICY);
    }

    private common() {
        const endpoint = this.options.endpoint ? new URL(this.options.endpoint) : null;
        return {
            fallback: true as const,
            libName: 'complytrain-gcp-connector',
            libVersion: CONNECTOR_VERSION,
            ...(endpoint ? { apiEndpoint: endpoint.hostname, port: Number(endpoint.port), protocol: endpoint.protocol.replace(':', '') } : {}),
            ...(this.options.authClient ? { authClient: this.options.authClient } : {})
        };
    }
}
