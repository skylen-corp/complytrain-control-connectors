import type { Logger, RetryPolicy } from '@complytrain/control-connector-core';
import { OAuth2Client } from 'google-auth-library';
import { GoogleClients } from '../../src/google-clients.ts';
import { fixture, googleError, type GoogleReplay, type Reply } from './replay.ts';

/** Short waits, so retry tests take milliseconds. The back-off formula is the same either way. */
export const FAST_RETRY: RetryPolicy = { maxAttempts: 3, baseDelayMs: 1, maxDelayMs: 5 };

export const HOST_PROJECT = 'acme-security';
export const ORGANIZATION = '595779152576';
export const SECRET_NAME = `projects/${HOST_PROJECT}/secrets/complytrain-connector-1a2b3c`;
export const DATABASE = `projects/${HOST_PROJECT}/databases/complytrain-1a2b3c`;
export const WORKER_JOB = `projects/${HOST_PROJECT}/locations/europe-west3/jobs/complytrain-worker-1a2b3c`;
export const TRIGGER_URL = 'https://complytrain-receiver-1a2b3c-uc.a.run.app';
/** The token the replay's tests see on every request; a real client holds it, preset, and never refreshes it. */
export const ACCESS_TOKEN = 'ya29.replayed-access-token';

/** google-auth-library's own OAuth2 client, holding an access token as Cloud Run's metadata server would give one. */
export function presetTokenClient(): OAuth2Client {
    const client = new OAuth2Client();
    client.setCredentials({ access_token: ACCESS_TOKEN, token_type: 'Bearer', expiry_date: Date.now() + 3_600_000 });
    return client;
}

export function replayedClients(replay: GoogleReplay, retryPolicy: RetryPolicy = FAST_RETRY): GoogleClients {
    return new GoogleClients({ endpoint: replay.url, authClient: presetTokenClient(), retryPolicy });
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

/** A documented Security Health Analytics finding (test/fixtures/google-docs), in Finding's API JSON. */
export function finding(name: string, overrides: Record<string, unknown> = {}): Record<string, unknown> {
    return { ...(fixture(`google-docs/${name}`) as Record<string, unknown>), ...overrides };
}

/**
 * One ListFindings result: the documented result (its `resource` with
 * `gcpMetadata`) carrying this finding, and these folders and project number when given.
 */
export function findingResult(findingJson: Record<string, unknown>, folders?: string[], projectNumber?: string): Record<string, unknown> {
    const documented = fixture('google-docs/scc-list-findings-result-threat.json') as { resource: Record<string, unknown> & { gcpMetadata: Record<string, unknown> } };
    const resource = {
        ...documented.resource,
        name: findingJson['resourceName'],
        gcpMetadata: {
            ...documented.resource.gcpMetadata,
            ...(projectNumber ? { project: `//cloudresourcemanager.googleapis.com/projects/${projectNumber}` } : {}),
            ...(folders ? { folders: folders.map(id => ({ resourceFolder: `//cloudresourcemanager.googleapis.com/folders/${id}`, resourceFolderDisplayName: `Folder ${id}` })) } : {})
        }
    };
    return { finding: findingJson, resource };
}

export interface AssetFields {
    /** The project's number; `project` is `projects/NUMBER`. */
    project?: string;
    /** Folder numbers; `folders` holds `folders/NUMBER` for each. */
    folders?: string[];
    /** The resource as its service's API represents it, as one `versionedResources` entry. */
    resource?: Record<string, unknown>;
    version?: string;
}

/**
 * One searchAllResources result: the documented example's first result,
 * given the fields the ResourceSearchResult reference defines.
 */
export function asset(name: string, assetType: string, fields: AssetFields = {}): Record<string, unknown> {
    const documented = (fixture('google-docs/cloudasset-search-all-resources.json') as { results: Array<Record<string, unknown>> }).results[0];
    return {
        ...documented,
        name,
        assetType,
        ...(fields.project ? { project: `projects/${fields.project}` } : {}),
        ...(fields.folders ? { folders: fields.folders.map(id => `folders/${id}`) } : {}),
        ...(fields.resource ? { versionedResources: [{ version: fields.version ?? 'v1', resource: fields.resource }] } : {})
    };
}

/** A searchAllResources answer, shaped as the reference's SearchAllResourcesResponse. */
export function assetsPage(results: unknown[], nextPageToken?: string): Reply {
    return { status: 200, body: { results, ...(nextPageToken ? { nextPageToken } : {}) } };
}

/** The documented Cloud SQL instance (a PostgreSQL one), with these fields changed. */
export function sqlInstance(overrides: Record<string, unknown> = {}): Record<string, unknown> {
    return { ...(fixture('google-docs/sqladmin-instance-postgres.json') as Record<string, unknown>), ...overrides };
}

/** A ListFindings answer, shaped as the API reference's ListFindingsResponse. */
export function findingsPage(results: unknown[], nextPageToken?: string): Reply {
    return { status: 200, body: { listFindingsResults: results, totalSize: results.length, ...(nextPageToken ? { nextPageToken } : {}) } };
}

/** The documented Security Health Analytics service answer, its detectors' states as given. */
export function shaService(modules?: Record<string, string>, serviceState?: string): Reply {
    const documented = fixture('google-docs/securitycentermanagement-sha-service.json') as Record<string, unknown>;
    return {
        status: 200,
        body: {
            ...documented,
            ...(serviceState ? { effectiveEnablementState: serviceState } : {}),
            ...(modules ? { modules: Object.fromEntries(Object.entries(modules).map(([k, v]) => [k, { effectiveEnablementState: v }])) } : {})
        }
    };
}

export const permissionDenied = (message = 'The caller does not have permission'): Reply => googleError(403, 'PERMISSION_DENIED', message);

/** The documented AccessSecretVersion answer, carrying this payload. */
export function secretValue(text: string, version = 1): Reply {
    const documented = fixture('google-docs/secretmanager-access-secret-version.json') as { payload: Record<string, unknown> };
    return {
        status: 200,
        body: {
            ...documented,
            name: `${SECRET_NAME}/versions/${version}`,
            // The documented checksum belongs to the documented data, so it goes with it.
            payload: { data: Buffer.from(text, 'utf8').toString('base64') }
        }
    };
}

/** The documented AddSecretVersion answer. */
export function secretVersionAdded(version = 2): Reply {
    return { status: 200, body: { ...(fixture('google-docs/secretmanager-add-secret-version.json') as object), name: `${SECRET_NAME}/versions/${version}` } };
}

/** A secret without any version: AccessSecretVersion answers NOT_FOUND. */
export const noSecretVersion = (): Reply => googleError(404, 'NOT_FOUND', `Secret Version [${SECRET_NAME}/versions/latest] not found.`);

/** TestIamPermissions answers the subset of the asked permissions the caller holds. */
export function heldPermissions(permissions: string[]): Reply {
    return { status: 200, body: permissions.length > 0 ? { permissions } : {} };
}

const FIRESTORE_TIME = '2026-12-17T08:00:00.123456Z';

/** Firestore answers, shaped as the REST reference's Document, CommitResponse and error codes. */
export const firestore = {
    /** A document as GetDocument returns it. */
    document: (path: string, fields: Record<string, unknown>, updateTime = FIRESTORE_TIME): Reply => ({
        status: 200,
        body: { name: `${DATABASE}/documents/${path}`, fields, createTime: FIRESTORE_TIME, updateTime }
    }),
    /** The connector's lease document. */
    lease: (holder: string, expiresAt: Date, rerun = false, updateTime = FIRESTORE_TIME): Reply => firestore.document('connector/lease', {
        holder: { stringValue: holder }, expiresAt: { timestampValue: expiresAt.toISOString() }, rerun: { booleanValue: rerun }
    }, updateTime),
    missing: (path = 'connector/lease'): Reply => googleError(404, 'NOT_FOUND', `Document "${DATABASE}/documents/${path}" not found.`),
    committed: (writes = 1): Reply => ({
        status: 200,
        body: { writeResults: Array.from({ length: writes }, () => ({ updateTime: FIRESTORE_TIME })), commitTime: FIRESTORE_TIME }
    }),
    /** A create (`exists: false`) of a document that exists. */
    alreadyExists: (): Reply => googleError(409, 'ALREADY_EXISTS', 'Document already exists'),
    /** An update whose `updateTime` precondition no longer holds. */
    changed: (): Reply => googleError(400, 'FAILED_PRECONDITION', 'the stored version does not match the required base version')
};

/** RunJob answers a long-running Operation, shaped as google.longrunning.Operation. */
export function jobStarted(): Reply {
    return {
        status: 200,
        body: { name: `projects/${HOST_PROJECT}/locations/europe-west3/operations/1a2b3c4d-5e6f-7a8b-9c0d-1e2f3a4b5c6d`, done: false }
    };
}

export { fixture };
