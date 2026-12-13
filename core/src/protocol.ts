/**
 * The ComplyTrain producer protocol, as this core speaks it: paths, limits and
 * the shapes of every request and response.
 *
 * ComplyTrain owns the protocol. These types mirror its endpoints and are
 * proven against the real API by ComplyTrain's own contract test, which runs a
 * pinned release of this package against the application.
 *
 * Protocol version 2 adds, without changing anything version 1 producers send:
 * - enrollment by a single-use token (`POST /v1/control-producers/enroll`);
 * - re-check requests in the work list (`GET /v1/control-work?include=rechecks`);
 * - `recheckRequestId` and `sourceEvaluatedAt` on control reports;
 * - vulnerability snapshots (`POST /v1/vulnerability-observations`).
 */

export const PROTOCOL_VERSION = 2;

export const PATHS = {
    enroll: '/v1/control-producers/enroll',
    controlWork: '/v1/control-work',
    controlReport: (bindingId: string): string => `/v1/control-reports/${encodeURIComponent(bindingId)}`,
    vulnerabilityObservations: '/v1/vulnerability-observations'
} as const;

/** Limits the API enforces. Checked here too, so a report is never built to be refused. */
export const LIMITS = {
    maxReportedCount: 2_147_483_647,
    maxFindings: 500,
    /** A finding, serialised as JSON, must be shorter than this. */
    maxFindingChars: 2000,
    maxConclusionChars: 4000,
    idempotencyKeyMinChars: 8,
    idempotencyKeyMaxChars: 200,
    /** Vulnerability snapshots. */
    snapshotIdMaxChars: 100,
    snapshotMaxParts: 1000,
    /** A part, serialised; well inside the API's request body limit. */
    snapshotPartMaxBytes: 2 * 1024 * 1024,
    resourceIdMaxChars: 2048,
    resourceTypeMaxChars: 100,
    resourceNameMaxChars: 1024,
    resourceTagsMax: 50,
    tagKeyMaxChars: 128,
    tagValueMaxChars: 256,
    vulnerabilityIdMaxChars: 100,
    vulnerabilityAliasesMax: 20,
    packageFieldMaxChars: 512,
    vulnerabilityTitleMaxChars: 1000,
    cvssVectorMaxChars: 200
} as const;

/** `sha256:` and 64 lowercase hex characters. */
export const IMAGE_DIGEST_PATTERN = /^sha256:[0-9a-f]{64}$/;
/** Vulnerability ids and aliases: CVE-2026-1234, GHSA-xxxx-xxxx-xxxx, ALAS2-2026-001, DSA-5000-1 ... */
export const VULNERABILITY_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{2,99}$/;
export const SNAPSHOT_ID_PATTERN = /^[A-Za-z0-9._:-]{8,100}$/;

export const IDEMPOTENCY_KEY_PATTERN = /^[A-Za-z0-9._:@/+-]{8,200}$/;

// ---------------------------------------------------------------------------
// Enrollment

export type CloudProvider = 'aws' | 'azure' | 'gcp';

export interface EnrollRequest {
    /** The single-use token from ComplyTrain's "Connect a cloud account" step. */
    token: string;
    cloud: {
        provider: CloudProvider;
        /** AWS account id, Azure tenant or subscription id, GCP project or organisation id. */
        accountId: string;
    };
    connector: {
        /** The platform release, e.g. `aws`. */
        platform: CloudProvider;
        /** The platform release version, e.g. `1.0.0`. */
        version: string;
        protocolVersion: number;
    };
    /** The HTTPS URL ComplyTrain posts `control.check_now` triggers to. Absent in poll mode. */
    triggerUrl?: string;
}

export interface EnrollResponse {
    producerCode: string;
    /** The signing secret. Shown once; store it in the cloud's secret store and nowhere else. */
    secret: string;
    /** SHA-256 of the secret, hex, for matching against what ComplyTrain displays. */
    secretFingerprint: string;
    triggerMode: 'webhook' | 'poll';
}

// ---------------------------------------------------------------------------
// Work

export interface WorkItemBase {
    bindingId: string;
    controlCode: string;
    controlName: string;
    objective: string | null;
    implementationCode: string;
    implementationName: string;
    scheduleType: string | null;
    targetCode: string | null;
    targetName: string | null;
    targetKind: string | null;
    targetDimensions: Record<string, string>;
}

/** A scheduled occurrence with no result yet. */
export interface OccurrenceWorkItem extends WorkItemBase {
    kind: 'occurrence';
    occurrenceId: string;
    scheduledDate: string;
    daysOpen: number;
}

/** A "re-evaluate now" request, listed only to producers that ask for re-checks. */
export interface RecheckWorkItem extends WorkItemBase {
    kind: 'recheck';
    recheckRequestId: string;
    requestedAt: string;
    expiresAt: string;
}

export type WorkItem = OccurrenceWorkItem | RecheckWorkItem;

export interface ControlWorkResponse {
    work: WorkItem[];
    total: number;
    producerCode: string;
}

// ---------------------------------------------------------------------------
// Control reports

export type Finding = Record<string, unknown>;

export interface ControlReport {
    idempotencyKey: string;
    /** YYYY-MM-DD */
    periodEnd: string;
    periodStart?: string;
    examined: number;
    passed: number;
    findings?: Finding[];
    occurrenceId?: string;
    recheckRequestId?: string;
    /** When the source (e.g. Security Hub) last evaluated what this report counts. ISO 8601. */
    sourceEvaluatedAt?: string;
    conclusion?: string;
}

export interface ControlReportResult {
    outcome: 'accepted' | 'duplicate';
    reportId: string;
    testId: string | null;
    operatingResult: string | null;
    designResult: string | null;
    passRatePercent: number | null;
    passThresholdPercent: number | null;
    partialThresholdPercent: number | null;
    occurrenceId: string | null;
}

// ---------------------------------------------------------------------------
// Vulnerability observations

export type VulnerabilitySource = 'aws_inspector' | 'azure_defender' | 'gcp_artifact_analysis';

export type VulnerabilitySeverity = 'critical' | 'high' | 'medium' | 'low' | 'informational' | 'unknown';

export interface ObservedVulnerability {
    /** The primary identity, a CVE id where one exists (`CVE-2026-1234`), otherwise the source's advisory id. */
    id: string;
    /** Other identities of the same vulnerability (GHSA, distribution advisory ids). */
    aliases?: string[];
    severity: VulnerabilitySeverity;
    cvssScore?: number;
    cvssVector?: string;
    package: {
        name: string;
        version: string;
        /** e.g. `npm`, `maven`, `deb`, `rpm`, `apk`. */
        ecosystem?: string;
        purl?: string;
        fixedVersion?: string;
    };
    firstObservedAt?: string;
    lastObservedAt?: string;
    title?: string;
}

export interface ObservedResource {
    /** The cloud's own identifier, e.g. an ARN. */
    resourceId: string;
    /** e.g. `aws_ecr_image`, `aws_lambda_function`, `aws_ec2_instance`. */
    resourceType: string;
    region?: string;
    name?: string;
    /** `sha256:<hex>` for container images, the key ComplyTrain maps to a product version. */
    imageDigest?: string;
    tags?: Record<string, string>;
    vulnerabilities: ObservedVulnerability[];
}

/**
 * One part of a complete snapshot of a cloud target's runtime vulnerabilities.
 * ComplyTrain reconciles the snapshot once every part has arrived: a
 * vulnerability present before and absent now is recorded as fixed. An empty
 * snapshot (one part, no resources) therefore means "nothing is vulnerable".
 *
 * A resource may appear in several parts, each with some of its
 * vulnerabilities; ComplyTrain merges them by `resourceId`. A snapshot whose
 * parts never all arrive is never reconciled, and the next complete snapshot
 * of the same target supersedes it.
 */
export interface VulnerabilitySnapshotPart {
    idempotencyKey: string;
    targetCode: string;
    snapshot: {
        id: string;
        /** 1-based. */
        part: number;
        parts: number;
        takenAt: string;
    };
    source: {
        kind: VulnerabilitySource;
        evaluatedAt?: string;
    };
    resources: ObservedResource[];
}

export interface VulnerabilitySnapshotPartResult {
    outcome: 'accepted' | 'duplicate';
    snapshotId: string;
    partsReceived: number;
    parts: number;
    /** True once every part has arrived and the snapshot has been reconciled. */
    complete: boolean;
}

// ---------------------------------------------------------------------------
// Triggers (ComplyTrain → connector)

export interface CheckNowTrigger {
    event: 'control.check_now';
    scope: unknown;
    bindingIds: string[];
    workUrl: string;
}

/** The API's error body. */
export interface ApiErrorBody {
    error: string;
    message: string;
    details?: { requestId?: string } & Record<string, unknown>;
}
