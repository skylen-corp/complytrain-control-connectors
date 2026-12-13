/**
 * Checks a report against the API's limits before it is signed and sent.
 *
 * ComplyTrain records a well-signed report it cannot use as a rejection, and
 * that record is permanent. A report this core builds wrongly is a defect in
 * the connector, so it is stopped here, where the defect is, instead.
 */

import {
    IDEMPOTENCY_KEY_PATTERN, IMAGE_DIGEST_PATTERN, LIMITS, SNAPSHOT_ID_PATTERN, VULNERABILITY_ID_PATTERN,
    type ControlReport, type Finding, type ObservedResource, type VulnerabilitySnapshotPart
} from './protocol.ts';

export class InvalidReportError extends Error {
    constructor(message: string) {
        super(message);
        this.name = 'InvalidReportError';
    }
}

const DATE = /^\d{4}-\d{2}-\d{2}$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const SEVERITIES = new Set(['critical', 'high', 'medium', 'low', 'informational', 'unknown']);
const SOURCES = new Set(['aws_inspector', 'azure_defender', 'gcp_artifact_analysis']);

function fail(message: string): never {
    throw new InvalidReportError(message);
}

function isCalendarDate(value: string): boolean {
    if (!DATE.test(value)) return false;
    const parsed = new Date(`${value}T00:00:00Z`);
    return !Number.isNaN(parsed.getTime()) && parsed.toISOString().slice(0, 10) === value;
}

function isTimestamp(value: string): boolean {
    return /^\d{4}-\d{2}-\d{2}T/.test(value) && !Number.isNaN(Date.parse(value));
}

function isCount(value: number): boolean {
    return Number.isInteger(value) && value >= 0 && value <= LIMITS.maxReportedCount;
}

function boundedString(value: unknown, max: number, field: string, required: boolean): void {
    if (value === undefined && !required) return;
    if (typeof value !== 'string' || value.length === 0 || value.length > max) {
        fail(`${field} must be a non-empty string of at most ${max} characters`);
    }
}

export function assertControlReport(report: ControlReport): void {
    if (!IDEMPOTENCY_KEY_PATTERN.test(report.idempotencyKey)) {
        fail('idempotencyKey must be 8-200 characters of letters, digits and . _ : @ / + -');
    }
    if (!isCalendarDate(report.periodEnd)) fail('periodEnd must be a calendar date, YYYY-MM-DD');
    if (report.periodStart !== undefined) {
        if (!isCalendarDate(report.periodStart)) fail('periodStart must be a calendar date, YYYY-MM-DD');
        if (report.periodStart > report.periodEnd) fail('periodStart must not be after periodEnd');
    }
    if (!isCount(report.examined) || !isCount(report.passed)) fail('examined and passed must be whole numbers from 0');
    if (report.passed > report.examined) fail('passed must not exceed examined');
    if (report.findings !== undefined) {
        if (report.findings.length > LIMITS.maxFindings) fail(`at most ${LIMITS.maxFindings} findings`);
        for (const finding of report.findings) {
            if (JSON.stringify(finding).length >= LIMITS.maxFindingChars) {
                fail(`each finding must serialise to fewer than ${LIMITS.maxFindingChars} characters`);
            }
        }
    }
    if (report.occurrenceId !== undefined && !UUID.test(report.occurrenceId)) fail('occurrenceId must be a UUID');
    if (report.recheckRequestId !== undefined && !UUID.test(report.recheckRequestId)) fail('recheckRequestId must be a UUID');
    if (report.occurrenceId !== undefined && report.recheckRequestId !== undefined) {
        fail('a report answers an occurrence or a re-check request, not both');
    }
    if (report.sourceEvaluatedAt !== undefined && !isTimestamp(report.sourceEvaluatedAt)) {
        fail('sourceEvaluatedAt must be an ISO 8601 timestamp');
    }
    if (report.conclusion !== undefined && report.conclusion.length > LIMITS.maxConclusionChars) {
        fail(`conclusion must be at most ${LIMITS.maxConclusionChars} characters`);
    }
}

function assertResource(resource: ObservedResource, where: string): void {
    boundedString(resource.resourceId, LIMITS.resourceIdMaxChars, `${where}.resourceId`, true);
    boundedString(resource.resourceType, LIMITS.resourceTypeMaxChars, `${where}.resourceType`, true);
    boundedString(resource.region, LIMITS.resourceTypeMaxChars, `${where}.region`, false);
    boundedString(resource.name, LIMITS.resourceNameMaxChars, `${where}.name`, false);
    if (resource.imageDigest !== undefined && !IMAGE_DIGEST_PATTERN.test(resource.imageDigest)) {
        fail(`${where}.imageDigest must be sha256: followed by 64 lowercase hex characters`);
    }
    if (resource.tags !== undefined) {
        const entries = Object.entries(resource.tags);
        if (entries.length > LIMITS.resourceTagsMax) fail(`${where}.tags: at most ${LIMITS.resourceTagsMax}`);
        for (const [key, value] of entries) {
            boundedString(key, LIMITS.tagKeyMaxChars, `${where}.tags key`, true);
            if (typeof value !== 'string' || value.length > LIMITS.tagValueMaxChars) {
                fail(`${where}.tags["${key}"] must be a string of at most ${LIMITS.tagValueMaxChars} characters`);
            }
        }
    }
    resource.vulnerabilities.forEach((v, i) => {
        const at = `${where}.vulnerabilities[${i}]`;
        if (!VULNERABILITY_ID_PATTERN.test(v.id)) fail(`${at}.id is not a vulnerability id`);
        if (v.aliases !== undefined) {
            if (v.aliases.length > LIMITS.vulnerabilityAliasesMax) fail(`${at}.aliases: at most ${LIMITS.vulnerabilityAliasesMax}`);
            for (const alias of v.aliases) {
                if (!VULNERABILITY_ID_PATTERN.test(alias)) fail(`${at}.aliases contains "${alias}", which is not a vulnerability id`);
            }
        }
        if (!SEVERITIES.has(v.severity)) fail(`${at}.severity is not one of ${[...SEVERITIES].join(', ')}`);
        if (v.cvssScore !== undefined && !(typeof v.cvssScore === 'number' && v.cvssScore >= 0 && v.cvssScore <= 10)) {
            fail(`${at}.cvssScore must be from 0 to 10`);
        }
        boundedString(v.cvssVector, LIMITS.cvssVectorMaxChars, `${at}.cvssVector`, false);
        boundedString(v.package.name, LIMITS.packageFieldMaxChars, `${at}.package.name`, true);
        boundedString(v.package.version, LIMITS.packageFieldMaxChars, `${at}.package.version`, true);
        boundedString(v.package.ecosystem, LIMITS.packageFieldMaxChars, `${at}.package.ecosystem`, false);
        boundedString(v.package.purl, LIMITS.packageFieldMaxChars, `${at}.package.purl`, false);
        boundedString(v.package.fixedVersion, LIMITS.packageFieldMaxChars, `${at}.package.fixedVersion`, false);
        if (v.firstObservedAt !== undefined && !isTimestamp(v.firstObservedAt)) fail(`${at}.firstObservedAt must be ISO 8601`);
        if (v.lastObservedAt !== undefined && !isTimestamp(v.lastObservedAt)) fail(`${at}.lastObservedAt must be ISO 8601`);
        boundedString(v.title, LIMITS.vulnerabilityTitleMaxChars, `${at}.title`, false);
    });
}

export function assertVulnerabilitySnapshotPart(part: VulnerabilitySnapshotPart): void {
    if (!IDEMPOTENCY_KEY_PATTERN.test(part.idempotencyKey)) {
        fail('idempotencyKey must be 8-200 characters of letters, digits and . _ : @ / + -');
    }
    boundedString(part.targetCode, 200, 'targetCode', true);
    if (!SNAPSHOT_ID_PATTERN.test(part.snapshot.id)) fail('snapshot.id must be 8-100 characters of letters, digits and . _ : -');
    const { part: n, parts } = part.snapshot;
    if (!Number.isInteger(parts) || parts < 1 || parts > LIMITS.snapshotMaxParts) fail(`snapshot.parts must be 1-${LIMITS.snapshotMaxParts}`);
    if (!Number.isInteger(n) || n < 1 || n > parts) fail('snapshot.part must be from 1 to snapshot.parts');
    if (!isTimestamp(part.snapshot.takenAt)) fail('snapshot.takenAt must be ISO 8601');
    if (!SOURCES.has(part.source.kind)) fail(`source.kind is not one of ${[...SOURCES].join(', ')}`);
    if (part.source.evaluatedAt !== undefined && !isTimestamp(part.source.evaluatedAt)) fail('source.evaluatedAt must be ISO 8601');
    part.resources.forEach((r, i) => assertResource(r, `resources[${i}]`));
    if (Buffer.byteLength(JSON.stringify(part), 'utf8') > LIMITS.snapshotPartMaxBytes) {
        fail(`a snapshot part must serialise to at most ${LIMITS.snapshotPartMaxBytes} bytes`);
    }
}

/**
 * Findings that fit the API: each shortened to fit, and at most the maximum,
 * the last place saying how many more failed but are not listed. The counts in
 * the report stay exact; only the list is bounded.
 */
export function boundFindings(findings: Finding[]): Finding[] {
    const fit = (finding: Finding): Finding => {
        if (JSON.stringify(finding).length < LIMITS.maxFindingChars) return finding;
        const text = JSON.stringify(finding);
        // Escaping can make the wrapped text longer than the slice, so shrink until it fits.
        let length: number = LIMITS.maxFindingChars;
        let shortened: Finding;
        do {
            length = Math.floor(length * 0.75);
            shortened = { detail: `${text.slice(0, length)}…`, truncated: true };
        } while (JSON.stringify(shortened).length >= LIMITS.maxFindingChars);
        return shortened;
    };
    if (findings.length <= LIMITS.maxFindings) return findings.map(fit);
    const kept = findings.slice(0, LIMITS.maxFindings - 1).map(fit);
    kept.push({ detail: `${findings.length - kept.length} more findings are not listed` });
    return kept;
}
