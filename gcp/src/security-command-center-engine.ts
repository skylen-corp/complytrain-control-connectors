/**
 * The Security Command Center check engine: a check id is a Security Health
 * Analytics finding category (`OPEN_FIREWALL`, `MFA_NOT_ENFORCED`), and its
 * result is that detector's findings in the target's folders and projects.
 *
 * Reading:
 * - Findings are listed through Security Command Center API v2 under the
 *   read's parent (`organizations/…`, `folders/…` or `projects/…`, every
 *   source, the install's findings location), filtered by category and
 *   `state="ACTIVE"`. A finding from another source that shares the category
 *   (its `parentDisplayName` names another service) is not counted.
 * - Security Health Analytics writes a finding only for a resource that fails
 *   its check, and sets it INACTIVE once the resource is fixed, deleted, or the
 *   detector is turned off. So every ACTIVE finding's resource fails, with the
 *   finding's description as the reason; a muted finding still fails (muting
 *   hides it in Security Command Center, it does not fix the resource), and
 *   says it was muted.
 * - Passing resources are never listed. When a parent has no ACTIVE finding,
 *   the engine asks Security Center Management whether the detector is in
 *   effect there: the service and the detector must both be effectively
 *   ENABLED, which already accounts for the Security Command Center tier
 *   active there. Then the parent itself passes, as one examined resource.
 *   Otherwise it is NOT ASSESSED, never passed, and the report says why.
 *
 * Re-checking: none. Security Health Analytics scans on its own schedule
 * (batch scans daily on Premium and Enterprise, every 48 hours on Standard,
 * plus real-time scans of some detectors when an asset changes) and has no
 * API to start a scan. A re-check therefore reports the latest findings at
 * once, with when they were last detected, and the engine never asks the
 * runner to wait.
 */

import type {
    CheckEngine, CheckReading, CheckScope, FreshEvaluation, Logger, ResourceResult
} from '@complytrain/control-connector-core';
import type { GoogleClients } from './google-clients.ts';
import { GoogleRestError, STATUS, describeGoogleError, statusCode } from './google-retry.ts';
import { describeParent, describeScope, resolveScope, type InstallScope, type ReadParent } from './scope.ts';

export const SECURITY_COMMAND_CENTER_ENGINE = 'security-command-center';

/** A finding category: upper-case words joined by underscores, e.g. `PUBLIC_BUCKET_ACL`. */
const CATEGORY = /^[A-Z][A-Z0-9_]*$/;
/** The `parentDisplayName` of Security Health Analytics findings. */
const SHA_SOURCE = 'Security Health Analytics';
const SHA_SERVICE = 'security-health-analytics';
/** ListFindings returns at most 1000 results a page. */
const PAGE_SIZE = 1000;
const DETAIL_MAX_CHARS = 500;
const RESOURCE_MANAGER = '//cloudresourcemanager.googleapis.com/';

export interface SecurityCommandCenterEngineOptions {
    clients: GoogleClients;
    installScope: InstallScope;
    /** Where Security Command Center keeps the findings: `global`, or a data residency location (`eu`, `us`, `me-central2`). */
    location: string;
    logger: Logger;
}

/** google.protobuf.Timestamp as the client library decodes it. */
interface Timestamp {
    seconds?: number | string | null;
    nanos?: number | null;
}

interface Finding {
    name?: string | null;
    resourceName?: string | null;
    state?: string | number | null;
    category?: string | null;
    parentDisplayName?: string | null;
    description?: string | null;
    mute?: string | number | null;
    eventTime?: Timestamp | null;
}

interface FindingResult {
    finding?: Finding | null;
    resource?: { name?: string | null; gcpMetadata?: { folders?: Array<{ resourceFolder?: string | null }> | null } | null } | null;
}

/** The Security Center Management answer for a service, the fields used here. */
interface SecurityCenterService {
    effectiveEnablementState?: string;
    modules?: Record<string, { effectiveEnablementState?: string } | undefined>;
}

type ParentOutcome =
    | { kind: 'checked'; results: ResourceResult[]; evaluatedAt: Date | null }
    | { kind: 'not_assessed'; reason: string };

function shorten(text: string): string {
    return text.length <= DETAIL_MAX_CHARS ? text : `${text.slice(0, DETAIL_MAX_CHARS - 1)}…`;
}

export function detectedAt(finding: Finding): Date | null {
    if (!finding.eventTime || finding.eventTime.seconds === undefined || finding.eventTime.seconds === null) return null;
    const ms = Number(finding.eventTime.seconds) * 1000 + Math.floor((finding.eventTime.nanos ?? 0) / 1_000_000);
    return ms > 0 ? new Date(ms) : null;
}

function failureDetail(finding: Finding): string {
    const parts = [finding.description?.trim() || `Security Health Analytics reports ${finding.category ?? 'a finding'}.`];
    if (finding.mute === 'MUTED') parts.push('The finding is muted in Security Command Center.');
    return shorten(parts.join(' '));
}

/** The canonical code a Google error carries, from either transport. */
function googleStatus(error: unknown): string | null {
    if (error instanceof GoogleRestError) return error.status;
    const code = statusCode(error);
    if (code === STATUS.PERMISSION_DENIED) return 'PERMISSION_DENIED';
    if (code === STATUS.NOT_FOUND) return 'NOT_FOUND';
    if (code === STATUS.FAILED_PRECONDITION) return 'FAILED_PRECONDITION';
    return null;
}

export class SecurityCommandCenterEngine implements CheckEngine {
    readonly name = SECURITY_COMMAND_CENTER_ENGINE;
    private readonly options: SecurityCommandCenterEngineOptions;
    /** The engine lives for one run; a detector's state does not change within it. */
    private readonly services = new Map<string, Promise<SecurityCenterService>>();

    constructor(options: SecurityCommandCenterEngineOptions) {
        this.options = options;
    }

    supports(checkId: string): boolean {
        return CATEGORY.test(checkId);
    }

    async requestFresh(checkIds: string[], scope: CheckScope): Promise<FreshEvaluation> {
        this.options.logger.info('Security Health Analytics cannot be asked to scan again; the re-check reports its latest findings', {
            checkIds, targetCode: scope.targetCode
        });
        return { mode: 'unavailable' };
    }

    async read(checkId: string, scope: CheckScope, _notBefore: Date | null): Promise<CheckReading> {
        // Security Command Center keeps only each finding's current state, so
        // there is nothing older or newer to choose between: what it has now
        // is read, and `sourceEvaluatedAt` says when the failures were detected.
        const resolved = resolveScope(this.options.installScope, scope.dimensions);
        if (!resolved.inScope) return { results: [], sourceEvaluatedAt: null, notAssessedReason: resolved.reason };

        const byResource = new Map<string, ResourceResult>();
        const reasons: string[] = [];
        let oldest: Date | null = null;
        for (const parent of resolved.scope.parents) {
            const outcome = await this.readParent(checkId, parent, resolved.scope.folderId);
            if (outcome.kind === 'not_assessed') {
                reasons.push(outcome.reason);
                continue;
            }
            for (const result of outcome.results) {
                // A resource under two of the install's roots (a listed project inside a listed folder) counts once.
                if (!byResource.has(result.resourceId)) byResource.set(result.resourceId, result);
            }
            if (outcome.evaluatedAt && (oldest === null || outcome.evaluatedAt < oldest)) oldest = outcome.evaluatedAt;
        }

        const results = [...byResource.values()].sort((a, b) => a.resourceId.localeCompare(b.resourceId));
        if (results.length > 0) {
            if (reasons.length > 0) {
                this.options.logger.warn('Part of the scope could not be assessed; the report covers the rest', {
                    checkId, scope: describeScope(resolved.scope), reasons
                });
            }
            return { results, sourceEvaluatedAt: oldest };
        }
        return { results, sourceEvaluatedAt: null, notAssessedReason: reasons.join(' ') };
    }

    private async readParent(checkId: string, parent: ReadParent, folderId: string | null): Promise<ParentOutcome> {
        let findings: FindingResult[];
        try {
            findings = await this.activeFindings(checkId, parent.name);
        } catch (error) {
            return this.refused(error, parent, 'the Security Command Center findings');
        }

        const failures = folderId === null
            ? findings
            : findings.filter(r => (r.resource?.gcpMetadata?.folders ?? []).some(f => f.resourceFolder === `${RESOURCE_MANAGER}folders/${folderId}`));
        if (failures.length === 0 && findings.length > 0) {
            return { kind: 'not_assessed', reason: `The target names folder ${folderId} and ${describeParent(parent.name)}, but the project's findings lie outside that folder.` };
        }
        if (failures.length > 0) {
            const results = new Map<string, ResourceResult>();
            let oldest: Date | null = null;
            for (const { finding, resource } of failures) {
                const resourceId = finding?.resourceName || resource?.name;
                if (!finding || !resourceId) {
                    this.options.logger.warn('Skipped a Security Command Center finding without a resource', { checkId, finding: finding?.name });
                    continue;
                }
                if (!results.has(resourceId)) results.set(resourceId, { resourceId, passed: false, detail: failureDetail(finding) });
                const at = detectedAt(finding);
                if (at && (oldest === null || at < oldest)) oldest = at;
            }
            return { kind: 'checked', results: [...results.values()], evaluatedAt: oldest };
        }
        return this.detectorVerdict(checkId, parent);
    }

    /** Every ACTIVE finding of the category under the parent, across the API's pages. */
    private async activeFindings(checkId: string, parent: string): Promise<FindingResult[]> {
        const request = {
            parent: `${parent}/sources/-/locations/${this.options.location}`,
            filter: `category="${checkId}" AND state="ACTIVE"`,
            pageSize: PAGE_SIZE
        };
        const found: FindingResult[] = [];
        const pages = this.options.clients.securityCenter.listFindingsAsync(request, { ...this.options.clients.callOptions, autoPaginate: false });
        for await (const result of pages as AsyncIterable<FindingResult>) {
            const finding = result.finding;
            if (!finding || finding.category !== checkId || finding.state !== 'ACTIVE') continue;
            // Only a finding that names its source as another service is left out; one that names none is counted.
            if (finding.parentDisplayName && finding.parentDisplayName !== SHA_SOURCE) continue;
            found.push(result);
        }
        return found;
    }

    /** No ACTIVE finding: the parent passes only when the detector is in effect there. */
    private async detectorVerdict(checkId: string, parent: ReadParent): Promise<ParentOutcome> {
        let service: SecurityCenterService;
        try {
            service = await this.shaService(parent.name);
        } catch (error) {
            return this.refused(error, parent, 'the Security Health Analytics settings');
        }
        const where = describeParent(parent.name);
        const serviceState = service.effectiveEnablementState ?? 'ENABLEMENT_STATE_UNSPECIFIED';
        if (serviceState !== 'ENABLED') {
            return { kind: 'not_assessed', reason: `Security Health Analytics is not in effect for ${where} (its effective state is ${serviceState}), so detector ${checkId} reports nothing there.` };
        }
        const detector = service.modules?.[checkId];
        if (!detector) {
            return {
                kind: 'not_assessed',
                reason: `Security Health Analytics offers no detector ${checkId} for ${where}: the detector is not part of the Security Command Center tier active there, or does not exist.`
            };
        }
        const detectorState = detector.effectiveEnablementState ?? 'ENABLEMENT_STATE_UNSPECIFIED';
        if (detectorState !== 'ENABLED') {
            return { kind: 'not_assessed', reason: `Detector ${checkId} is not in effect for ${where} (its effective state is ${detectorState}), so it reports nothing there.` };
        }
        return { kind: 'checked', results: [{ resourceId: `${RESOURCE_MANAGER}${parent.name}`, passed: true }], evaluatedAt: null };
    }

    private shaService(parent: string): Promise<SecurityCenterService> {
        let service = this.services.get(parent);
        if (!service) {
            // Only the detectors the parent's tier offers, each with its effective state.
            service = this.options.clients.management(`${parent}/locations/global/securityCenterServices/${SHA_SERVICE}`, { showEligibleModulesOnly: 'true' })
                .then(answer => answer as SecurityCenterService);
            // A failed read is not kept: the next control tries again.
            service.catch(() => this.services.delete(parent));
            this.services.set(parent, service);
        }
        return service;
    }

    /** A refusal Google gives for a reason the report can name; anything else is thrown and the item stays open. */
    private refused(error: unknown, parent: ReadParent, what: string): ParentOutcome {
        const where = describeParent(parent.name);
        const status = googleStatus(error);
        const detail = error instanceof GoogleRestError ? error.message : describeGoogleError(error);
        if (status === 'PERMISSION_DENIED' && !parent.root) {
            // Google answers the same for a resource that does not exist, so as not to reveal which.
            return { kind: 'not_assessed', reason: `${where} is outside the organisation, folders and projects this connector was installed to read, or does not exist (${detail}).` };
        }
        if (status === 'PERMISSION_DENIED') {
            return {
                kind: 'not_assessed',
                reason: `The connector's service account may not read ${what} of ${where} (${detail}). The Terraform module grants it `
                    + 'roles/securitycenter.findingsViewer and roles/securitycentermanagement.viewer there; run terraform apply again to restore them.'
            };
        }
        if (status === 'NOT_FOUND' || status === 'FAILED_PRECONDITION') {
            return { kind: 'not_assessed', reason: `Security Command Center cannot be read for ${where}: it is not activated there, or ${where} does not exist (${detail}).` };
        }
        throw error;
    }
}
