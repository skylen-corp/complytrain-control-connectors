/**
 * The Security Command Center check engine: a check id is a Security Health
 * Analytics finding category (`OPEN_FIREWALL`, `MFA_NOT_ENFORCED`), and its
 * result is one examined resource per asset the detector examines in the
 * target's folders and projects, each failing or passing.
 *
 * First, the install's Security Command Center activation must offer the
 * detector at all (activation.ts): a detector that exists only for an
 * organization-level activation, or that needs the Standard-legacy tier on
 * the parent organisation of a project-level activation, writes no finding
 * where it is not offered, so it is NOT ASSESSED there without reading.
 *
 * Reading, per parent (`organizations/…`, `folders/…` or `projects/…`):
 * - The detector must be in effect there. Security Center Management gives
 *   the effective state of Security Health Analytics and of each of its
 *   detectors, which already accounts for the Security Command Center tier
 *   active there; both must be ENABLED. Otherwise the parent is NOT
 *   ASSESSED, never passed, and the report says why.
 * - The failures: the ACTIVE findings of the category, listed through
 *   Security Command Center API v2 (every source, the install's findings
 *   location). A finding from another source that shares the category (its
 *   `parentDisplayName` names another service) is not counted. Security
 *   Health Analytics writes a finding only for a resource that fails its
 *   check, and sets it INACTIVE once the resource is fixed, deleted, or the
 *   detector is turned off; a muted finding still fails (muting hides it, it
 *   does not fix the resource), and says it was muted.
 * - The examined resources: Cloud Asset Inventory's searchAllResources lists
 *   the resources of the asset types the findings reference documents for
 *   the detector, narrowed where the catalogue says how (asset-counting.ts).
 *   searchAllResources, rather than ListAssets, because it covers every type
 *   the detectors name (ListAssets returns only zonal disks and only regional
 *   backend services), takes a query, and has four times ListAssets' quota.
 * - Each listed resource is one result: failing when an ACTIVE finding names
 *   it, passing otherwise. A finding whose resource the list does not hold
 *   (created since the inventory was indexed, or named in a way that does not
 *   match) still fails, as one more examined resource, and says so.
 *   Nothing listed and nothing failing is NOT ASSESSED: nothing to examine.
 *
 * Where the catalogue records that the count includes resources the detector
 * does not examine (its caveat), the reading carries that as its note, which
 * the runner sends as the report's conclusion, passes included.
 *
 * Re-checking: none. Security Health Analytics scans on its own schedule
 * (batch scans daily on Premium and Enterprise, every 48 hours on Standard,
 * plus real-time scans of some detectors when an asset changes) and has no
 * API to start a scan. A re-check therefore reports the latest findings at
 * once, and the engine never asks the runner to wait.
 */

import type {
    CheckEngine, CheckReading, CheckScope, FreshEvaluation, Logger, ResourceResult
} from '@complytrain/control-connector-core';
import { unavailableReason, type Availability, type SccActivation } from './activation.ts';
import { assetKeys, findingKeys, meetsConditions, projectNumber, type AssetCounting } from './asset-counting.ts';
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
/** searchAllResources caps a page at 500. */
const SEARCH_PAGE_SIZE = 500;
/** The search fields used: names and ancestry for matching and scope, the resource itself for its `id` and for narrowing. */
const SEARCH_READ_MASK = 'name,assetType,project,folders,versionedResources';
/** A finding serialises to under 2000 characters with its resource name and check. */
const DETAIL_MAX_CHARS = 1200;
const RESOURCE_MANAGER = '//cloudresourcemanager.googleapis.com/';

export interface SecurityCommandCenterEngineOptions {
    clients: GoogleClients;
    /** Per category, the assets its detector examines: the catalogue's `counting`. */
    counting: ReadonlyMap<string, AssetCounting>;
    /** Per category, which activation offers its detector: the catalogue's `availability`. */
    availability: ReadonlyMap<string, Availability>;
    /** How Security Command Center is activated where the install reads. */
    activation: SccActivation;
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
    resource?: {
        name?: string | null;
        gcpMetadata?: { project?: string | null; folders?: Array<{ resourceFolder?: string | null }> | null } | null;
    } | null;
}

/** A searchAllResources result, the fields used here. */
interface ResourceSearchResult {
    name?: string;
    project?: string;
    folders?: string[];
    versionedResources?: Array<{ version?: string; resource?: Record<string, unknown> }>;
}

interface SearchAllResourcesResponse {
    results?: ResourceSearchResult[];
    nextPageToken?: string;
}

/** The resources a detector examines under one parent. */
interface Inventory {
    /** Asset names, in the order listed. */
    names: string[];
    /** Every key an asset is known by, to its name. */
    byKey: Map<string, string>;
    /** Listed, but outside the folder the target names. */
    outsideFolder: number;
    /** Narrowed route: listed without a representation to narrow by, so counted. */
    unrepresented: number;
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

/** Why a resource failed, then what the reader must know about counting it; the description gives way when space is short. */
function failureDetail(finding: Finding, notes: string[]): string {
    const parts = [finding.description?.trim() || `Security Health Analytics reports ${finding.category ?? 'a finding'}.`];
    if (finding.mute === 'MUTED') parts.push('The finding is muted in Security Command Center.');
    const reason = parts.join(' ');
    if (notes.length === 0) return shorten(reason);
    const after = notes.join(' ');
    const room = DETAIL_MAX_CHARS - after.length - 1;
    if (room < 40) return shorten(`${reason} ${after}`);
    return `${reason.length <= room ? reason : `${reason.slice(0, room - 1)}…`} ${after}`;
}

function listTypes(types: string[]): string {
    return types.length <= 3 ? types.join(', ') : `${types.slice(0, 3).join(', ')} and ${types.length - 3} more asset types`;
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

    /** A category the catalogue says how to count; the catalogue gives every one of its checks that. */
    supports(checkId: string): boolean {
        return CATEGORY.test(checkId) && this.options.counting.has(checkId) && this.options.availability.has(checkId);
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
        // A detector the activation does not offer writes no finding, so every resource would pass: nothing is read.
        const unavailable = unavailableReason(checkId, this.options.availability.get(checkId) as Availability, this.options.activation);
        if (unavailable !== null) return { results: [], sourceEvaluatedAt: null, notAssessedReason: unavailable };

        const counting = this.options.counting.get(checkId) as AssetCounting;
        const byResource = new Map<string, ResourceResult>();
        const reasons: string[] = [];
        let oldest: Date | null = null;
        for (const parent of resolved.scope.parents) {
            const outcome = await this.readParent(checkId, counting, parent, resolved.scope.folderId);
            if (outcome.kind === 'not_assessed') {
                reasons.push(outcome.reason);
                continue;
            }
            for (const result of outcome.results) {
                // A resource under two of the install's roots (a listed project inside a listed folder) counts once, failing if either says so.
                const earlier = byResource.get(result.resourceId);
                if (!earlier || (earlier.passed && !result.passed)) byResource.set(result.resourceId, result);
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
            // A finding says when its resource was last found failing; nothing says when a passing one was last scanned.
            return {
                results,
                sourceEvaluatedAt: results.some(r => r.passed) ? null : oldest,
                ...(counting.caveat ? { note: `How this control is counted: ${counting.caveat}` } : {})
            };
        }
        return { results, sourceEvaluatedAt: null, notAssessedReason: reasons.join(' ') };
    }

    private async readParent(checkId: string, counting: AssetCounting, parent: ReadParent, folderId: string | null): Promise<ParentOutcome> {
        const where = describeParent(parent.name);
        const inEffect = await this.detectorInEffect(checkId, parent);
        if (inEffect !== null) return inEffect;

        let findings: FindingResult[];
        try {
            findings = await this.activeFindings(checkId, parent.name);
        } catch (error) {
            return this.refused(error, parent, 'the Security Command Center findings');
        }
        let inventory: Inventory;
        try {
            inventory = await this.inventory(counting, parent.name, folderId);
        } catch (error) {
            return this.inventoryRefused(error, parent, counting);
        }

        const failures = folderId === null
            ? findings
            : findings.filter(r => (r.resource?.gcpMetadata?.folders ?? []).some(f => f.resourceFolder === `${RESOURCE_MANAGER}folders/${folderId}`));
        if (failures.length === 0 && inventory.names.length === 0 && (findings.length > 0 || inventory.outsideFolder > 0)) {
            return { kind: 'not_assessed', reason: `The target names folder ${folderId} and ${where}, but the project lies outside that folder.` };
        }
        if (inventory.unrepresented > 0) {
            this.options.logger.warn('Cloud Asset Inventory returned resources without their representation; they are counted without narrowing', {
                checkId, parent: parent.name, resources: inventory.unrepresented
            });
        }

        const results = new Map<string, ResourceResult>(inventory.names.map(name => [name, { resourceId: name, passed: true }]));
        let oldest: Date | null = null;
        for (const { finding, resource } of failures) {
            const named = finding?.resourceName || resource?.name;
            if (!finding || !named) {
                this.options.logger.warn('Skipped a Security Command Center finding without a resource', { checkId, finding: finding?.name });
                continue;
            }
            const number = projectNumber(resource?.gcpMetadata?.project);
            const asset = findingKeys(named, number).map(key => inventory.byKey.get(key)).find(name => name !== undefined);
            const notes = asset !== undefined ? [] : [
                `Cloud Asset Inventory did not list this resource among the ${listTypes(counting.types)} in ${where}; it is counted as one more examined resource.`
            ];
            const resourceId = asset ?? named;
            if (results.get(resourceId)?.passed !== false) results.set(resourceId, { resourceId, passed: false, detail: failureDetail(finding, notes) });
            const at = detectedAt(finding);
            if (at && (oldest === null || at < oldest)) oldest = at;
        }
        if (results.size === 0) {
            const examined = counting.narrowing ? `${listTypes(counting.types)} that detector ${checkId} examines (${counting.narrowing.description})` : listTypes(counting.types);
            return { kind: 'not_assessed', reason: `Cloud Asset Inventory holds no ${examined} in ${where}${folderId ? ` under folder ${folderId}` : ''}, so there is nothing to examine.` };
        }
        return { kind: 'checked', results: [...results.values()], evaluatedAt: oldest };
    }

    /** The resources of the check's asset types under the parent, narrowed as the catalogue says, across the API's pages. */
    private async inventory(counting: AssetCounting, parent: string, folderId: string | null): Promise<Inventory> {
        const inventory: Inventory = { names: [], byKey: new Map(), outsideFolder: 0, unrepresented: 0 };
        const where = counting.narrowing?.where;
        const seen = new Set<string>();
        let pageToken: string | undefined;
        do {
            const answer = await this.options.clients.cloudAsset(`${parent}:searchAllResources`, {
                assetTypes: counting.types,
                pageSize: String(SEARCH_PAGE_SIZE),
                readMask: SEARCH_READ_MASK,
                ...(counting.narrowing?.query ? { query: counting.narrowing.query } : {}),
                ...(pageToken ? { pageToken } : {})
            }) as SearchAllResourcesResponse;
            for (const asset of answer.results ?? []) {
                if (!asset.name || seen.has(asset.name)) continue;
                seen.add(asset.name);
                if (folderId !== null && !(asset.folders ?? []).includes(`folders/${folderId}`)) {
                    inventory.outsideFolder++;
                    continue;
                }
                const representations = (asset.versionedResources ?? []).flatMap(v => v.resource ? [v.resource] : []);
                if (where) {
                    if (representations.length === 0) {
                        inventory.unrepresented++;
                    } else if (!representations.some(r => meetsConditions(where, r))) {
                        continue;
                    }
                }
                const id = representations.map(r => r['id']).find(v => typeof v === 'string' || typeof v === 'number');
                for (const key of assetKeys(asset.name, projectNumber(asset.project), id === undefined ? null : String(id))) {
                    if (!inventory.byKey.has(key)) inventory.byKey.set(key, asset.name);
                }
                inventory.names.push(asset.name);
            }
            const next = answer.nextPageToken || undefined;
            if (next !== undefined && next === pageToken) throw new Error(`Cloud Asset Inventory returned the same page token twice for ${parent}`);
            pageToken = next;
        } while (pageToken !== undefined);
        return inventory;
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

    /** Null when the detector is in effect for the parent; otherwise why it is not. */
    private async detectorInEffect(checkId: string, parent: ReadParent): Promise<ParentOutcome | null> {
        let service: SecurityCenterService;
        try {
            service = await this.shaService(parent.name);
        } catch (error) {
            return this.refused(error, parent, 'the Security Health Analytics settings');
        }
        const where = describeParent(parent.name);
        const serviceState = service.effectiveEnablementState ?? 'ENABLEMENT_STATE_UNSPECIFIED';
        if (serviceState !== 'ENABLED') {
            return { kind: 'not_assessed', reason: `Security Health Analytics is not in effect for ${where} (its effective state is ${serviceState}), so detector ${checkId} examines nothing there.` };
        }
        const detector = service.modules?.[checkId];
        if (!detector) {
            return {
                kind: 'not_assessed',
                reason: `Security Health Analytics' settings for ${where} list no detector ${checkId}: the detector is not part of the Security Command Center tier active there, `
                    + 'does not exist, or takes its configuration from a parent that was not returned.'
            };
        }
        const detectorState = detector.effectiveEnablementState ?? 'ENABLEMENT_STATE_UNSPECIFIED';
        if (detectorState !== 'ENABLED') {
            return { kind: 'not_assessed', reason: `Detector ${checkId} is not in effect for ${where} (its effective state is ${detectorState}), so it examines nothing there.` };
        }
        return null;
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

    /** A refusal of the asset search the report can name; anything else is thrown and the item stays open. */
    private inventoryRefused(error: unknown, parent: ReadParent, counting: AssetCounting): ParentOutcome {
        const where = describeParent(parent.name);
        const status = error instanceof GoogleRestError ? error.status : null;
        const detail = error instanceof GoogleRestError ? error.message : describeGoogleError(error);
        if (status === 'PERMISSION_DENIED' && !parent.root) {
            return { kind: 'not_assessed', reason: `${where} is outside the organisation, folders and projects this connector was installed to read, or does not exist (${detail}).` };
        }
        if (status === 'PERMISSION_DENIED') {
            return {
                kind: 'not_assessed',
                reason: `The connector's service account may not search the Cloud Asset Inventory of ${where} (${detail}). The Terraform module grants it `
                    + 'roles/cloudasset.viewer there and enables the Cloud Asset API in its host project; run terraform apply again to restore them.'
            };
        }
        if (status === 'INVALID_ARGUMENT') {
            return {
                kind: 'not_assessed',
                reason: `Cloud Asset Inventory refused to search ${listTypes(counting.types)} in ${where} (${detail}); a newer release of the connector names the types it accepts.`
            };
        }
        if (status === 'NOT_FOUND') return { kind: 'not_assessed', reason: `Cloud Asset Inventory cannot be searched for ${where}: it does not exist (${detail}).` };
        throw error;
    }
}
