/**
 * The Defender for Cloud check engine: a check id is the assessment key of a
 * Defender for Cloud recommendation (a GUID), and its result is that
 * recommendation's assessments of the resources in the target's scope.
 *
 * Reading:
 * - Assessments are read from Azure Resource Graph (`securityresources`,
 *   type `microsoft.security/assessments`), which answers for a whole
 *   management group in one query, rather than subscription by subscription
 *   from the Security REST API.
 * - Healthy passes and Unhealthy fails. NotApplicable means Defender for
 *   Cloud did not examine the resource (the recommendation's policy is off for
 *   it, the resource is not of the kind it checks, ...): such a resource
 *   neither passes nor fails.
 * - Only resources of Azure count (their id is an Azure resource id). Defender
 *   for Cloud also assesses AWS and GCP resources through its multicloud
 *   connectors; those are read by the AWS and GCP connectors.
 * - No assessment at all is NOT ASSESSED, never passed, with the reason.
 *
 * Re-checking: Defender for Cloud has no API that evaluates a recommendation
 * on request. Microsoft documents that recommendations are evaluated at
 * intervals "from every few minutes to every few days", and that a remediated
 * resource's status takes "several minutes" to update. A fresh evaluation is
 * therefore `unavailable`, and a re-check reports what Defender for Cloud has.
 * Its assessments say when their status last changed, not when they were last
 * evaluated, so no source evaluation time is reported.
 */

import type {
    CheckEngine, CheckReading, CheckScope, FreshEvaluation, Logger, ResourceResult
} from '@complytrain/control-connector-core';
import type { AzureClients } from './azure-clients.ts';
import { queryAll, type GraphScope } from './resource-graph.ts';
import { GUID, describeScope, resolveScope, type EffectiveScope, type InstallScope, type SubscriptionResolver } from './scope.ts';

export const DEFENDER_ENGINE = 'defender-for-cloud';

const DETAIL_MAX_CHARS = 500;

export interface DefenderEngineOptions {
    clients: AzureClients;
    installScope: InstallScope;
    resolver: SubscriptionResolver;
    logger: Logger;
}

interface AssessmentStatus {
    code?: string;
    cause?: string;
    description?: string;
    statusChangeDate?: string;
}

interface Assessment {
    resourceId: string;
    status: AssessmentStatus;
    displayName: string | null;
}

function shorten(text: string): string {
    return text.length <= DETAIL_MAX_CHARS ? text : `${text.slice(0, DETAIL_MAX_CHARS - 1)}…`;
}

function record(value: unknown): Record<string, unknown> {
    return typeof value === 'object' && value !== null && !Array.isArray(value) ? value as Record<string, unknown> : {};
}

function text(value: unknown): string | undefined {
    return typeof value === 'string' && value.length > 0 ? value : undefined;
}

export function graphScope(scope: EffectiveScope): GraphScope {
    return scope.subscriptions === null ? { managementGroup: scope.managementGroupId } : { subscriptions: scope.subscriptions };
}

/**
 * The resource an assessment is about, lower case so the same resource reads
 * the same from every engine (Azure resource ids are case-insensitive, and
 * Azure itself returns them in either case). The Security API's current
 * version names the field `id`; Resource Graph rows written by older versions
 * name it `Id`. Failing both, the assessment's own id ends in
 * `/providers/Microsoft.Security/assessments/<key>` under the resource's id.
 */
export function assessedResource(row: Record<string, unknown>): string | null {
    const details = record(record(row['properties'])['resourceDetails']);
    const named = text(details['id']) ?? text(details['Id']);
    const fromId = text(row['id'])?.replace(/\/providers\/Microsoft\.Security\/assessments\/[^/]+$/i, '');
    const id = named ?? fromId;
    return id ? id.toLowerCase() : null;
}

function failureDetail(assessment: Assessment): string {
    const { status } = assessment;
    const parts = [status.description ?? assessment.displayName ?? 'Unhealthy'];
    if (status.cause) parts.push(`(${status.cause})`);
    if (status.statusChangeDate) parts.push(`Unhealthy since ${status.statusChangeDate}.`);
    return shorten(parts.join(' '));
}

export class DefenderEngine implements CheckEngine {
    readonly name = DEFENDER_ENGINE;
    private readonly options: DefenderEngineOptions;

    constructor(options: DefenderEngineOptions) {
        this.options = options;
    }

    supports(checkId: string): boolean {
        return GUID.test(checkId);
    }

    async read(checkId: string, scope: CheckScope, _notBefore: Date | null): Promise<CheckReading> {
        // Defender for Cloud keeps only each assessment's current state, so
        // there is nothing older or newer to choose between.
        const resolved = await resolveScope(this.options.installScope, scope.dimensions, this.options.resolver);
        if (!resolved.inScope) return { results: [], sourceEvaluatedAt: null, notAssessedReason: resolved.reason };

        const allowed = resolved.scope.subscriptions === null ? null : new Set(resolved.scope.subscriptions);
        const rows = await queryAll(this.options.clients.resourceGraph, [
            'securityresources',
            '| where type == \'microsoft.security/assessments\'',
            // The key was checked to be a GUID by supports(), so it cannot break out of the string.
            `| where name =~ '${checkId}'`,
            '| project id, name, subscriptionId, properties'
        ].join('\n'), graphScope(resolved.scope));

        const assessments = new Map<string, Assessment>();
        let otherClouds = 0;
        for (const row of rows) {
            if (text(row['name'])?.toLowerCase() !== checkId.toLowerCase()) continue;
            const resourceId = assessedResource(row);
            if (resourceId === null) {
                this.options.logger.warn('Skipped a Defender for Cloud assessment without a resource', { checkId, assessmentId: row['id'] });
                continue;
            }
            if (!resourceId.startsWith('/subscriptions/')) {
                otherClouds++;
                continue;
            }
            const subscription = text(row['subscriptionId'])?.toLowerCase();
            if (allowed !== null && (!subscription || !allowed.has(subscription))) continue;
            const properties = record(row['properties']);
            const candidate: Assessment = { resourceId, status: record(properties['status']) as AssessmentStatus, displayName: text(properties['displayName']) ?? null };
            const current = assessments.get(resourceId);
            // A resource has one assessment per recommendation; should two ever be read, the failure wins.
            if (!current || (candidate.status.code === 'Unhealthy' && current.status.code !== 'Unhealthy')) assessments.set(resourceId, candidate);
        }

        const results: ResourceResult[] = [];
        const undetermined = new Map<string, number>();
        for (const assessment of assessments.values()) {
            const code = assessment.status.code ?? 'Unknown';
            if (code === 'Healthy') results.push({ resourceId: assessment.resourceId, passed: true });
            else if (code === 'Unhealthy') results.push({ resourceId: assessment.resourceId, passed: false, detail: failureDetail(assessment) });
            else {
                const key = assessment.status.cause ? `${code} (${assessment.status.cause})` : code;
                undetermined.set(key, (undetermined.get(key) ?? 0) + 1);
            }
        }
        results.sort((a, b) => a.resourceId.localeCompare(b.resourceId));
        if (results.length > 0) return { results, sourceEvaluatedAt: null };
        return { results, sourceEvaluatedAt: null, notAssessedReason: this.whyNothing(checkId, resolved.scope, undetermined, otherClouds) };
    }

    async requestFresh(checkIds: string[], scope: CheckScope): Promise<FreshEvaluation> {
        this.options.logger.info('Defender for Cloud cannot be asked to evaluate a recommendation again; the re-check reports its latest assessments', {
            checkIds, targetCode: scope.targetCode
        });
        return { mode: 'unavailable' };
    }

    private whyNothing(checkId: string, scope: EffectiveScope, undetermined: Map<string, number>, otherClouds: number): string {
        const where = describeScope(scope);
        if (undetermined.size > 0) {
            const counts = [...undetermined].map(([status, n]) => `${n} as ${status}`).join(', ');
            return `Defender for Cloud did not examine any resource in ${where} for recommendation ${checkId}: it reports ${counts}.`;
        }
        if (otherClouds > 0) {
            return `Defender for Cloud assesses recommendation ${checkId} in ${where} only on resources outside Azure (${otherClouds}), which this connector does not report.`;
        }
        return `Defender for Cloud has no assessment of recommendation ${checkId} in ${where}: nothing it checks exists there, `
            + 'the recommendation does not exist or is not enabled there, or it has not been evaluated there yet.';
    }
}
