/**
 * The Azure Policy check engine: a check id is the name (a GUID) of a policy
 * definition, and its result is the latest compliance state of each resource
 * that definition evaluates in the target's scope, under every assignment of
 * it there.
 *
 * Reading:
 * - Compliant passes and NonCompliant fails. A resource assigned the
 *   definition more than once (directly and through an initiative, or at two
 *   scopes) fails when any assignment finds it non-compliant. Exempt, Unknown,
 *   Conflict and the other states mean Azure Policy did not decide: such a
 *   resource neither passes nor fails.
 * - States older than a few evaluation cycles are not read: Azure Policy
 *   evaluates every resource every 24 hours, so a state much older than that
 *   belongs to an assignment or resource that no longer exists.
 * - Each state carries the time Azure Policy evaluated it, so a reading says
 *   how fresh it is.
 *
 * Re-checking: Azure Policy starts an evaluation scan on request, for a whole
 * subscription or resource group (`policyStates/latest/triggerEvaluation`),
 * not for one definition and not for a management group. The engine asks for
 * a scan of each subscription in scope and has the runner read again after a
 * bounded wait; the scan runs asynchronously and Microsoft gives no duration
 * for it. Starting a scan needs
 * `Microsoft.PolicyInsights/policyStates/triggerEvaluation/action`, which
 * neither Reader nor Security Reader holds: the install grants it with a role
 * of its own, and without it a fresh evaluation is `unavailable`.
 */

import type { PolicyState } from '@azure/arm-policyinsights';
import { createPipelineRequest } from '@azure/core-rest-pipeline';
import type {
    CheckEngine, CheckReading, CheckScope, FreshEvaluation, Logger, ResourceResult
} from '@complytrain/control-connector-core';
import type { AzureClients } from './azure-clients.ts';
import { GUID, describeScope, resolveScope, type EffectiveScope, type InstallScope, type SubscriptionResolver } from './scope.ts';

export const POLICY_ENGINE = 'azure-policy';

/** Two missed 24-hour evaluation cycles and then some. */
const LOOKBACK_MS = 3 * 24 * 60 * 60 * 1000;
const TRIGGER_API_VERSION = '2024-10-01';
const DETAIL_MAX_CHARS = 500;

export interface PolicyEngineOptions {
    clients: AzureClients;
    installScope: InstallScope;
    resolver: SubscriptionResolver;
    /** Whether the install granted the right to start evaluation scans. */
    evaluationAllowed: boolean;
    /** How long after requesting a scan the result is read. */
    recheckWaitMs: number;
    logger: Logger;
}

interface ResourceStates {
    compliant: PolicyState[];
    nonCompliant: PolicyState[];
    other: PolicyState[];
}

function shorten(text: string): string {
    return text.length <= DETAIL_MAX_CHARS ? text : `${text.slice(0, DETAIL_MAX_CHARS - 1)}…`;
}

function latest(states: PolicyState[]): Date | null {
    let at: Date | null = null;
    for (const state of states) {
        if (state.timestamp && (at === null || state.timestamp > at)) at = state.timestamp;
    }
    return at;
}

function failureDetail(states: PolicyState[]): string {
    const assignments = [...new Set(states.map(s => `${s.policyAssignmentName ?? 'an assignment'}${s.policyDefinitionAction ? ` (${s.policyDefinitionAction})` : ''}`))].sort();
    return shorten(`Azure Policy finds the resource non-compliant under ${assignments.length === 1 ? 'assignment' : 'assignments'} ${assignments.join(', ')}.`);
}

/** The message of an Azure Resource Manager error body, or the start of whatever came back. */
function errorOf(body: string | undefined): { code: string; message: string } {
    try {
        const error = (JSON.parse(body ?? '') as { error?: { code?: string; message?: string } }).error;
        if (error?.code) return { code: error.code, message: error.message ?? '' };
    } catch {
        // Not JSON: reported as text below.
    }
    return { code: 'Unknown', message: (body ?? '').slice(0, 200) };
}

export class PolicyEngine implements CheckEngine {
    readonly name = POLICY_ENGINE;
    private readonly options: PolicyEngineOptions;

    constructor(options: PolicyEngineOptions) {
        this.options = options;
    }

    supports(checkId: string): boolean {
        return GUID.test(checkId);
    }

    async read(checkId: string, scope: CheckScope, _notBefore: Date | null): Promise<CheckReading> {
        // Only the latest state of each resource is kept, so a reading after a
        // requested scan is simply what Azure Policy has by then; each state's
        // timestamp says when it was evaluated.
        const resolved = await resolveScope(this.options.installScope, scope.dimensions, this.options.resolver);
        if (!resolved.inScope) return { results: [], sourceEvaluatedAt: null, notAssessedReason: resolved.reason };

        const byResource = new Map<string, ResourceStates>();
        const allowed = resolved.scope.subscriptions === null ? null : new Set(resolved.scope.subscriptions);
        for (const state of await this.states(checkId, resolved.scope)) {
            if (state.policyDefinitionName?.toLowerCase() !== checkId.toLowerCase() || !state.resourceId) continue;
            if (allowed !== null && (!state.subscriptionId || !allowed.has(state.subscriptionId.toLowerCase()))) continue;
            const resourceId = state.resourceId.toLowerCase();
            const states = byResource.get(resourceId) ?? { compliant: [], nonCompliant: [], other: [] };
            if (state.complianceState === 'Compliant') states.compliant.push(state);
            else if (state.complianceState === 'NonCompliant') states.nonCompliant.push(state);
            else states.other.push(state);
            byResource.set(resourceId, states);
        }

        const results: ResourceResult[] = [];
        const undetermined = new Map<string, number>();
        let oldest: Date | null = null;
        for (const [resourceId, states] of byResource) {
            let evaluatedAt: Date | null;
            if (states.nonCompliant.length > 0) {
                results.push({ resourceId, passed: false, detail: failureDetail(states.nonCompliant) });
                evaluatedAt = latest(states.nonCompliant);
            } else if (states.compliant.length > 0) {
                results.push({ resourceId, passed: true });
                evaluatedAt = latest(states.compliant);
            } else {
                for (const key of new Set(states.other.map(s => s.complianceState ?? 'Unknown'))) undetermined.set(key, (undetermined.get(key) ?? 0) + 1);
                continue;
            }
            if (evaluatedAt && (oldest === null || evaluatedAt < oldest)) oldest = evaluatedAt;
        }
        results.sort((a, b) => a.resourceId.localeCompare(b.resourceId));
        if (results.length > 0) return { results, sourceEvaluatedAt: oldest };
        return { results, sourceEvaluatedAt: null, notAssessedReason: this.whyNothing(checkId, resolved.scope, undetermined) };
    }

    async requestFresh(checkIds: string[], scope: CheckScope): Promise<FreshEvaluation> {
        const log = this.options.logger;
        if (!this.options.evaluationAllowed) {
            log.info('The install did not grant the right to start Azure Policy evaluation scans; the re-check reports Azure Policy\'s latest states', { checkIds });
            return { mode: 'unavailable' };
        }
        const resolved = await resolveScope(this.options.installScope, scope.dimensions, this.options.resolver);
        if (!resolved.inScope) return { mode: 'unavailable' };

        const subscriptions = resolved.scope.subscriptions ?? [...await this.options.resolver.all()].sort();
        let requested = 0;
        const notPossible: Array<{ subscription: string; reason: string }> = [];
        for (const subscription of subscriptions) {
            const client = this.options.clients.policyInsights;
            const response = await client.sendRequest(createPipelineRequest({
                url: `${client.$host}/subscriptions/${subscription}/providers/Microsoft.PolicyInsights/policyStates/latest/triggerEvaluation?api-version=${TRIGGER_API_VERSION}`,
                method: 'POST'
            }));
            // 202: the scan started, or one already running answers with its own status address.
            if (response.status === 202 || response.status === 200) {
                requested++;
                continue;
            }
            const error = errorOf(response.bodyAsText ?? undefined);
            notPossible.push({ subscription, reason: `HTTP ${response.status} ${error.code}: ${error.message}` });
        }

        if (notPossible.length > 0) log.warn('Azure Policy could not be asked to evaluate some subscriptions', { checkIds, notPossible });
        if (requested === 0) {
            log.info('Fresh evaluation not possible; the re-check reports Azure Policy\'s latest states', {
                checkIds, reason: subscriptions.length === 0 ? 'no subscription in scope' : 'every request was refused'
            });
            return { mode: 'unavailable' };
        }
        const readAfter = new Date(Date.now() + this.options.recheckWaitMs);
        log.info('Fresh evaluation requested from Azure Policy', { checkIds, subscriptions: requested, readAfter: readAfter.toISOString() });
        return { mode: 'after', readAfter };
    }

    /** The definition's latest states in scope: one query for a management group, one per subscription otherwise. */
    private async states(checkId: string, scope: EffectiveScope): Promise<PolicyState[]> {
        const queryOptions = {
            // The name was checked to be a GUID by supports(), so it cannot break out of the string.
            filter: `policyDefinitionName eq '${checkId}'`,
            from: new Date(Date.now() - LOOKBACK_MS)
        };
        const policyStates = this.options.clients.policyInsights.policyStates;
        const pages = scope.subscriptions === null
            ? [policyStates.listQueryResultsForManagementGroup('latest', scope.managementGroupId, { queryOptions })]
            : scope.subscriptions.map(subscription => policyStates.listQueryResultsForSubscription('latest', subscription, { queryOptions }));
        const states: PolicyState[] = [];
        for (const iterator of pages) {
            for await (const state of iterator) states.push(state);
        }
        return states;
    }

    private whyNothing(checkId: string, scope: EffectiveScope, undetermined: Map<string, number>): string {
        const where = describeScope(scope);
        if (undetermined.size > 0) {
            const counts = [...undetermined].map(([state, n]) => `${n} as ${state}`).join(', ');
            return `Azure Policy did not decide on any resource in ${where} for policy definition ${checkId}: it reports ${counts}.`;
        }
        return `Azure Policy has no recent compliance state for policy definition ${checkId} in ${where}: the definition is not assigned there, `
            + 'nothing it checks exists there, or it has not been evaluated there yet.';
    }
}
