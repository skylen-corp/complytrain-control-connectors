/**
 * What the connector may read: the install's scope (its management group,
 * narrowed by subscriptionIds), narrowed again by the dimensions of the target
 * a work item is bound to (`azure_management_group`, `azure_subscription`).
 *
 * Each level only narrows. A target outside the install's scope is never
 * read, whatever ComplyTrain asks: the customer's install parameters are the
 * boundary.
 */

import type { ResourceGraphClient } from '@azure/arm-resourcegraph';
import { queryAll } from './resource-graph.ts';

/** Target dimensions the connector understands. */
export const DIMENSIONS = {
    managementGroup: 'azure_management_group',
    subscription: 'azure_subscription'
} as const;

export const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
/** A management group id: letters, digits, hyphens, underscores, periods and parentheses, at most 90, not ending in a period. */
const MANAGEMENT_GROUP_ID = /^[A-Za-z0-9_().-]{0,89}[A-Za-z0-9_()-]$/;

export interface InstallScope {
    managementGroupId: string;
    /** Lower case. Empty means every subscription under the management group. */
    subscriptionIds: string[];
}

export class ScopeError extends Error {
    constructor(message: string) {
        super(message);
        this.name = 'ScopeError';
    }
}

/** The install parameters as the template passes them: a management group id and comma-separated subscription ids. */
export function parseInstallScope(raw: { managementGroupId?: string; subscriptionIds?: string }): InstallScope {
    const managementGroupId = raw.managementGroupId?.trim() ?? '';
    if (!MANAGEMENT_GROUP_ID.test(managementGroupId)) throw new ScopeError(`Management group id "${managementGroupId}" is not valid`);
    const subscriptionIds = (raw.subscriptionIds ?? '').split(',').map(v => v.trim().toLowerCase()).filter(v => v.length > 0);
    for (const id of subscriptionIds) {
        if (!GUID.test(id)) throw new ScopeError(`Subscription id "${id}" is not valid`);
    }
    return { managementGroupId, subscriptionIds: [...new Set(subscriptionIds)] };
}

/** What one read may cover. `null` means every subscription under the install's management group. */
export interface EffectiveScope {
    managementGroupId: string;
    subscriptions: string[] | null;
}

export type ScopeResolution =
    | { inScope: true; scope: EffectiveScope }
    | { inScope: false; reason: string };

/**
 * The subscriptions under a management group, nested groups included, as
 * Resource Graph sees them from the install's management group. A group that
 * is not under the install's group has none.
 */
export class SubscriptionResolver {
    private readonly resourceGraph: ResourceGraphClient;
    private readonly installGroup: string;
    private readonly ttlMs: number;
    private readonly cache = new Map<string, { subscriptions: Set<string>; at: number }>();

    constructor(resourceGraph: ResourceGraphClient, installGroup: string, ttlMs = 15 * 60_000) {
        this.resourceGraph = resourceGraph;
        this.installGroup = installGroup;
        this.ttlMs = ttlMs;
    }

    async subscriptionsUnder(managementGroupId: string): Promise<Set<string>> {
        const key = managementGroupId.toLowerCase();
        const cached = this.cache.get(key);
        if (cached && Date.now() - cached.at < this.ttlMs) return cached.subscriptions;
        if (!MANAGEMENT_GROUP_ID.test(managementGroupId)) throw new ScopeError(`Management group id "${managementGroupId}" is not valid`);

        // Every subscription carries the chain of management groups above it, the
        // install's own group and the tenant root included.
        const rows = await queryAll(this.resourceGraph, [
            'resourcecontainers',
            '| where type =~ \'microsoft.resources/subscriptions\'',
            '| mv-expand ancestor = properties.managementGroupAncestorsChain',
            `| where tostring(ancestor.name) =~ '${managementGroupId}'`,
            '| project id, subscriptionId'
        ].join('\n'), { managementGroup: this.installGroup });
        const subscriptions = new Set<string>();
        for (const row of rows) {
            const id = typeof row['subscriptionId'] === 'string' ? row['subscriptionId'].toLowerCase() : null;
            if (id && GUID.test(id)) subscriptions.add(id);
        }
        this.cache.set(key, { subscriptions, at: Date.now() });
        return subscriptions;
    }

    /** Every subscription the install's management group holds. */
    async all(): Promise<Set<string>> {
        return this.subscriptionsUnder(this.installGroup);
    }
}

function intersect(current: Set<string> | null, next: Iterable<string>): Set<string> {
    const wanted = new Set(next);
    if (current === null) return wanted;
    return new Set([...current].filter(v => wanted.has(v)));
}

/**
 * The install's scope narrowed by a target's dimensions. A dimension value the
 * connector cannot use (a subscription id that is not one, say) puts the
 * target out of scope with the reason, rather than silently reading
 * everything.
 */
export async function resolveScope(
    install: InstallScope, dimensions: Record<string, string>, resolver: SubscriptionResolver
): Promise<ScopeResolution> {
    let subscriptions: Set<string> | null = install.subscriptionIds.length > 0 ? new Set(install.subscriptionIds) : null;

    const subscription = dimensions[DIMENSIONS.subscription];
    if (subscription !== undefined) {
        if (!GUID.test(subscription)) {
            return { inScope: false, reason: `The target's ${DIMENSIONS.subscription} "${subscription}" is not an Azure subscription id.` };
        }
        subscriptions = intersect(subscriptions, [subscription.toLowerCase()]);
    }
    const group = dimensions[DIMENSIONS.managementGroup];
    if (group !== undefined) {
        if (!MANAGEMENT_GROUP_ID.test(group)) {
            return { inScope: false, reason: `The target's ${DIMENSIONS.managementGroup} "${group}" is not a management group id.` };
        }
        if (group.toLowerCase() !== install.managementGroupId.toLowerCase()) subscriptions = intersect(subscriptions, await resolver.subscriptionsUnder(group));
    }
    // A subscription named by the target or the install must also be under the install's group.
    if (subscriptions !== null && install.subscriptionIds.length === 0) subscriptions = intersect(subscriptions, await resolver.all());

    if (subscriptions !== null && subscriptions.size === 0) {
        return {
            inScope: false,
            reason: `The target's subscriptions are outside the subscriptions this connector was installed to read (management group ${install.managementGroupId}`
                + `${install.subscriptionIds.length > 0 ? ' and its subscriptionIds' : ''}).`
        };
    }
    return {
        inScope: true,
        scope: { managementGroupId: install.managementGroupId, subscriptions: subscriptions === null ? null : [...subscriptions].sort() }
    };
}

export function describeScope(scope: EffectiveScope): string {
    if (scope.subscriptions === null) return `every subscription in management group ${scope.managementGroupId}`;
    return scope.subscriptions.length <= 5
        ? `subscription${scope.subscriptions.length === 1 ? '' : 's'} ${scope.subscriptions.join(', ')}`
        : `${scope.subscriptions.length} subscriptions`;
}
