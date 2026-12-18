/**
 * Azure Resource Graph queries that read every row, across pages.
 *
 * Resource Graph answers at most 1,000 rows a page and continues with a
 * `$skipToken`, which it gives only when the result has a column it can page
 * on (every query here projects `id`). An answer that says it was truncated
 * without a token, or one limited to the first 10,000 subscriptions of a
 * management group, is incomplete: reading it as complete would report
 * resources as missing, so it is refused instead.
 */

import type { ResourceGraphClient } from '@azure/arm-resourcegraph';

/** Resource Graph's largest page. */
const PAGE_SIZE = 1000;
/** Resource Graph recommends groups of fewer than 300 subscriptions per query; its own example groups 100. */
export const SUBSCRIPTION_GROUP_SIZE = 100;

export class IncompleteResultError extends Error {
    constructor(message: string) {
        super(message);
        this.name = 'IncompleteResultError';
    }
}

/** Where a query runs: a management group, or a list of subscriptions. */
export type GraphScope = { managementGroup: string } | { subscriptions: string[] };

export function chunks<T>(values: T[], size: number): T[][] {
    const out: T[][] = [];
    for (let i = 0; i < values.length; i += size) out.push(values.slice(i, i + size));
    return out;
}

/** Every row the query returns in the scope. Subscription lists are queried in groups. */
export async function queryAll(client: ResourceGraphClient, query: string, scope: GraphScope): Promise<Array<Record<string, unknown>>> {
    const scopes = 'managementGroup' in scope
        ? [{ managementGroups: [scope.managementGroup] }]
        : chunks(scope.subscriptions, SUBSCRIPTION_GROUP_SIZE).map(subscriptions => ({ subscriptions }));
    const rows: Array<Record<string, unknown>> = [];
    for (const where of scopes) {
        let skipToken: string | undefined;
        do {
            let limitHit = false;
            const page = await client.resources({
                ...where,
                query,
                options: { resultFormat: 'objectArray', top: PAGE_SIZE, ...(skipToken ? { skipToken } : {}) }
            }, {
                onResponse: response => {
                    limitHit = response.headers.get('x-ms-tenant-subscription-limit-hit')?.toLowerCase() === 'true';
                }
            });
            if (limitHit) {
                throw new IncompleteResultError('Resource Graph read only the first 10,000 subscriptions of the management group. '
                    + 'Narrow the connector to fewer subscriptions (its subscriptionIds), or install one connector per management group below it.');
            }
            if (!Array.isArray(page.data)) throw new IncompleteResultError('Resource Graph answered without a row list');
            rows.push(...page.data as Array<Record<string, unknown>>);
            skipToken = page.skipToken || undefined;
            if (page.resultTruncated === 'true' && !skipToken) {
                throw new IncompleteResultError(`Resource Graph truncated the result of a query without a way to page on: ${query.replace(/\s+/g, ' ').slice(0, 200)}`);
            }
        } while (skipToken);
    }
    return rows;
}
