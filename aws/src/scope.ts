/**
 * What the connector may read: the stack's scope (OrganizationalUnitIds,
 * AccountIds, Regions), narrowed by the dimensions of the target a work item
 * is bound to (`aws_account`, `aws_ou`, `region`).
 *
 * Each level only narrows. A target outside the stack's scope is never read,
 * whatever ComplyTrain asks: the customer's stack parameters are the boundary.
 */

import {
    paginateListAccountsForParent, paginateListOrganizationalUnitsForParent, type OrganizationsClient
} from '@aws-sdk/client-organizations';

/** Target dimensions the connector understands. */
export const DIMENSIONS = {
    account: 'aws_account',
    organizationalUnit: 'aws_ou',
    region: 'region'
} as const;

export const ACCOUNT_ID = /^\d{12}$/;
/** An organisational unit (`ou-…`) or the organisation's root (`r-…`). */
export const OU_ID = /^(ou-[0-9a-z]{4,32}-[a-z0-9]{8,32}|r-[0-9a-z]{4,32})$/;
export const REGION = /^[a-z]{2}(-[a-z]+)+-\d+$/;

export interface StackScope {
    organizationalUnitIds: string[];
    accountIds: string[];
    regions: string[];
}

export class ScopeError extends Error {
    constructor(message: string) {
        super(message);
        this.name = 'ScopeError';
    }
}

function list(raw: string | undefined, pattern: RegExp, what: string): string[] {
    const values = (raw ?? '').split(',').map(v => v.trim()).filter(v => v.length > 0);
    for (const value of values) {
        if (!pattern.test(value)) throw new ScopeError(`${what} "${value}" is not valid`);
    }
    return [...new Set(values)];
}

/** The stack parameters as the template passes them: comma-separated, empty meaning "all". */
export function parseStackScope(raw: { organizationalUnitIds?: string; accountIds?: string; regions?: string }): StackScope {
    return {
        organizationalUnitIds: list(raw.organizationalUnitIds, OU_ID, 'Organizational unit id'),
        accountIds: list(raw.accountIds, ACCOUNT_ID, 'Account id'),
        regions: list(raw.regions, REGION, 'Region')
    };
}

/** What one read may cover. `null` means "every one the stack can see". */
export interface EffectiveScope {
    accounts: string[] | null;
    regions: string[] | null;
}

export type ScopeResolution =
    | { inScope: true; scope: EffectiveScope }
    | { inScope: false; reason: string };

function intersect(current: Set<string> | null, next: Iterable<string>): Set<string> {
    const wanted = new Set(next);
    if (current === null) return wanted;
    return new Set([...current].filter(v => wanted.has(v)));
}

/**
 * The accounts under organisational units, nested units included. Only the
 * Organizations management account, or an account it delegated Organizations
 * administration to, may list them.
 */
export class AccountResolver {
    private readonly organizations: OrganizationsClient;
    private readonly ttlMs: number;
    private readonly cache = new Map<string, { accounts: Set<string>; at: number }>();

    constructor(organizations: OrganizationsClient, ttlMs = 15 * 60_000) {
        this.organizations = organizations;
        this.ttlMs = ttlMs;
    }

    async accountsUnder(ouIds: string[]): Promise<Set<string>> {
        const all = new Set<string>();
        for (const ouId of ouIds) {
            for (const account of await this.accountsUnderOne(ouId)) all.add(account);
        }
        return all;
    }

    private async accountsUnderOne(ouId: string): Promise<Set<string>> {
        const cached = this.cache.get(ouId);
        if (cached && Date.now() - cached.at < this.ttlMs) return cached.accounts;

        const accounts = new Set<string>();
        const queue = [ouId];
        try {
            while (queue.length > 0) {
                const parent = queue.shift() as string;
                for await (const page of paginateListAccountsForParent({ client: this.organizations }, { ParentId: parent })) {
                    for (const account of page.Accounts ?? []) if (account.Id) accounts.add(account.Id);
                }
                for await (const page of paginateListOrganizationalUnitsForParent({ client: this.organizations }, { ParentId: parent })) {
                    for (const unit of page.OrganizationalUnits ?? []) {
                        // The unit's id is also the last part of its ARN; AWS's own example answer carries only the ARN.
                        const id = unit.Id ?? unit.Arn?.split('/').pop();
                        if (id) queue.push(id);
                    }
                }
            }
        } catch (error) {
            const name = (error as { name?: string }).name ?? '';
            if (name === 'AccessDeniedException' || name === 'AWSOrganizationsNotInUseException') {
                throw new ScopeError(
                    `The connector cannot list the accounts in ${ouId} (${name}). Scoping by organisational unit needs an account `
                    + 'that may read AWS Organizations: the management account, or one it delegated Organizations administration to. '
                    + 'Grant that, or scope by AccountIds instead.');
            }
            if (name === 'ParentNotFoundException') throw new ScopeError(`Organizational unit ${ouId} does not exist in this organisation`);
            throw error;
        }
        this.cache.set(ouId, { accounts, at: Date.now() });
        return accounts;
    }
}

/**
 * The stack's scope narrowed by a target's dimensions. A dimension value the
 * connector cannot use (an account id that is not one, say) puts the target
 * out of scope with the reason, rather than silently reading everything.
 */
export async function resolveScope(
    stack: StackScope, dimensions: Record<string, string>, resolver: AccountResolver
): Promise<ScopeResolution> {
    let accounts: Set<string> | null = null;
    if (stack.organizationalUnitIds.length > 0) accounts = await resolver.accountsUnder(stack.organizationalUnitIds);
    if (stack.accountIds.length > 0) accounts = intersect(accounts, stack.accountIds);

    const account = dimensions[DIMENSIONS.account];
    if (account !== undefined) {
        if (!ACCOUNT_ID.test(account)) return { inScope: false, reason: `The target's ${DIMENSIONS.account} "${account}" is not an AWS account id.` };
        accounts = intersect(accounts, [account]);
    }
    const ou = dimensions[DIMENSIONS.organizationalUnit];
    if (ou !== undefined) {
        if (!OU_ID.test(ou)) return { inScope: false, reason: `The target's ${DIMENSIONS.organizationalUnit} "${ou}" is not an organizational unit id.` };
        accounts = intersect(accounts, await resolver.accountsUnder([ou]));
    }

    let regions: Set<string> | null = stack.regions.length > 0 ? new Set(stack.regions) : null;
    const region = dimensions[DIMENSIONS.region];
    if (region !== undefined) {
        if (!REGION.test(region)) return { inScope: false, reason: `The target's ${DIMENSIONS.region} "${region}" is not an AWS region.` };
        regions = intersect(regions, [region]);
    }

    if (accounts !== null && accounts.size === 0) {
        return { inScope: false, reason: 'The target\'s accounts are outside the accounts this connector was installed to read (its OrganizationalUnitIds and AccountIds).' };
    }
    if (regions !== null && regions.size === 0) {
        return { inScope: false, reason: 'The target\'s region is outside the regions this connector was installed to read (its Regions).' };
    }
    return {
        inScope: true,
        scope: {
            accounts: accounts === null ? null : [...accounts].sort(),
            regions: regions === null ? null : [...regions].sort()
        }
    };
}

export function describeScope(scope: EffectiveScope): string {
    const accounts = scope.accounts === null
        ? 'every account'
        : scope.accounts.length <= 5
            ? `account${scope.accounts.length === 1 ? '' : 's'} ${scope.accounts.join(', ')}`
            : `${scope.accounts.length} accounts`;
    const regions = scope.regions === null ? 'every aggregated region' : `region${scope.regions.length === 1 ? '' : 's'} ${scope.regions.join(', ')}`;
    return `${accounts} in ${regions}`;
}
