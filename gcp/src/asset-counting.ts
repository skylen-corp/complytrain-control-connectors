/**
 * How the connector counts what a Security Health Analytics detector examines.
 *
 * A detector writes findings only for resources that fail, so the resources
 * that pass come from Cloud Asset Inventory: every resource of the asset
 * types the findings reference lists as the detector's "Supported assets" is
 * one examined resource. The catalogue records, per check, which types those
 * are and how faithfully their count matches what the detector examines:
 *
 * - `exact`: the detector examines every resource of those types.
 * - `narrowed`: it examines only some of them, and the asset attributes
 *   Google documents tell which (a Cloud SQL for PostgreSQL detector looks
 *   only at instances whose `databaseVersion` is a PostgreSQL one). The
 *   count keeps those only.
 * - `not_narrowable`: it examines only some of them, and nothing Cloud Asset
 *   Inventory returns tells which. The count includes resources the detector
 *   never looks at, which pass; the caveat says which.
 *
 * A `narrowed` count may carry a caveat too, for what its narrowing cannot
 * reach (a search type that also returns resources of a type the detector is
 * not documented for). Whenever a caveat exists, every reading that examined
 * something carries it as its note, so the report says it whether or not
 * anything failed.
 *
 * Matching a finding to an asset: Cloud Asset Inventory names a resource by
 * its full resource name with the project ID (`//compute.googleapis.com/
 * projects/acme-prod/global/firewalls/allow-ssh`), and Security Command
 * Center may name the same resource with the project number, or by its
 * numeric id instead of its name (`…/projects/acme-prod/global/firewalls/
 * 3199326669616479704`). Both sides are therefore reduced to keys that carry
 * the project number, and an asset is also known by its numeric `id` where
 * its own representation has one.
 */

import { CatalogueError } from '@complytrain/control-connector-core';

export const COUNTINGS = ['exact', 'narrowed', 'not_narrowable'] as const;
export type Counting = typeof COUNTINGS[number];

/** A condition on a resource's own representation, as its service's API returns it. Exactly one operator is set. */
export interface Condition {
    /** A dotted path into the resource; a segment ending in `[]` looks at every element of a list (`ipAddresses[].type`). */
    field: string;
    /** Holds when a value at the path is one of these. */
    anyOf?: string[];
    /** Holds when no value at the path is one of these, a missing field included. */
    noneOf?: string[];
    /** Holds when a value at the path starts with one of these. */
    startsWith?: string[];
}

export interface Narrowing {
    /** What the count keeps, for people: "Cloud SQL for PostgreSQL instances". */
    description: string;
    /** A searchAllResources query on fields Google documents as searchable; Google applies it. */
    query?: string;
    /** Conditions on the resource's representation (`versionedResources`), all of which must hold. */
    where?: Condition[];
}

export interface AssetCounting {
    /** The Cloud Asset Inventory types searched. */
    types: string[];
    /** The types as the findings reference names them, when that differs from `types` (a misspelling, or a type search names otherwise). */
    documentedTypes?: string[];
    counting: Counting;
    /** Set when `counting` is `narrowed`. */
    narrowing?: Narrowing;
    /** Which resources are counted that the detector does not examine. Always set when `counting` is `not_narrowable`; may be set when it is `narrowed`. */
    caveat?: string;
}

/** An asset type: `service.googleapis.com/Kind`. */
const ASSET_TYPE = /^[a-z][a-z0-9-]*(\.[a-z0-9-]+)*\.googleapis\.com\/[A-Z][A-Za-z0-9]*$/;
const FIELD_PATH = /^[A-Za-z][A-Za-z0-9]*(\[\])?(\.[A-Za-z][A-Za-z0-9]*(\[\])?)*$/;
const OPERATORS = ['anyOf', 'noneOf', 'startsWith'] as const;

function isRecord(value: unknown): value is Record<string, unknown> {
    return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function text(value: unknown, at: string): string {
    if (typeof value !== 'string' || value.trim().length === 0) throw new CatalogueError(`${at} must be a non-empty text`);
    return value;
}

function texts(value: unknown, at: string): string[] {
    if (!Array.isArray(value) || value.length === 0 || value.some(v => typeof v !== 'string' || v.length === 0)) {
        throw new CatalogueError(`${at} must list at least one value`);
    }
    return [...value] as string[];
}

function assetTypes(value: unknown, at: string): string[] {
    const types = texts(value, at);
    for (const type of types) if (!ASSET_TYPE.test(type)) throw new CatalogueError(`${at}: "${type}" is not an asset type`);
    if (new Set(types).size !== types.length) throw new CatalogueError(`${at} lists a type twice`);
    return types;
}

function condition(value: unknown, at: string): Condition {
    if (!isRecord(value) || typeof value['field'] !== 'string' || !FIELD_PATH.test(value['field'])) {
        throw new CatalogueError(`${at} must name a field path`);
    }
    const set = OPERATORS.filter(op => value[op] !== undefined);
    if (set.length !== 1) throw new CatalogueError(`${at} must have exactly one of ${OPERATORS.join(', ')}`);
    const op = set[0] as typeof OPERATORS[number];
    return { field: value['field'], [op]: texts(value[op], `${at}.${op}`) };
}

function narrowing(value: unknown, at: string): Narrowing {
    if (!isRecord(value)) throw new CatalogueError(`${at} must be an object`);
    const result: Narrowing = { description: text(value['description'], `${at}.description`) };
    if (value['query'] !== undefined) result.query = text(value['query'], `${at}.query`);
    if (value['where'] !== undefined) {
        if (!Array.isArray(value['where']) || value['where'].length === 0) throw new CatalogueError(`${at}.where must list at least one condition`);
        result.where = value['where'].map((c, i) => condition(c, `${at}.where[${i}]`));
    }
    if (result.query === undefined && result.where === undefined) throw new CatalogueError(`${at} must have a query or conditions`);
    return result;
}

/** A check's `assets` as the catalogue records it; refuses anything the engine could not count by. */
export function parseAssetCounting(value: unknown, at: string): AssetCounting {
    if (!isRecord(value)) throw new CatalogueError(`${at} must say which assets the detector examines`);
    const counting = value['counting'];
    if (typeof counting !== 'string' || !(COUNTINGS as readonly string[]).includes(counting)) {
        throw new CatalogueError(`${at}.counting must be one of ${COUNTINGS.join(', ')}`);
    }
    const result: AssetCounting = { types: assetTypes(value['types'], `${at}.types`), counting: counting as Counting };
    if (value['documentedTypes'] !== undefined) result.documentedTypes = texts(value['documentedTypes'], `${at}.documentedTypes`);
    if (counting === 'narrowed') {
        result.narrowing = narrowing(value['narrowing'], `${at}.narrowing`);
    } else if (value['narrowing'] !== undefined) {
        throw new CatalogueError(`${at}.narrowing is allowed only when counting is narrowed`);
    }
    if (counting === 'not_narrowable' || (counting === 'narrowed' && value['caveat'] !== undefined)) {
        result.caveat = text(value['caveat'], `${at}.caveat`);
    } else if (value['caveat'] !== undefined) {
        throw new CatalogueError(`${at}.caveat is not allowed when counting is exact`);
    }
    return result;
}

/** The values at a dotted path. Values that are not strings or numbers are ignored. */
function valuesAt(resource: unknown, path: string): string[] {
    let current: unknown[] = [resource];
    for (const segment of path.split('.')) {
        const spread = segment.endsWith('[]');
        const key = spread ? segment.slice(0, -2) : segment;
        const next: unknown[] = [];
        for (const value of current) {
            if (!isRecord(value) || value[key] === undefined || value[key] === null) continue;
            if (spread) {
                if (Array.isArray(value[key])) next.push(...value[key]);
            } else {
                next.push(value[key]);
            }
        }
        current = next;
    }
    return current.flatMap(v => typeof v === 'string' ? [v] : typeof v === 'number' ? [String(v)] : []);
}

function holds(c: Condition, resource: unknown): boolean {
    const values = valuesAt(resource, c.field);
    if (c.anyOf) return values.some(v => c.anyOf?.includes(v));
    if (c.noneOf) return !values.some(v => c.noneOf?.includes(v));
    return values.some(v => c.startsWith?.some(prefix => v.startsWith(prefix)));
}

/** Whether a resource representation meets every condition. */
export function meetsConditions(conditions: Condition[], resource: unknown): boolean {
    return conditions.every(c => holds(c, resource));
}

/** `123` from `projects/123` or `//cloudresourcemanager.googleapis.com/projects/123`; null when it holds no project number. */
export function projectNumber(value: string | null | undefined): string | null {
    const match = /(?:^|\/)projects\/([0-9]+)$/.exec(value ?? '');
    return match ? match[1] as string : null;
}

const PROJECT_SCOPED = /^(\/\/[^/]+\/projects\/)([^/]+)(\/.*)?$/;

/** A full resource name with its project written as the number, when the number is known. */
function canonical(name: string, number: string | null): string {
    const match = PROJECT_SCOPED.exec(name);
    return match && number !== null ? `${match[1]}${number}${match[3] ?? ''}` : name;
}

/**
 * A finding on a project itself (`//cloudresourcemanager.googleapis.com/projects/…`)
 * and an asset that is a project (`compute.googleapis.com/Project` as well) meet on the project number.
 */
function projectKey(name: string, number: string | null): string[] {
    const match = PROJECT_SCOPED.exec(name);
    return match && match[3] === undefined && number !== null ? [`project:${number}`] : [];
}

/** The keys an asset is known by: its name, and its name with its numeric `id` in place of the last part. */
export function assetKeys(name: string, number: string | null, resourceId: string | null): string[] {
    const keys = [canonical(name, number), ...projectKey(name, number)];
    const slash = name.lastIndexOf('/');
    if (resourceId !== null && /^[0-9]+$/.test(resourceId) && slash > 1 && name.slice(slash + 1) !== resourceId) {
        keys.push(canonical(`${name.slice(0, slash + 1)}${resourceId}`, number));
    }
    return [...new Set(keys)];
}

/** The keys a finding's resource is known by. */
export function findingKeys(name: string, number: string | null): string[] {
    return [...new Set([canonical(name, number), ...projectKey(name, number)])];
}
