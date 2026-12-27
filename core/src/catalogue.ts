/**
 * The routing catalogue: which engine and checks answer a ComplyTrain
 * implementation (a control's recipe for one service check), and which target
 * dimensions scope them. It is versioned with the control pack and shipped in
 * each connector release.
 *
 * A route is keyed by the implementation code, never by the control code: one
 * cloud-neutral control has a recipe per cloud and service check, and the work
 * item names the recipe it was scheduled from. Implementation codes belong to
 * ComplyTrain, never to an engine. Replacing a Security Hub check with a
 * connector's own check changes a route here and nothing in ComplyTrain: the
 * tenant's control, its history, bindings and requirement mappings stay as
 * they are.
 */

export const CATALOGUE_SCHEMA_VERSION = 1;

export interface CheckRoute {
    engine: string;
    checkId: string;
}

export interface ControlRoute {
    /** The implementation (recipe) code this route answers, e.g. `AWS-S3.1`. */
    implementationCode: string;
    /** All of them are read; a resource passes only if it passes every one that examined it. */
    checks: CheckRoute[];
    /** Target kinds the route applies to, e.g. `aws`. */
    targetKinds: string[];
    /** Target dimensions that scope the checks, e.g. `aws_account`, `region`. Each must be on the target. */
    scopeDimensions: string[];
    /**
     * Target dimensions that narrow the checks when the target has them, and
     * are left out when it does not: an organisation-wide target carries no
     * account, an account target does. Absent from catalogues that need none.
     */
    optionalDimensions?: string[];
}

export interface RoutingCatalogue {
    schemaVersion: number;
    pack: { code: string; version: string };
    routes: ControlRoute[];
}

export class CatalogueError extends Error {
    constructor(message: string) {
        super(message);
        this.name = 'CatalogueError';
    }
}

const CODE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,99}$/;
const SEMVER = /^\d+\.\d+\.\d+$/;

function isRecord(value: unknown): value is Record<string, unknown> {
    return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function stringList(value: unknown, field: string, min: number): string[] {
    if (!Array.isArray(value) || value.length < min || !value.every(v => typeof v === 'string' && CODE.test(v))) {
        throw new CatalogueError(`${field} must be a list of at least ${min} codes`);
    }
    if (new Set(value).size !== value.length) throw new CatalogueError(`${field} has duplicates`);
    return value as string[];
}

/**
 * Parse and check a catalogue. `engineNames` are the engines this release
 * ships: a route to any other engine is refused here, at load, rather than
 * discovered when a control comes due.
 */
export function parseRoutingCatalogue(json: unknown, engineNames: readonly string[]): RoutingCatalogue {
    if (!isRecord(json)) throw new CatalogueError('the catalogue must be an object');
    if (json['schemaVersion'] !== CATALOGUE_SCHEMA_VERSION) {
        throw new CatalogueError(`schemaVersion must be ${CATALOGUE_SCHEMA_VERSION}`);
    }
    const pack = json['pack'];
    if (!isRecord(pack) || typeof pack['code'] !== 'string' || !CODE.test(pack['code'])
        || typeof pack['version'] !== 'string' || !SEMVER.test(pack['version'])) {
        throw new CatalogueError('pack must have a code and a semantic version');
    }
    const routes = json['routes'];
    if (!Array.isArray(routes)) throw new CatalogueError('routes must be a list');

    const seen = new Set<string>();
    const parsed = routes.map((route, index): ControlRoute => {
        const at = `routes[${index}]`;
        if (!isRecord(route)) throw new CatalogueError(`${at} must be an object`);
        const implementationCode = route['implementationCode'];
        if (typeof implementationCode !== 'string' || !CODE.test(implementationCode)) {
            throw new CatalogueError(`${at}.implementationCode is not a code`);
        }
        if (seen.has(implementationCode)) throw new CatalogueError(`${at}: implementation ${implementationCode} is routed twice`);
        seen.add(implementationCode);

        const checks = route['checks'];
        if (!Array.isArray(checks) || checks.length === 0) throw new CatalogueError(`${at}.checks must list at least one check`);
        const checkKeys = new Set<string>();
        const parsedChecks = checks.map((check, c): CheckRoute => {
            if (!isRecord(check) || typeof check['engine'] !== 'string' || typeof check['checkId'] !== 'string'
                || !CODE.test(check['checkId'])) {
                throw new CatalogueError(`${at}.checks[${c}] must have an engine and a checkId`);
            }
            if (!engineNames.includes(check['engine'])) {
                throw new CatalogueError(`${at}.checks[${c}] names engine "${check['engine']}", which this release does not have`);
            }
            const key = `${check['engine']}/${check['checkId']}`;
            if (checkKeys.has(key)) throw new CatalogueError(`${at}.checks lists ${key} twice`);
            checkKeys.add(key);
            return { engine: check['engine'], checkId: check['checkId'] };
        });

        const scopeDimensions = stringList(route['scopeDimensions'], `${at}.scopeDimensions`, 0);
        const optional = route['optionalDimensions'] === undefined ? undefined : stringList(route['optionalDimensions'], `${at}.optionalDimensions`, 0);
        if (optional?.some(d => scopeDimensions.includes(d))) {
            throw new CatalogueError(`${at}: a dimension cannot be both required (scopeDimensions) and optional`);
        }
        return {
            implementationCode,
            checks: parsedChecks,
            targetKinds: stringList(route['targetKinds'], `${at}.targetKinds`, 1),
            scopeDimensions,
            ...(optional !== undefined ? { optionalDimensions: optional } : {})
        };
    });

    for (const route of parsed) {
        const longer = parsed.find(other => other.implementationCode.startsWith(`${route.implementationCode}.`));
        if (longer) {
            throw new CatalogueError(`implementation ${longer.implementationCode} begins with route ${route.implementationCode} and a dot, so a target's implementation of ${route.implementationCode} could be routed to either`);
        }
    }

    return { schemaVersion: CATALOGUE_SCHEMA_VERSION, pack: { code: pack['code'], version: pack['version'] }, routes: parsed };
}

/**
 * The route that answers an implementation. ComplyTrain names an implementation
 * after the recipe it was activated from, followed by a dot and its target's
 * code when it has a target (`AWS-S3.1.prod-account`), so the route is the one
 * whose code is the whole implementation code or the part before that dot.
 * parseRoutingCatalogue refuses a catalogue in which one route's code begins
 * with another's and a dot, so at most one route answers.
 */
export function findRoute(catalogue: RoutingCatalogue, implementationCode: string): ControlRoute | null {
    return catalogue.routes.find(route => implementationCode === route.implementationCode
        || implementationCode.startsWith(`${route.implementationCode}.`)) ?? null;
}
