/**
 * Writes catalogue/gcp-security-controls.json: one ComplyTrain control per
 * Security Health Analytics detector for Google Cloud, from Google's
 * vulnerability findings reference, with the Cloud Asset Inventory types
 * each detector examines and how faithfully their count matches it (see
 * src/asset-counting.ts).
 *
 *   node scripts/generate-catalogue.ts                    fetch both reference pages
 *   node scripts/generate-catalogue.ts --from page.html --types-from types.html
 *                                                          use saved copies of them
 *
 * Only the findings page's "Security Health Analytics detectors" section is
 * read, and within it everything before the AWS findings: the page also lists
 * Web Security Scanner, posture and AWS categories, which this connector does
 * not read. Each detector's entry says "Category name in the API: CATEGORY",
 * lists its "Supported assets" (or points to a table of them in the following
 * row), and may list "Assets excluded from scans".
 *
 * Every type is checked against Cloud Asset Inventory's asset types page: it
 * must exist and be available to the search API. Where that page says search
 * knows a type under another name ("Use compute.googleapis.com/Disk instead in
 * the search and analysis APIs"), the other name is searched, and that search
 * returns the resources of both. When a detector is documented for only one
 * of them (compute.googleapis.com/Disk but not RegionDisk), the other's
 * resources are counted too, and the count says so in a caveat. The few
 * misspellings on the findings page are corrected below, by name.
 *
 * How a detector is counted:
 * - A detector of one Cloud SQL engine (its description says "Cloud SQL for
 *   PostgreSQL instance", "… MySQL …", "… SQL Server …") is narrowed to that
 *   engine's instances by `databaseVersion`.
 * - The detectors in NARROWINGS are narrowed by the documented attribute
 *   named there. Each names the text of the page that calls for it; if the
 *   page no longer says so, generation stops, so a narrowing is never kept
 *   after Google changed the detector.
 * - Any other detector with "Assets excluded from scans" is not narrowable:
 *   its caveat quotes the exclusion. EXCLUSIONS_NOT_OF_ASSETS lists the
 *   exclusions that name principals or parts of a resource rather than
 *   resources of the searched types, which leave the count exact.
 * - CAVEATS adds the detectors whose own text limits what they examine in a
 *   way no attribute shows (a bucket that a log sink writes to, say).
 * - A caveat makes a count not narrowable, except that a narrowed count keeps
 *   its narrowing and carries the caveat for what the narrowing cannot reach.
 * - Everything else is exact.
 *
 * Which activation offers a detector (`availability`, see src/activation.ts)
 * comes from the two sentences the page uses for it, word for word: "This
 * finding isn't available for project-level activations." and "For
 * project-level activations of the Security Command Center Premium tier,
 * this finding is available only if the Standard-legacy tier is enabled in
 * the parent organization." An entry that speaks of project-level
 * activations in any other words stops generation, so a changed condition is
 * never read as "any activation".
 *
 * The control code is "GCP-" and the category (GCP-OPEN_FIREWALL), so it
 * cannot collide with another pack's or a tenant's own codes. A route is
 * narrowed by whichever of the target's folder and project it names: one
 * install covers the organisation, so an organisation-wide target names
 * neither.
 */

import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { parseAvailability, type Availability } from '../src/activation.ts';
import { parseAssetCounting, type AssetCounting, type Narrowing } from '../src/asset-counting.ts';

const SOURCE = 'https://cloud.google.com/security-command-center/docs/concepts-vulnerabilities-findings';
const TYPES_SOURCE = 'https://cloud.google.com/asset-inventory/docs/supported-asset-types';
const CATEGORY = /^[A-Z][A-Z0-9_]*$/;
const SECTION_START = '<h2 id="security-health-analytics-detectors"';
const SECTION_END = '<h3 id="aws-findings"';
const MARKER = /Category name in the API:\s*<code[^>]*>([^<]+)<\/code>/g;
/** An asset type as the findings page writes it, misspellings included. */
const TYPE_TOKEN = /[a-z][a-z0-9-]*(?:\.[a-z0-9-]+)*\.com\/[A-Z][A-Za-z0-9]*/g;
const out = fileURLToPath(new URL('../catalogue/gcp-security-controls.json', import.meta.url));

/** Misspellings on the findings page, and the asset type each means. */
const TYPE_CORRECTIONS: Record<string, string> = {
    'alloydb.googleapis.com/Instances': 'alloydb.googleapis.com/Instance',
    'compute.googleapis.com/BackendServices': 'compute.googleapis.com/BackendService',
    'compute.google.apis.com/TargetHttpsProxy': 'compute.googleapis.com/TargetHttpsProxy'
};

const SQL_ENGINES: Record<string, { prefix: string; label: string }> = {
    'PostgreSQL': { prefix: 'POSTGRES_', label: 'PostgreSQL' },
    'MySQL': { prefix: 'MYSQL_', label: 'MySQL' },
    'SQL Server': { prefix: 'SQLSERVER_', label: 'SQL Server' }
};

interface Evidence {
    /** The entry's "Assets excluded from scans", word for word. */
    exclusion?: string;
    /** Text the entry must contain. */
    text?: string;
}

/**
 * Detectors narrowed by an attribute their service documents. The fields and
 * values are those of the resource's REST representation:
 * Cloud SQL `instanceType` and `ipAddresses[].type`
 * (https://cloud.google.com/sql/docs/mysql/admin-api/rest/v1beta4/instances),
 * Cloud DNS `visibility` (https://cloud.google.com/dns/docs/reference/rest/v1/managedZones),
 * Cloud KMS `purpose` and `primary.state`
 * (https://cloud.google.com/kms/docs/reference/rest/v1/projects.locations.keyRings.cryptoKeys),
 * AlloyDB `clusterType` (https://cloud.google.com/alloydb/docs/reference/rest/v1/projects.locations.clusters),
 * and the searchAllResources query field `sccSecurityMarks`
 * (https://cloud.google.com/asset-inventory/docs/reference/rest/v1/TopLevel/searchAllResources).
 */
const NARROWINGS: Record<string, Evidence & { narrowing: Narrowing }> = {
    AUTO_BACKUP_DISABLED: {
        exclusion: 'Cloud SQL replicas',
        narrowing: {
            description: 'Cloud SQL instances that are not replicas (instanceType neither READ_REPLICA_INSTANCE nor READ_POOL_INSTANCE)',
            where: [{ field: 'instanceType', noneOf: ['READ_REPLICA_INSTANCE', 'READ_POOL_INSTANCE'] }]
        }
    },
    SQL_NO_ROOT_PASSWORD: {
        text: 'A Cloud SQL database that has a public IP address',
        narrowing: {
            description: 'Cloud SQL instances with a public IP address (an ipAddresses entry of type PRIMARY)',
            where: [{ field: 'ipAddresses[].type', anyOf: ['PRIMARY'] }]
        }
    },
    SQL_WEAK_ROOT_PASSWORD: {
        text: 'A Cloud SQL database that has a public IP address',
        narrowing: {
            description: 'Cloud SQL instances with a public IP address (an ipAddresses entry of type PRIMARY)',
            where: [{ field: 'ipAddresses[].type', anyOf: ['PRIMARY'] }]
        }
    },
    DNSSEC_DISABLED: {
        exclusion: 'Cloud DNS zones that are not public',
        narrowing: {
            description: 'public Cloud DNS zones (visibility not private)',
            where: [{ field: 'visibility', noneOf: ['private'] }]
        }
    },
    DISK_CSEK_DISABLED: {
        exclusion: 'Compute Engine disks without the enforce_customer_supplied_disk_encryption_keys security mark set to true',
        narrowing: {
            description: 'disks with the security mark enforce_customer_supplied_disk_encryption_keys set to true',
            query: 'sccSecurityMarks.enforce_customer_supplied_disk_encryption_keys=true'
        }
    },
    KMS_KEY_NOT_ROTATED: {
        exclusion: 'Asymmetric keys and keys with disabled or destroyed primary versions',
        narrowing: {
            description: 'Cloud KMS keys that are not asymmetric and whose primary version is neither disabled nor destroyed',
            where: [
                { field: 'purpose', noneOf: ['ASYMMETRIC_SIGN', 'ASYMMETRIC_DECRYPT', 'KEY_ENCAPSULATION'] },
                { field: 'primary.state', noneOf: ['DISABLED', 'DESTROYED'] }
            ]
        }
    },
    ALLOYDB_AUTO_BACKUP_DISABLED: {
        exclusion: 'AlloyDB for PostgreSQL secondary clusters',
        narrowing: {
            description: 'AlloyDB clusters that are not secondary clusters (clusterType not SECONDARY)',
            where: [{ field: 'clusterType', noneOf: ['SECONDARY'] }]
        }
    },
    ALLOYDB_BACKUPS_DISABLED: {
        exclusion: 'AlloyDB for PostgreSQL secondary clusters',
        narrowing: {
            description: 'AlloyDB clusters that are not secondary clusters (clusterType not SECONDARY)',
            where: [{ field: 'clusterType', noneOf: ['SECONDARY'] }]
        }
    }
};

/**
 * Exclusions of principals or of parts of a resource, not of resources of the
 * searched types: the detector still examines every one of those.
 */
const EXCLUSIONS_NOT_OF_ASSETS: Record<string, Evidence> = {
    // Service accounts in IAM policies; every organisation, folder and project is examined.
    ADMIN_SERVICE_ACCOUNT: { exclusion: 'Container Registry service account (containerregistry.iam.gserviceaccount.com) and Security Command Center service account (security-center-api.iam.gserviceaccount.com)' },
    OVER_PRIVILEGED_SERVICE_ACCOUNT_USER: { exclusion: 'Cloud Build service accounts' },
    // Organisational units inside the one organisation examined.
    MFA_NOT_ENFORCED: { exclusion: 'Organization units granted exceptions to the policy' },
    // Instances the detector also looks at; the examined asset is the project.
    OS_LOGIN_DISABLED: { exclusion: 'GKE instances, instances related to Dataflow jobs' }
};

const LOG_SINK_BUCKETS = 'The detector examines only buckets that a log sink writes to, which Cloud Asset Inventory does not show; every bucket is counted, and the others pass.';

/** Detectors that examine fewer resources than their types hold, in a way no attribute shows. */
const CAVEATS: Record<string, Evidence & { caveat: string }> = {
    PUBLIC_LOG_BUCKET: { text: 'A storage bucket used as a log sink is publicly accessible', caveat: LOG_SINK_BUCKETS },
    LOCKED_RETENTION_POLICY_NOT_SET: { text: 'Reads the log sink (the log filter and log destination) for a bucket to determine whether it is a log bucket', caveat: LOG_SINK_BUCKETS },
    OBJECT_VERSIONING_DISABLED: { text: 'on a storage bucket where sinks are configured', caveat: LOG_SINK_BUCKETS },
    KMS_PROJECT_HAS_OWNER: {
        text: 'filing findings only for projects with cryptokeys',
        caveat: 'The detector examines only projects that hold Cloud KMS keys; every project is counted, and those without keys pass.'
    },
    HTTP_LOAD_BALANCER: {
        text: 'checking for external rules',
        caveat: 'The detector examines only target HTTP proxies that an external forwarding rule uses; every target HTTP proxy is counted, and the others pass.'
    },
    PRIVATE_GOOGLE_ACCESS_DISABLED: {
        text: 'Checks whether the privateIpGoogleAccess property of Compute Engine subnetworks is set to false',
        caveat: 'The findings reference lists Cloud Storage buckets among the supported assets, but the detector checks subnetworks; buckets are counted, and pass.'
    },
    ORG_POLICY_LOCATION_RESTRICTION: {
        text: 'is not considered out-of-region',
        caveat: 'The detector never reports Cloud KMS keys whose data was destroyed, expired import jobs, or Dataflow jobs that have ended as out of region; they are counted, and pass.'
    }
};

function argument(name: string): string | null {
    const index = process.argv.indexOf(name);
    return index > 0 ? process.argv[index + 1] as string : null;
}

async function page(url: string, saved: string | null): Promise<string> {
    if (saved !== null) return readFileSync(saved, 'utf8');
    const response = await fetch(url);
    if (!response.ok) throw new Error(`${url} answered HTTP ${response.status}`);
    return response.text();
}

function plain(html: string): string {
    return html.replace(/<wbr>/g, '').replace(/<[^>]+>/g, ' ')
        .replace(/&nbsp;/g, ' ').replace(/&quot;/g, '"').replace(/&#39;/g, '\'').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&')
        .replace(/\s+/g, ' ').replace(/\(\s+/g, '(').replace(/\s+([,.;:)])/g, '$1').trim();
}

/** Cloud Asset Inventory's types, each with the page's note on it ("Not available in the analysis and search APIs."). */
function assetTypeNotes(html: string): Map<string, string> {
    const notes = new Map<string, string>();
    for (const match of html.matchAll(/<li>\s*<p>\s*(?:<a[^>]*>)?\s*<code[^>]*>([\s\S]*?)<\/code>([\s\S]*?)<\/li>/g)) {
        notes.set(plain(match[1] as string), plain(match[2] as string));
    }
    if (notes.size < 300) throw new Error(`Only ${notes.size} asset types found on ${TYPES_SOURCE}: the page's layout may have changed`);
    return notes;
}

/** An entry's "Assets excluded from scans": one item, or a nested list of them. */
function exclusion(raw: string): string | null {
    const label = /<strong>Assets excluded from scans:?<\/strong>\s*:?\s*(?:<br>)?\s*/.exec(raw);
    if (!label) return null;
    const rest = raw.slice(label.index + label[0].length);
    if (rest.startsWith('<ul')) {
        const list = rest.slice(0, rest.indexOf('</ul>'));
        return [...list.matchAll(/<li>([\s\S]*?)<\/li>/g)].map(m => plain(m[1] as string)).join(', ');
    }
    return plain(rest.slice(0, rest.indexOf('</li>')));
}

interface Entry {
    category: string;
    text: string;
    description: string;
    documentedTypes: string[];
    exclusion: string | null;
}

function entries(html: string, section: string): Entry[] {
    const marks = [...section.matchAll(MARKER)];
    return marks.map((mark, k) => {
        const category = (mark[1] as string).trim();
        if (!CATEGORY.test(category)) throw new Error(`"${category}" is not a finding category`);
        const raw = section.slice(mark.index, k + 1 < marks.length ? (marks[k + 1] as RegExpMatchArray).index : section.length);
        const text = plain(raw);
        const description = /Finding description:(.*?)Pricing tier/.exec(text)?.[1]?.trim() ?? '';

        const supported = /<strong>Supported assets<\/strong>([\s\S]*?)<\/p>/.exec(raw);
        if (!supported) throw new Error(`${category}: no "Supported assets"`);
        let assetsHtml = supported[1] as string;
        const pointer = /In the following row, see\s*<a href="#([^"]+)">/.exec(assetsHtml);
        if (pointer) {
            // The table sits in a row of its own after the entry: it is looked up in the whole page by its anchor.
            const at = html.indexOf(`id="${pointer[1]}"`);
            const end = html.indexOf('</devsite-expandable>', at);
            if (at < 0 || end < 0) throw new Error(`${category}: the table its "Supported assets" points to was not found`);
            assetsHtml = html.slice(at, end);
        }
        const documentedTypes = [...new Set(plain(assetsHtml).match(TYPE_TOKEN) ?? [])];
        if (documentedTypes.length === 0) throw new Error(`${category}: no asset type in its "Supported assets"`);

        return { category, text, description, documentedTypes, exclusion: exclusion(raw) };
    });
}

/**
 * The types search knows each type by, and the types whose resources each
 * searched type returns besides its own: Cloud Asset Inventory's page says
 * "Use compute.googleapis.com/Disk instead in the search and analysis APIs"
 * of compute.googleapis.com/RegionDisk, and of Disk that search "Returns zonal
 * and regional disks".
 */
function searchNames(notes: Map<string, string>): { searchedAs: Map<string, string>; alsoReturns: Map<string, string[]> } {
    const searchedAs = new Map<string, string>();
    const alsoReturns = new Map<string, string[]>();
    for (const [type, note] of notes) {
        const instead = /Use (\S+) instead in the search/.exec(note);
        if (!instead) continue;
        const target = instead[1] as string;
        if (!notes.has(target)) throw new Error(`Cloud Asset Inventory searches ${type} as ${target}, which its page does not list`);
        searchedAs.set(type, target);
        alsoReturns.set(target, [...(alsoReturns.get(target) ?? []), type]);
    }
    return { searchedAs, alsoReturns };
}

/** The types to search for a documented list, and the caveats for resources a search returns that the detector is not documented for. */
function searchTypes(entry: Entry, notes: Map<string, string>): { types: string[]; widened: string[] } {
    const { searchedAs, alsoReturns } = searchNames(notes);
    const corrected: string[] = [];
    for (const documented of entry.documentedTypes) {
        const type = TYPE_CORRECTIONS[documented] ?? documented;
        const note = notes.get(type);
        if (note === undefined) throw new Error(`${entry.category}: ${documented} is not a Cloud Asset Inventory asset type`);
        if (!searchedAs.has(type) && /Not available in the [a-z, ]*search/.test(note)) {
            throw new Error(`${entry.category}: ${type} is not available to the search API (${note})`);
        }
        corrected.push(type);
    }
    const types = [...new Set(corrected.map(type => searchedAs.get(type) ?? type))];
    const widened: string[] = [];
    for (const type of types) {
        const returned = [type, ...(alsoReturns.get(type) ?? [])];
        if (returned.length === 1) continue;
        const undocumented = returned.filter(t => !corrected.includes(t));
        if (undocumented.length === 0) continue;
        const search = corrected.includes(type)
            ? `Cloud Asset Inventory's search for ${type}`
            : `Cloud Asset Inventory searches ${returned.filter(t => corrected.includes(t)).join(', ')} as ${type}; that search`;
        widened.push(`${search} also returns the resources of ${undocumented.join(', ')}, which the findings reference does not list for this detector; they are counted, and pass.`);
    }
    return { types, widened };
}

const ORGANIZATION_ACTIVATION_ONLY = /This finding isn['’]t available for project-level activations\./g;
const NEEDS_STANDARD_LEGACY = /For project-level activations of the Security Command Center Premium tier, this finding is available only if the Standard-legacy tier is enabled in the parent organization\./g;

/** Which Security Command Center activation offers the detector, from the page's own sentences. */
function availability(entry: Entry): Availability {
    const organizationOnly = ORGANIZATION_ACTIVATION_ONLY.test(entry.text);
    const needsLegacy = NEEDS_STANDARD_LEGACY.test(entry.text);
    ORGANIZATION_ACTIVATION_ONLY.lastIndex = 0;
    NEEDS_STANDARD_LEGACY.lastIndex = 0;
    if (organizationOnly && needsLegacy) throw new Error(`${entry.category}: the page says both that project-level activations lack it and that they need Standard-legacy`);
    const rest = entry.text.replace(ORGANIZATION_ACTIVATION_ONLY, '').replace(NEEDS_STANDARD_LEGACY, '');
    if (/project-level activation|organization-level activation|Standard-legacy/i.test(rest)) {
        throw new Error(`${entry.category}: the page speaks of activations or Standard-legacy in words the generator does not know`);
    }
    return organizationOnly ? 'organization_activation' : needsLegacy ? 'project_activation_needs_standard_legacy' : 'any_activation';
}

function proven(entry: Entry, evidence: Evidence, table: string): void {
    if (evidence.exclusion !== undefined && entry.exclusion !== evidence.exclusion) {
        throw new Error(`${entry.category} (${table}): the page's excluded assets are now "${entry.exclusion ?? 'none'}", not "${evidence.exclusion}"`);
    }
    if (evidence.text !== undefined && !entry.text.includes(evidence.text)) {
        throw new Error(`${entry.category} (${table}): the page no longer says "${evidence.text}"`);
    }
}

function counting(entry: Entry, notes: Map<string, string>): AssetCounting {
    const { types, widened } = searchTypes(entry, notes);
    const documented = types.length === entry.documentedTypes.length && types.every((t, i) => t === entry.documentedTypes[i])
        ? {} : { documentedTypes: entry.documentedTypes };
    const caveats: string[] = [];

    const narrowed = NARROWINGS[entry.category];
    if (narrowed) proven(entry, narrowed, 'NARROWINGS');
    const engine = /Cloud SQL for (PostgreSQL|MySQL|SQL Server) instance/.exec(entry.description);
    const engineNarrowing: Narrowing | null = engine
        ? {
            description: `Cloud SQL for ${(SQL_ENGINES[engine[1] as string] as { label: string }).label} instances (databaseVersion ${(SQL_ENGINES[engine[1] as string] as { prefix: string }).prefix}…)`,
            where: [{ field: 'databaseVersion', startsWith: [(SQL_ENGINES[engine[1] as string] as { prefix: string }).prefix] }]
        }
        : null;
    if (narrowed && engineNarrowing) throw new Error(`${entry.category}: narrowed by engine and in NARROWINGS`);

    const notOfAssets = EXCLUSIONS_NOT_OF_ASSETS[entry.category];
    if (notOfAssets) proven(entry, notOfAssets, 'EXCLUSIONS_NOT_OF_ASSETS');
    if (entry.exclusion !== null && !narrowed && !notOfAssets) {
        caveats.push(`Security Health Analytics excludes from this detector: ${entry.exclusion}. Cloud Asset Inventory does not tell those apart, so they are counted, and pass.`);
    }
    const caveat = CAVEATS[entry.category];
    if (caveat) {
        proven(entry, caveat, 'CAVEATS');
        caveats.push(caveat.caveat);
    }
    caveats.push(...widened);

    const narrowing = narrowed?.narrowing ?? engineNarrowing;
    const withCaveat = caveats.length > 0 ? { caveat: caveats.join(' ') } : {};
    if (narrowing) return { types, ...documented, counting: 'narrowed', narrowing, ...withCaveat };
    if (caveats.length > 0) return { types, ...documented, counting: 'not_narrowable', ...withCaveat };
    return { types, ...documented, counting: 'exact' };
}

const findingsPage = await page(SOURCE, argument('--from'));
const typesPage = await page(TYPES_SOURCE, argument('--types-from'));

const start = findingsPage.indexOf(SECTION_START);
const end = findingsPage.indexOf(SECTION_END, start);
if (start < 0 || end < 0) throw new Error('The Security Health Analytics section was not found: the page\'s layout may have changed');

const notes = assetTypeNotes(typesPage);
const byCategory = new Map<string, AssetCounting>();
const offeredBy = new Map<string, Availability>();
for (const entry of entries(findingsPage, findingsPage.slice(start, end))) {
    if (byCategory.has(entry.category)) throw new Error(`${entry.category} is listed twice`);
    const assets = counting(entry, notes);
    parseAssetCounting(assets, entry.category);
    byCategory.set(entry.category, assets);
    offeredBy.set(entry.category, parseAvailability(availability(entry), entry.category));
}
if (byCategory.size < 100) throw new Error(`Only ${byCategory.size} categories found: the page's layout may have changed`);
for (const [table, curated] of Object.entries({ NARROWINGS, EXCLUSIONS_NOT_OF_ASSETS, CAVEATS })) {
    for (const category of Object.keys(curated)) {
        if (!byCategory.has(category)) throw new Error(`${table} names ${category}, which the page no longer lists`);
    }
}

const route = (category: string) => JSON.stringify({
    implementationCode: `GCP-${category}`,
    checks: [{ engine: 'security-command-center', checkId: category, availability: offeredBy.get(category), assets: byCategory.get(category) }],
    targetKinds: ['gcp'],
    scopeDimensions: [],
    optionalDimensions: ['gcp_folder', 'gcp_project']
});

const sorted = [...byCategory.keys()].sort();
const retrieved = new Date().toISOString().slice(0, 10);
writeFileSync(out, [
    '{',
    '  "schemaVersion": 1,',
    '  "pack": { "code": "gcp-security-controls", "version": "1.0.0" },',
    `  "source": { "url": "${SOURCE}", "assetTypesUrl": "${TYPES_SOURCE}", "retrieved": "${retrieved}", "generator": "gcp/scripts/generate-catalogue.ts" },`,
    '  "routes": [',
    sorted.map(category => `    ${route(category)}`).join(',\n'),
    '  ]',
    '}',
    ''
].join('\n'));
const tally = new Map<string, number>();
for (const assets of byCategory.values()) tally.set(assets.counting, (tally.get(assets.counting) ?? 0) + 1);
const offers = new Map<string, number>();
for (const offer of offeredBy.values()) offers.set(offer, (offers.get(offer) ?? 0) + 1);
console.log(`Wrote ${sorted.length} routes to ${out}: ${[...tally].map(([k, n]) => `${n} ${k}`).join(', ')}; ${[...offers].map(([k, n]) => `${n} ${k}`).join(', ')}`);
