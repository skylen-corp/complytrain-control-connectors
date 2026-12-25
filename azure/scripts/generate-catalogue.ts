/**
 * Writes catalogue/azure-security-controls.json: one ComplyTrain control per
 * built-in Defender for Cloud recommendation, from Defender for Cloud's own
 * list of assessment metadata.
 *
 * Microsoft publishes no complete list of recommendations with their
 * assessment keys anywhere public: the reference pages on Microsoft Learn
 * name recommendations but not their keys. The list comes from the Security
 * API, which any signed-in Azure user may read:
 *
 *   az rest --method get --url "https://management.azure.com/providers/Microsoft.Security/assessmentMetadata?api-version=2025-05-04" > metadata.json
 *   node scripts/generate-catalogue.ts --from metadata.json
 *
 * Give `--from` once per page if the answer has a `nextLink`.
 *
 * The control code is "AZ-" and the assessment key (AZ-21300918-…), so it
 * cannot collide with another pack's or a tenant's own codes. Only built-in,
 * generally available recommendations are routed: custom ones belong to one
 * tenant, and preview ones may still change or be withdrawn. Recommendations
 * Defender for Cloud makes about other clouds and code platforms (cloudProviders
 * AWS, GCP, GitHub, AzureDevOps, GitLab) are left out: the connector counts Azure
 * resources only, so their controls could never be assessed. A recommendation
 * without cloudProviders predates multicloud and is Azure's. Where the
 * recommendation is computed from a built-in Azure Policy definition, the
 * route reads that definition's compliance too: Azure Policy can be asked to
 * evaluate again, Defender for Cloud cannot. A route is narrowed by whichever
 * of the target's management group and subscription it names: one install
 * covers a management group, so a target for all of it names neither.
 */

import { readFileSync, statSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

export const SOURCE = 'https://management.azure.com/providers/Microsoft.Security/assessmentMetadata?api-version=2025-05-04';
const GENERATOR = 'azure/scripts/generate-catalogue.ts';
const KEY = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const BUILT_IN_POLICY = /^\/providers\/Microsoft\.Authorization\/policyDefinitions\/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$/i;
/** Defender for Cloud has several hundred built-in recommendations; far fewer means the input is not the whole list. */
export const MINIMUM_ROUTES = 100;

export interface GeneratedRoute {
    implementationCode: string;
    checks: Array<{ engine: string; checkId: string }>;
    targetKinds: string[];
    scopeDimensions: string[];
    optionalDimensions: string[];
}

interface MetadataPage {
    value?: Array<{ name?: string; properties?: { assessmentType?: string; preview?: boolean; policyDefinitionId?: string; cloudProviders?: string[] } }>;
    nextLink?: string | null;
}

/** The routes for the recommendations in these pages of the assessment metadata list, sorted by code. */
export function routesFrom(pages: unknown[]): GeneratedRoute[] {
    const routes = new Map<string, GeneratedRoute>();
    for (const page of pages as MetadataPage[]) {
        if (!Array.isArray(page?.value)) throw new Error('The input is not an assessment metadata list (no "value" array)');
        for (const metadata of page.value) {
            const key = metadata.name?.toLowerCase();
            if (!key || !KEY.test(key)) continue;
            if (metadata.properties?.assessmentType !== 'BuiltIn' || metadata.properties.preview === true) continue;
            const clouds = metadata.properties.cloudProviders;
            if (Array.isArray(clouds) && !clouds.includes('Azure')) continue;
            const policy = BUILT_IN_POLICY.exec(metadata.properties.policyDefinitionId ?? '')?.[1]?.toLowerCase();
            routes.set(key, {
                implementationCode: `AZ-${key}`,
                checks: [
                    { engine: 'defender-for-cloud', checkId: key },
                    ...(policy ? [{ engine: 'azure-policy', checkId: policy }] : [])
                ],
                targetKinds: ['azure'],
                scopeDimensions: [],
                optionalDimensions: ['azure_management_group', 'azure_subscription']
            });
        }
    }
    return [...routes.values()].sort((a, b) => a.implementationCode.localeCompare(b.implementationCode));
}

export function catalogueText(routes: GeneratedRoute[], retrieved: string): string {
    return [
        '{',
        '  "schemaVersion": 1,',
        '  "pack": { "code": "azure-security-controls", "version": "1.0.0" },',
        `  "source": { "url": "${SOURCE}", "retrieved": "${retrieved}", "generator": "${GENERATOR}" },`,
        '  "routes": [',
        routes.map(route => `    ${JSON.stringify(route)}`).join(',\n'),
        '  ]',
        '}',
        ''
    ].join('\n');
}

if (import.meta.main) {
    const files = process.argv.flatMap((arg, i) => arg === '--from' && process.argv[i + 1] ? [process.argv[i + 1] as string] : []);
    if (files.length === 0) throw new Error('Give the saved assessment metadata list with --from (see the comment at the top of this script)');
    const pages = files.map(file => JSON.parse(readFileSync(file, 'utf8')) as MetadataPage);
    if (pages.some(page => page.nextLink) && !pages.some(page => !page.nextLink)) {
        throw new Error('The last page given still has a nextLink: save every page of the list and give each with --from');
    }
    const routes = routesFrom(pages);
    if (routes.length < MINIMUM_ROUTES) throw new Error(`Only ${routes.length} built-in recommendations found: the input is not the whole list`);
    // The day the list was saved, which is when it was retrieved from Azure.
    const retrieved = new Date(Math.max(...files.map(file => statSync(file).mtimeMs))).toISOString().slice(0, 10);
    const out = fileURLToPath(new URL('../catalogue/azure-security-controls.json', import.meta.url));
    writeFileSync(out, catalogueText(routes, retrieved));
    console.log(`Wrote ${routes.length} routes to ${out}`);
}
