/**
 * Writes catalogue/gcp-security-controls.json: one ComplyTrain control per
 * Security Health Analytics detector for Google Cloud, from Google's
 * vulnerability findings reference.
 *
 *   node scripts/generate-catalogue.ts                 fetch the reference page
 *   node scripts/generate-catalogue.ts --from page.html use a saved copy of it
 *
 * Only the page's "Security Health Analytics detectors" section is read, and
 * within it everything before the AWS findings: the page also lists Web
 * Security Scanner, posture and AWS categories, which this connector does not
 * read. Each detector's entry says "Category name in the API: CATEGORY".
 *
 * The control code is "GCP-" and the category (GCP-OPEN_FIREWALL), so it
 * cannot collide with another pack's or a tenant's own codes. A route is
 * narrowed by whichever of the target's folder and project it names: one
 * install covers the organisation, so an organisation-wide target names
 * neither.
 */

import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const SOURCE = 'https://cloud.google.com/security-command-center/docs/concepts-vulnerabilities-findings';
const CATEGORY = /^[A-Z][A-Z0-9_]*$/;
const SECTION_START = '<h2 id="security-health-analytics-detectors"';
const SECTION_END = '<h3 id="aws-findings"';
const out = fileURLToPath(new URL('../catalogue/gcp-security-controls.json', import.meta.url));

const fromIndex = process.argv.indexOf('--from');
const page = fromIndex > 0
    ? readFileSync(process.argv[fromIndex + 1] as string, 'utf8')
    : await (async () => {
        const response = await fetch(SOURCE);
        if (!response.ok) throw new Error(`${SOURCE} answered HTTP ${response.status}`);
        return response.text();
    })();

const start = page.indexOf(SECTION_START);
const end = page.indexOf(SECTION_END, start);
if (start < 0 || end < 0) throw new Error('The Security Health Analytics section was not found: the page\'s layout may have changed');

const categories = new Set<string>();
for (const match of page.slice(start, end).matchAll(/Category name in the API:\s*<code[^>]*>([^<]+)<\/code>/g)) {
    const category = (match[1] as string).trim();
    if (!CATEGORY.test(category)) throw new Error(`"${category}" is not a finding category`);
    categories.add(category);
}
if (categories.size < 100) throw new Error(`Only ${categories.size} categories found: the page's layout may have changed`);

const route = (category: string) => JSON.stringify({
    controlCode: `GCP-${category}`,
    checks: [{ engine: 'security-command-center', checkId: category }],
    targetKinds: ['gcp'],
    scopeDimensions: [],
    optionalDimensions: ['gcp_folder', 'gcp_project']
});

const sorted = [...categories].sort();
writeFileSync(out, [
    '{',
    '  "schemaVersion": 1,',
    '  "pack": { "code": "gcp-security-controls", "version": "1.0.0" },',
    `  "source": { "url": "${SOURCE}", "retrieved": "${new Date().toISOString().slice(0, 10)}", "generator": "gcp/scripts/generate-catalogue.ts" },`,
    '  "routes": [',
    sorted.map(category => `    ${route(category)}`).join(',\n'),
    '  ]',
    '}',
    ''
].join('\n'));
console.log(`Wrote ${sorted.length} routes to ${out}`);
