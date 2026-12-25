/**
 * Writes catalogue/aws-security-controls.json: one ComplyTrain control per
 * Security Hub CSPM control, from AWS's controls reference.
 *
 *   node scripts/generate-catalogue.ts                 fetch the reference page
 *   node scripts/generate-catalogue.ts --from page.html use a saved copy of it
 *
 * The control code is "AWS-" and the Security Hub control id (AWS-S3.1), so it
 * cannot collide with another pack's or a tenant's own codes. A route is
 * narrowed by whichever of the target's account, organisational unit and region
 * it names: one install covers the organisation, so an organisation-wide
 * target names none. The curated pack (#5379) uses the same codes.
 */

import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const SOURCE = 'https://docs.aws.amazon.com/securityhub/latest/userguide/securityhub-controls-reference.html';
const CONTROL_ID = /^[A-Za-z][A-Za-z0-9]*\.\d{1,4}$/;
const out = fileURLToPath(new URL('../catalogue/aws-security-controls.json', import.meta.url));

const fromIndex = process.argv.indexOf('--from');
const page = fromIndex > 0
    ? readFileSync(process.argv[fromIndex + 1] as string, 'utf8')
    : await (async () => {
        const response = await fetch(SOURCE);
        if (!response.ok) throw new Error(`${SOURCE} answered HTTP ${response.status}`);
        return response.text();
    })();

// The reference is one table; each row's first cell is the control id.
const ids = new Set<string>();
for (const row of page.matchAll(/<tr>([\s\S]*?)<\/tr>/g)) {
    const cell = /<td[^>]*>([\s\S]*?)<\/td>/.exec(row[1] as string)?.[1];
    if (cell === undefined) continue;
    const id = cell.replace(/<[^>]+>/g, '').trim();
    if (CONTROL_ID.test(id)) ids.add(id);
}
if (ids.size < 100) throw new Error(`Only ${ids.size} control ids found: the page's layout may have changed`);

const sorted = [...ids].sort((a, b) => {
    const [pa, na] = a.split('.') as [string, string];
    const [pb, nb] = b.split('.') as [string, string];
    return pa.toLowerCase().localeCompare(pb.toLowerCase()) || Number(na) - Number(nb);
});
const route = (id: string) => JSON.stringify({
    implementationCode: `AWS-${id}`,
    checks: [{ engine: 'security-hub', checkId: id }],
    targetKinds: ['aws'],
    scopeDimensions: [],
    optionalDimensions: ['aws_account', 'aws_ou', 'region']
});

writeFileSync(out, [
    '{',
    '  "schemaVersion": 1,',
    '  "pack": { "code": "aws-security-controls", "version": "1.0.0" },',
    `  "source": { "url": "${SOURCE}", "retrieved": "${new Date().toISOString().slice(0, 10)}", "generator": "aws/scripts/generate-catalogue.ts" },`,
    '  "routes": [',
    sorted.map(id => `    ${route(id)}`).join(',\n'),
    '  ]',
    '}',
    ''
].join('\n'));
console.log(`Wrote ${sorted.length} routes to ${out}`);
