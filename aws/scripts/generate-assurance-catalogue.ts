/**
 * Writes catalogue/aws-assurance-nist-sp-800-53-r5.json: each control of
 * ComplyTrain's NIST SP 800-53 pack on the AWS Assurance controls it is mapped
 * to (#5198, owner decision 2026-12-30).
 *
 *   node scripts/generate-assurance-catalogue.ts \
 *     --controls qms-controls__NIST-SP-800-53-R5-5.2.0__nist-sp-800-53-r5.json \
 *     --assurance assurance-controls__AWS-NIST-SP-800-53__R5.json \
 *     --version 0.9.1
 *
 * --controls is the pack's controls package as ComplyTrain exports it
 *   (GET /v1/admin/controls/export?standardCode=NIST-SP-800-53-R5-5.2.0):
 *   each control's `requirements` name the NIST controls it is mapped to, in
 *   NIST's own notation (`PE-3`, `AC-17(2)`), which is Assurance's too.
 * --assurance lists Assurance's controls of the framework with their
 *   workflowType (`aws assurance list-controls`, every control group).
 *
 * A route asks Assurance about every NIST control its ComplyTrain control is
 * mapped to that Assurance evaluates by scanning: workflowType
 * `automated-scan`, or `hybrid` (scan and documents). `document` controls are
 * scored from uploaded documents, which is #5199's direction, not this one. A
 * control with no such NIST control gets no route, and no Assurance recipe.
 *
 * The implementation code is `AWS-ASSURANCE-NIST-SP-800-53-R5-` and the
 * ComplyTrain control code; the recipe on that control carries the same code.
 * Routes name no dimensions: Assurance answers for its environment and project.
 */

import { readFileSync, writeFileSync } from 'node:fs';
import { basename } from 'node:path';
import { fileURLToPath } from 'node:url';

const FRAMEWORK = 'AWS:NIST-SP-800-53';
const FRAMEWORK_VERSION = 'R5';
const PACK = 'nist-sp-800-53-r5';
const STANDARD = 'NIST-SP-800-53-R5-5.2.0';
export const IMPLEMENTATION_PREFIX = 'AWS-ASSURANCE-NIST-SP-800-53-R5-';
const SCANNED = new Set(['automated-scan', 'hybrid']);
const SEMVER = /^\d+\.\d+\.\d+$/;
const out = fileURLToPath(new URL('../catalogue/aws-assurance-nist-sp-800-53-r5.json', import.meta.url));

function argument(name: string): string {
    const at = process.argv.indexOf(`--${name}`);
    const value = at > 0 ? process.argv[at + 1] : undefined;
    if (!value) throw new Error(`--${name} is required`);
    return value;
}

interface PackageControl { code: string; requirements?: Array<{ requirementCode: string }> | null }
interface ControlsPackage { format: string; standardCode: string; pack?: { code: string }; controls: PackageControl[] }
interface AssuranceListing {
    framework: string;
    frameworkVersion: string;
    retrieved: string;
    controls: Array<{ controlId: string; workflowType?: string; status?: string }>;
}

const controlsFile = argument('controls');
const assuranceFile = argument('assurance');
const version = argument('version');
if (!SEMVER.test(version)) throw new Error(`--version must be a semantic version, got "${version}"`);

const pkg = JSON.parse(readFileSync(controlsFile, 'utf8')) as ControlsPackage;
if (pkg.format !== 'complytrain.qms-controls' || pkg.standardCode !== STANDARD || pkg.pack?.code !== PACK) {
    throw new Error(`${controlsFile} is not the ${PACK} controls package of ${STANDARD}`);
}
const listing = JSON.parse(readFileSync(assuranceFile, 'utf8')) as AssuranceListing;
if (listing.framework !== FRAMEWORK || listing.frameworkVersion !== FRAMEWORK_VERSION) {
    throw new Error(`${assuranceFile} lists ${listing.framework} ${listing.frameworkVersion}, not ${FRAMEWORK} ${FRAMEWORK_VERSION}`);
}

const workflow = new Map(listing.controls.filter(c => c.status === 'ACTIVE').map(c => [c.controlId, c.workflowType ?? '']));
if (workflow.size < 500) throw new Error(`Only ${workflow.size} active Assurance controls listed: the listing looks incomplete`);

/** NIST order: family, then control number, then enhancement number. */
function nistOrder(a: string, b: string): number {
    const parse = (id: string) => {
        const m = /^([A-Z]{2})-(\d+)(?:\((\d+)\))?$/.exec(id);
        return m ? [m[1] as string, Number(m[2]), m[3] === undefined ? 0 : Number(m[3])] as const : [id, 0, 0] as const;
    };
    const [fa, na, ea] = parse(a);
    const [fb, nb, eb] = parse(b);
    return fa.localeCompare(fb) || na - nb || ea - eb;
}

const unknown = new Set<string>();
const unrouted: string[] = [];
const routes: string[] = [];
let checks = 0;
for (const control of [...pkg.controls].sort((a, b) => a.code.localeCompare(b.code))) {
    const ids = new Set<string>();
    for (const requirement of control.requirements ?? []) {
        const kind = workflow.get(requirement.requirementCode);
        if (kind === undefined) unknown.add(requirement.requirementCode);
        else if (SCANNED.has(kind)) ids.add(requirement.requirementCode);
    }
    if (ids.size === 0) {
        unrouted.push(control.code);
        continue;
    }
    const sorted = [...ids].sort(nistOrder);
    checks += sorted.length;
    routes.push(`    ${JSON.stringify({
        implementationCode: `${IMPLEMENTATION_PREFIX}${control.code}`,
        checks: sorted.map(id => ({ engine: 'assurance', checkId: `${FRAMEWORK}/${FRAMEWORK_VERSION}/${id}` })),
        targetKinds: ['aws'],
        scopeDimensions: [],
        // The engine decides from the environment's coverage whether its verdict is the target's (#15).
        optionalDimensions: ['aws_account', 'aws_ou', 'region']
    })}`);
}

writeFileSync(out, [
    '{',
    '  "schemaVersion": 1,',
    `  "pack": { "code": "${PACK}", "version": "${version}" },`,
    `  "source": { "controls": "${basename(controlsFile)}", "assurance": "${basename(assuranceFile)}", "assuranceRetrieved": "${listing.retrieved}", "generator": "aws/scripts/generate-assurance-catalogue.ts" },`,
    '  "routes": [',
    routes.join(',\n'),
    '  ]',
    '}',
    ''
].join('\n'));
console.log(`Wrote ${routes.length} routes (${checks} Assurance checks) to ${out}`);
console.log(`${unrouted.length} controls have no scanned Assurance control: ${unrouted.join(', ')}`);
if (unknown.size > 0) console.log(`${unknown.size} mapped NIST ids are not active Assurance controls: ${[...unknown].sort(nistOrder).join(', ')}`);
