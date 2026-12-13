/**
 * Builds the release artefacts into aws/dist:
 *
 *   connector-lambda.zip  the Lambda bundle: one ES module with the pinned AWS
 *                         SDK clients and the core inside, the licence, and the
 *                         notices of every bundled package
 *   connector.yaml        the CloudFormation template
 *
 * The release (#5376) uploads both to the regional buckets the template names.
 */

import { build } from 'esbuild';
import { execFileSync } from 'node:child_process';
import { copyFileSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const packageDir = fileURLToPath(new URL('..', import.meta.url));
const repoDir = join(packageDir, '..');
const dist = join(packageDir, 'dist');
const lambdaDir = join(dist, 'lambda');

rmSync(dist, { recursive: true, force: true });
mkdirSync(lambdaDir, { recursive: true });

const result = await build({
    entryPoints: [join(packageDir, 'src', 'index.ts')],
    outfile: join(lambdaDir, 'index.mjs'),
    bundle: true,
    platform: 'node',
    target: 'node24',
    format: 'esm',
    // The SDK's ES module builds, so the bundle stays one ES module.
    mainFields: ['module', 'main'],
    // A dependency that still calls require() gets Node's own.
    banner: { js: "import { createRequire as __connectorRequire } from 'node:module'; const require = __connectorRequire(import.meta.url);" },
    legalComments: 'none',
    metafile: true,
    absWorkingDir: packageDir,
    logLevel: 'warning'
});

// The notices of every package inside the bundle, as their licences require.
const packages = new Map<string, string>();
for (const input of Object.keys(result.metafile.inputs)) {
    const match = /(?:^|\/)node_modules\/((?:@[^/]+\/)?[^/]+)\//.exec(input);
    if (!match) continue;
    const name = match[1] as string;
    if (packages.has(name)) continue;
    // Inputs are relative to the working directory, aws/.
    packages.set(name, join(packageDir, input.slice(0, input.indexOf(`node_modules/${name}/`) + `node_modules/${name}`.length)));
}
const notices: string[] = ['Third-party software bundled in the ComplyTrain AWS connector.\n'];
for (const [name, dir] of [...packages].sort(([a], [b]) => a.localeCompare(b))) {
    const manifest = JSON.parse(readFileSync(join(dir, 'package.json'), 'utf8')) as { version: string; license?: string };
    notices.push(`${'='.repeat(78)}\n${name} ${manifest.version} (${manifest.license ?? 'licence not declared'})\n`);
    for (const file of ['LICENSE', 'LICENSE.txt', 'LICENSE.md', 'NOTICE', 'NOTICE.txt']) {
        if (existsSync(join(dir, file))) notices.push(readFileSync(join(dir, file), 'utf8').trim() + '\n');
    }
}
writeFileSync(join(lambdaDir, 'THIRD-PARTY-NOTICES.txt'), notices.join('\n'));
copyFileSync(join(repoDir, 'LICENSE'), join(lambdaDir, 'LICENSE'));

// The bundle must load and export both handlers before it is packed.
const bundle = await import(pathToFileURL(join(lambdaDir, 'index.mjs')).href) as Record<string, unknown>;
for (const handler of ['worker', 'receiver']) {
    if (typeof bundle[handler] !== 'function') throw new Error(`The bundle does not export the ${handler} handler`);
}

execFileSync('zip', ['-X', '-q', '-r', join(dist, 'connector-lambda.zip'), '.'], { cwd: lambdaDir, stdio: 'inherit' });
copyFileSync(join(packageDir, 'template', 'connector.yaml'), join(dist, 'connector.yaml'));
console.log(`Built ${join(dirname(lambdaDir), 'connector-lambda.zip')} with ${packages.size} bundled packages.`);
