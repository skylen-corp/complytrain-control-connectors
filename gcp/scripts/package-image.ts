/**
 * Builds the image's contents into gcp/dist:
 *
 *   connector.mjs            one ES module with the pinned Google client
 *                            libraries and the core inside
 *   LICENSE                  the connector's licence
 *   THIRD-PARTY-NOTICES.txt  the notices of every bundled package
 *
 * `docker build gcp` then copies dist into the image (see the Dockerfile). The
 * release (#5525) builds and publishes the image.
 */

import { build } from 'esbuild';
import { execFileSync } from 'node:child_process';
import { copyFileSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const packageDir = fileURLToPath(new URL('..', import.meta.url));
const repoDir = join(packageDir, '..');
const dist = join(packageDir, 'dist');

rmSync(dist, { recursive: true, force: true });
mkdirSync(dist, { recursive: true });

const result = await build({
    entryPoints: [join(packageDir, 'src', 'index.ts')],
    outfile: join(dist, 'connector.mjs'),
    bundle: true,
    platform: 'node',
    target: 'node24',
    format: 'esm',
    mainFields: ['module', 'main'],
    // The Google libraries are CommonJS: they call require() and read __dirname. Give them Node's own.
    banner: {
        js: [
            "import { createRequire as __connectorRequire } from 'node:module';",
            "import { dirname as __connectorDirname } from 'node:path';",
            "import { fileURLToPath as __connectorPath } from 'node:url';",
            'const require = __connectorRequire(import.meta.url);',
            'const __filename = __connectorPath(import.meta.url);',
            'const __dirname = __connectorDirname(__filename);'
        ].join(' ')
    },
    // The libraries read their protobuf descriptors (JSON) through require(); esbuild inlines them.
    loader: { '.json': 'json' },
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
    // Inputs are relative to the working directory, gcp/.
    packages.set(name, join(packageDir, input.slice(0, input.indexOf(`node_modules/${name}/`) + `node_modules/${name}`.length)));
}
const notices: string[] = ['Third-party software bundled in the ComplyTrain Google Cloud connector.\n'];
for (const [name, dir] of [...packages].sort(([a], [b]) => a.localeCompare(b))) {
    const manifest = JSON.parse(readFileSync(join(dir, 'package.json'), 'utf8')) as { version: string; license?: string };
    notices.push(`${'='.repeat(78)}\n${name} ${manifest.version} (${manifest.license ?? 'licence not declared'})\n`);
    for (const file of ['LICENSE', 'LICENSE.txt', 'LICENSE.md', 'NOTICE', 'NOTICE.txt']) {
        if (existsSync(join(dir, file))) notices.push(readFileSync(join(dir, file), 'utf8').trim() + '\n');
    }
}
writeFileSync(join(dist, 'THIRD-PARTY-NOTICES.txt'), notices.join('\n'));
copyFileSync(join(repoDir, 'LICENSE'), join(dist, 'LICENSE'));

// The bundle must load every client and the catalogue before it goes into an image.
execFileSync(process.execPath, [join(dist, 'connector.mjs'), 'check'], { cwd: dist, stdio: 'inherit' });
console.log(`Built ${join(dist, 'connector.mjs')} with ${packages.size} bundled packages.`);
