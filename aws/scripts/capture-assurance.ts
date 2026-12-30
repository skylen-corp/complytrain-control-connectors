/**
 * Captures AWS Assurance's answers from a live environment as test fixtures:
 * the exact response bytes (Assurance speaks Smithy RPC v2 CBOR), base64
 * encoded, which test/support/replay.ts sends back verbatim.
 *
 *   AWS_PROFILE=<profile> node scripts/capture-assurance.ts \
 *     --environment <environment ARN> --project <project> \
 *     --framework AWS:NIST-SP-800-53 --version R5 \
 *     --control 'AC-17(2)' --out test/fixtures/sandbox/<name>.cbor.b64
 *
 * Read-only: it calls GetControlStatus and nothing else. The Region is the
 * environment ARN's. Credentials come from the usual AWS chain and are never
 * written anywhere.
 */

import { writeFileSync } from 'node:fs';
import { AssuranceClient, GetControlStatusCommand } from '@aws-sdk/client-assurance';
import { NodeHttpHandler } from '@smithy/node-http-handler';

function argument(name: string): string {
    const at = process.argv.indexOf(`--${name}`);
    const value = at > 0 ? process.argv[at + 1] : undefined;
    if (!value) throw new Error(`--${name} is required`);
    return value;
}

const environmentArn = argument('environment');
const region = environmentArn.split(':')[3];
if (!region) throw new Error(`Not an environment ARN: ${environmentArn}`);
const out = argument('out');

const inner = new NodeHttpHandler();
let captured: Buffer | null = null;
const recording = {
    async handle(request: Parameters<NodeHttpHandler['handle']>[0]): ReturnType<NodeHttpHandler['handle']> {
        const { response } = await inner.handle(request);
        const chunks: Buffer[] = [];
        for await (const chunk of response.body as AsyncIterable<Uint8Array>) chunks.push(Buffer.from(chunk));
        captured = Buffer.concat(chunks);
        if (response.statusCode !== 200) throw new Error(`Assurance answered HTTP ${response.statusCode}`);
        response.body = captured;
        return { response };
    },
    updateHttpClientConfig: () => undefined,
    httpHandlerConfigs: () => ({})
};

const client = new AssuranceClient({ region, requestHandler: recording });
const answer = await client.send(new GetControlStatusCommand({
    environmentArn,
    project: argument('project'),
    framework: argument('framework'),
    frameworkVersion: argument('version'),
    controlId: argument('control')
}));
if (captured === null) throw new Error('Nothing was captured');
writeFileSync(out, `${Buffer.from(captured as Uint8Array).toString('base64')}\n`);
console.log(`${answer.controlId}: ${answer.status}, ${answer.requirementStatuses?.length ?? 0} requirements -> ${out}`);
