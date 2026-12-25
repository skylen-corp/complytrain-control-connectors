import { strict as assert } from 'node:assert';
import { readFileSync } from 'node:fs';
import { describe, it } from 'node:test';
import { loadCatalogue } from '../src/catalogue.ts';
import { AccountResolver, parseStackScope } from '../src/scope.ts';
import { SecurityHubEngine } from '../src/security-hub-engine.ts';
import { ReplayHandler } from './support/replay.ts';
import { HOME_ACCOUNT, capturingLogger, replayedClients } from './support/setup.ts';

describe('the shipped routing catalogue', () => {
    const catalogue = loadCatalogue();
    const clients = replayedClients(new ReplayHandler());
    const engine = new SecurityHubEngine({
        clients, homeAccountId: HOME_ACCOUNT, stackScope: parseStackScope({}), resolver: new AccountResolver(clients.organizations),
        recheckWaitMs: 600_000, logger: capturingLogger()
    });

    it('loads, and routes every control to a check the Security Hub engine supports', () => {
        assert.equal(catalogue.pack.code, 'aws-security-controls');
        assert.ok(catalogue.routes.length > 500);
        for (const route of catalogue.routes) {
            for (const check of route.checks) assert.ok(engine.supports(check.checkId), `${route.implementationCode} → ${check.checkId}`);
        }
    });

    it('gives each Security Hub control its own ComplyTrain control, AWS- prefixed, narrowed by whatever the target names', () => {
        const route = catalogue.routes.find(r => r.implementationCode === 'AWS-CloudTrail.2');
        assert.deepEqual(route, {
            implementationCode: 'AWS-CloudTrail.2',
            checks: [{ engine: 'security-hub', checkId: 'CloudTrail.2' }],
            targetKinds: ['aws'],
            scopeDimensions: [],
            optionalDimensions: ['aws_account', 'aws_ou', 'region']
        });
        for (const r of catalogue.routes) assert.equal(r.implementationCode, `AWS-${r.checks[0]?.checkId}`);
        assert.equal(new Set(catalogue.routes.flatMap(r => r.checks.map(c => c.checkId))).size, catalogue.routes.length);
    });

    it('records where its control ids came from and when', () => {
        const raw = JSON.parse(readFileSync(new URL('../catalogue/aws-security-controls.json', import.meta.url), 'utf8')) as { source: Record<string, string> };
        assert.equal(raw.source['url'], 'https://docs.aws.amazon.com/securityhub/latest/userguide/securityhub-controls-reference.html');
        assert.match(raw.source['retrieved'] ?? '', /^\d{4}-\d{2}-\d{2}$/);
    });
});
