import { strict as assert } from 'node:assert';
import { readFileSync } from 'node:fs';
import { describe, it } from 'node:test';
import { AssuranceEngine } from '../src/assurance-engine.ts';
import { loadCatalogues } from '../src/catalogue.ts';
import { AccountResolver, parseStackScope } from '../src/scope.ts';
import { SecurityHubEngine } from '../src/security-hub-engine.ts';
import { ReplayHandler } from './support/replay.ts';
import { HOME_ACCOUNT, capturingLogger, replayedClients } from './support/setup.ts';

describe('the shipped routing catalogue', () => {
    const catalogues = loadCatalogues();
    const catalogue = catalogues.find(c => c.pack.code === 'aws-security-controls')!;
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

describe('the shipped AWS Assurance catalogue for NIST SP 800-53', () => {
    const catalogue = loadCatalogues().find(c => c.pack.code === 'nist-sp-800-53-r5')!;
    const engine = new AssuranceEngine({ settings: null, client: null, howToSetUp: 'set it up', recheckWaitMs: 600_000, logger: capturingLogger() });
    const raw = JSON.parse(readFileSync(new URL('../catalogue/aws-assurance-nist-sp-800-53-r5.json', import.meta.url), 'utf8')) as { source: Record<string, string> };

    it('ships next to the Security Hub catalogue, as its own pack with its own version', () => {
        assert.ok(catalogue, 'the NIST catalogue is shipped');
        assert.match(catalogue.pack.version, /^\d+\.\d+\.\d+$/);
        assert.ok(catalogue.routes.length > 50);
    });

    it('routes each ComplyTrain control to Assurance controls of NIST SP 800-53 R5 the engine supports, under the control\'s own code', () => {
        for (const route of catalogue.routes) {
            assert.match(route.implementationCode, /^AWS-ASSURANCE-NIST-SP-800-53-R5-[A-Z0-9-]+$/);
            assert.deepEqual(route.targetKinds, ['aws']);
            assert.deepEqual(route.scopeDimensions, []);
            // The engine reads them to decide whether the environment's result is the target's (#15); they never narrow the read.
            assert.deepEqual(route.optionalDimensions, ['aws_account', 'aws_ou', 'region']);
            for (const check of route.checks) {
                assert.equal(check.engine, 'assurance');
                assert.match(check.checkId, /^AWS:NIST-SP-800-53\/R5\/[A-Z]{2}-\d+(\(\d+\))?$/);
                assert.ok(engine.supports(check.checkId), `${route.implementationCode} → ${check.checkId}`);
            }
        }
    });

    it('records the ComplyTrain export and the Assurance listing it was generated from', () => {
        assert.match(raw.source['controls'] ?? '', /^qms-controls__NIST-SP-800-53-R5-5\.2\.0__nist-sp-800-53-r5\.json$/);
        assert.match(raw.source['assurance'] ?? '', /^assurance-controls__AWS-NIST-SP-800-53__R5\.json$/);
        assert.match(raw.source['assuranceRetrieved'] ?? '', /^\d{4}-\d{2}-\d{2}$/);
        assert.equal(raw.source['generator'], 'aws/scripts/generate-assurance-catalogue.ts');
    });
});
