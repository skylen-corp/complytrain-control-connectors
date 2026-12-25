import { strict as assert } from 'node:assert';
import { readFileSync } from 'node:fs';
import { describe, it } from 'node:test';
import { MINIMUM_ROUTES, SOURCE, catalogueText, routesFrom } from '../scripts/generate-catalogue.ts';
import { loadCatalogue } from '../src/catalogue.ts';
import { DefenderEngine } from '../src/defender-engine.ts';
import { PolicyEngine } from '../src/policy-engine.ts';
import { SubscriptionResolver, parseInstallScope } from '../src/scope.ts';
import { ReplayHandler } from './support/replay.ts';
import { INSTALL_GROUP, capturingLogger, documentedBody, replayedClients } from './support/setup.ts';

const CATALOGUE_URL = new URL('../catalogue/azure-security-controls.json', import.meta.url);

describe('the shipped routing catalogue', () => {
    const catalogue = loadCatalogue();
    const clients = replayedClients(new ReplayHandler());
    const installScope = parseInstallScope({ managementGroupId: INSTALL_GROUP });
    const common = { clients, installScope, resolver: new SubscriptionResolver(clients.resourceGraph, INSTALL_GROUP), logger: capturingLogger() };
    const engines = new Map<string, { supports(checkId: string): boolean }>([
        ['defender-for-cloud', new DefenderEngine(common)],
        ['azure-policy', new PolicyEngine({ ...common, evaluationAllowed: true, recheckWaitMs: 900_000 })]
    ]);

    it('loads, holds every built-in recommendation, and routes each check to an engine that supports it', () => {
        assert.equal(catalogue.pack.code, 'azure-security-controls');
        assert.ok(catalogue.routes.length >= MINIMUM_ROUTES, `${catalogue.routes.length} routes`);
        for (const route of catalogue.routes) {
            for (const check of route.checks) assert.ok(engines.get(check.engine)?.supports(check.checkId), `${route.implementationCode} → ${check.engine} ${check.checkId}`);
        }
    });

    it('gives each recommendation its own ComplyTrain control, AZ- prefixed, narrowed by whatever the target names', () => {
        for (const route of catalogue.routes) {
            assert.equal(route.implementationCode, `AZ-${route.checks[0]?.checkId}`);
            assert.equal(route.checks[0]?.engine, 'defender-for-cloud');
            assert.ok(route.checks.slice(1).every(c => c.engine === 'azure-policy'), route.implementationCode);
            assert.deepEqual(route.targetKinds, ['azure']);
            assert.deepEqual(route.scopeDimensions, []);
            assert.deepEqual(route.optionalDimensions, ['azure_management_group', 'azure_subscription']);
        }
        assert.equal(new Set(catalogue.routes.map(r => r.implementationCode)).size, catalogue.routes.length);
    });

    it('records where its recommendations came from and when, exactly as the generator writes it', () => {
        const text = readFileSync(CATALOGUE_URL, 'utf8');
        const raw = JSON.parse(text) as { source: Record<string, string> };
        assert.equal(raw.source['url'], SOURCE);
        assert.match(raw.source['retrieved'] ?? '', /^\d{4}-\d{2}-\d{2}$/);
        assert.equal(raw.source['generator'], 'azure/scripts/generate-catalogue.ts');
        assert.equal(text, catalogueText(catalogue.routes.map(r => ({ ...r, optionalDimensions: [...(r.optionalDimensions ?? [])] })), raw.source['retrieved'] ?? ''));
    });
});

describe('the catalogue generator', () => {
    const documented = documentedBody('security-ListAssessmentsMetadata_example.json');

    it('routes a built-in recommendation to Defender for Cloud and to the Azure Policy definition it is computed from', () => {
        assert.deepEqual(routesFrom([documented]), [{
            implementationCode: 'AZ-21300918-b2e3-0346-785f-c77ff57d243b',
            checks: [
                { engine: 'defender-for-cloud', checkId: '21300918-b2e3-0346-785f-c77ff57d243b' },
                { engine: 'azure-policy', checkId: '26a828e1-e88f-464e-bbb3-c134a282b9de' }
            ],
            targetKinds: ['azure'],
            scopeDimensions: [],
            optionalDimensions: ['azure_management_group', 'azure_subscription']
        }]);
    });

    it('leaves out custom, customer-managed and preview recommendations', () => {
        // The documented example's second entry is a preview custom-policy recommendation, its third a customer-managed one.
        const keys = routesFrom([documented]).map(r => r.checks[0]?.checkId);
        assert.equal(keys.includes('bc303248-3d14-44c2-96a0-55f5c326b5fe'), false);
        assert.equal(keys.includes('ca039e75-a276-4175-aebc-bcd41e4b14b7'), false);
    });

    it('leaves out recommendations about other clouds and code platforms, keeping Azure and those without cloudProviders', () => {
        const [first] = documented['value'] as Array<{ name: string; properties: Record<string, unknown> }>;
        const entry = (name: string, cloudProviders?: string[]) => ({ ...first!, name, properties: { ...first!.properties, ...(cloudProviders ? { cloudProviders } : {}) } });
        const routes = routesFrom([{ value: [
            entry('00000000-0000-0000-0000-000000000001', ['AWS']),
            entry('00000000-0000-0000-0000-000000000002', ['GCP']),
            entry('00000000-0000-0000-0000-000000000003', ['GitHub']),
            entry('00000000-0000-0000-0000-000000000004', ['Azure']),
            entry('00000000-0000-0000-0000-000000000005')
        ] }]);
        assert.deepEqual(routes.map(r => r.checks[0]?.checkId), ['00000000-0000-0000-0000-000000000004', '00000000-0000-0000-0000-000000000005']);
    });

    it('routes to Defender for Cloud alone when the recommendation has no built-in policy definition', () => {
        const [first] = documented['value'] as Array<{ name: string; properties: Record<string, unknown> }>;
        const custom = { ...first!, properties: { ...first!.properties, policyDefinitionId: '/providers/Microsoft.Management/managementGroups/mg/providers/Microsoft.Authorization/policyDefinitions/26a828e1-e88f-464e-bbb3-c134a282b9de' } };
        const none = { ...first!, name: '1195afff-c881-495e-9bc5-1486211ae03f', properties: { ...first!.properties, policyDefinitionId: undefined } };
        assert.deepEqual(routesFrom([{ value: [custom, none] }]).map(r => r.checks.map(c => c.engine)), [['defender-for-cloud'], ['defender-for-cloud']]);
    });

    it('merges pages and keeps one route per recommendation, sorted by code', () => {
        const routes = routesFrom([documented, documented]);
        assert.equal(routes.length, 1);
    });

    it('refuses input that is not an assessment metadata list', () => {
        assert.throws(() => routesFrom([{ data: [] }]), /not an assessment metadata list/);
    });
});
