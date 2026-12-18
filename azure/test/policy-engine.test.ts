import { strict as assert } from 'node:assert';
import { describe, it } from 'node:test';
import { PolicyEngine } from '../src/policy-engine.ts';
import { SubscriptionResolver, parseInstallScope, type InstallScope } from '../src/scope.ts';
import { ReplayHandler, armError } from './support/replay.ts';
import { INSTALL_GROUP, OTHER_SUBSCRIPTION, POLICY_DEFINITION, SUBSCRIPTION, capturingLogger, graph, policy, replayedClients } from './support/setup.ts';

const AUTOSCALE = `/subscriptions/${OTHER_SUBSCRIPTION}/resourcegroups/myrg1/providers/microsoft.insights/autoscalesettings/mytest1`;
const WAIT_MS = 900_000;

function engine(handler: ReplayHandler, options: { installScope?: InstallScope; evaluationAllowed?: boolean } = {}) {
    const clients = replayedClients(handler);
    const installScope = options.installScope ?? parseInstallScope({ managementGroupId: INSTALL_GROUP });
    const logger = capturingLogger();
    return {
        logger,
        engine: new PolicyEngine({
            clients, installScope, resolver: new SubscriptionResolver(clients.resourceGraph, installScope.managementGroupId),
            evaluationAllowed: options.evaluationAllowed ?? true, recheckWaitMs: WAIT_MS, logger
        })
    };
}

const scope = (dimensions: Record<string, string> = {}) => ({ targetCode: 'azure-production', targetKind: 'azure', dimensions });

describe('Azure Policy engine: reading', () => {
    it('reads the definition\'s latest states across the management group; one non-compliant assignment fails the resource', async () => {
        // Arrange
        const handler = new ReplayHandler().reply('PolicyStates_ListQueryResults', policy.managementGroupStates());
        const { engine: azurePolicy } = engine(handler);
        const before = Date.now();

        // Act
        const reading = await azurePolicy.read(POLICY_DEFINITION, scope(), null);

        // Assert
        assert.deepEqual(reading, {
            results: [{ resourceId: AUTOSCALE, passed: false, detail: 'Azure Policy finds the resource non-compliant under assignment 1ef5d536aec743a0aa801c1a (audit).' }],
            sourceEvaluatedAt: new Date('2019-10-09T17:41:47Z')
        });
        const call = handler.calls('PolicyStates_ListQueryResults')[0]!;
        assert.equal(call.url.pathname, '/providers/Microsoft.Management/managementGroups/myManagementGroup/providers/Microsoft.PolicyInsights/policyStates/latest/queryResults');
        assert.equal(call.url.searchParams.get('api-version'), '2024-10-01');
        assert.equal(call.url.searchParams.get('$filter'), `policyDefinitionName eq '${POLICY_DEFINITION}'`);
        const from = Date.parse(call.url.searchParams.get('$from') ?? '');
        assert.ok(from <= before - 3 * 24 * 3_600_000 + 1000 && from >= before - 3 * 24 * 3_600_000 - 1000, 'reads the last three days');
        assert.deepEqual(handler.unused(), {});
    });

    it('passes a resource every assignment finds compliant', async () => {
        // Arrange
        const page = policy.managementGroupStates();
        const body = page.body as { value: Array<Record<string, unknown>> };
        const handler = new ReplayHandler().reply('PolicyStates_ListQueryResults', { ...page, body: { ...body, value: body.value.filter(s => s['complianceState'] === 'Compliant') } });
        const { engine: azurePolicy } = engine(handler);

        // Act
        const reading = await azurePolicy.read(POLICY_DEFINITION, scope(), null);

        // Assert
        assert.deepEqual(reading.results, [{ resourceId: AUTOSCALE, passed: true }]);
        assert.deepEqual(reading.sourceEvaluatedAt, new Date('2019-10-09T17:41:47Z'));
    });

    it('follows the next link to the last page', async () => {
        // Arrange
        const nextLink = 'https://management.azure.com/providers/Microsoft.Management/managementGroups/myManagementGroup/providers/Microsoft.PolicyInsights/policyStates/latest/queryResults?api-version=2024-10-01&$skiptoken=WpmWfBSvPhkAK6QD';
        const handler = new ReplayHandler().reply('PolicyStates_ListQueryResults', policy.managementGroupStates(nextLink), policy.managementGroupNextPage());
        const { engine: azurePolicy } = engine(handler);

        // Act
        const reading = await azurePolicy.read(POLICY_DEFINITION, scope(), null);

        // Assert
        assert.equal(reading.results.length, 1);
        assert.equal(handler.calls('PolicyStates_ListQueryResults')[1]?.url.searchParams.get('$skiptoken'), 'WpmWfBSvPhkAK6QD');
    });

    it('reads subscription by subscription when the target names one, and drops states of other subscriptions', async () => {
        // Arrange
        const handler = new ReplayHandler()
            .reply('Resources', graph.subscriptions(OTHER_SUBSCRIPTION))
            .reply('PolicyStates_ListQueryResults', policy.subscriptionStates());
        const { engine: azurePolicy } = engine(handler);

        // Act
        const reading = await azurePolicy.read(POLICY_DEFINITION, scope({ azure_subscription: OTHER_SUBSCRIPTION }), null);

        // Assert
        assert.equal(handler.calls('PolicyStates_ListQueryResults')[0]?.url.pathname,
            `/subscriptions/${OTHER_SUBSCRIPTION}/providers/Microsoft.PolicyInsights/policyStates/latest/queryResults`);
        for (const result of reading.results) assert.ok(result.resourceId.startsWith(`/subscriptions/${OTHER_SUBSCRIPTION}/`));
    });

    it('counts states Azure Policy did not decide as not examined, with the reason', async () => {
        // Arrange
        const page = policy.managementGroupStates();
        const body = page.body as { value: Array<Record<string, unknown>> };
        const handler = new ReplayHandler().reply('PolicyStates_ListQueryResults', {
            ...page, body: { ...body, value: body.value.map(s => ({ ...s, complianceState: 'Exempt', isCompliant: undefined })) }
        });
        const { engine: azurePolicy } = engine(handler);

        // Act
        const reading = await azurePolicy.read(POLICY_DEFINITION, scope(), null);

        // Assert
        assert.deepEqual(reading, {
            results: [], sourceEvaluatedAt: null,
            notAssessedReason: `Azure Policy did not decide on any resource in every subscription in management group ${INSTALL_GROUP} for policy definition ${POLICY_DEFINITION}: it reports 1 as Exempt.`
        });
    });

    it('is NOT ASSESSED, with the reason, when the definition has no state in scope', async () => {
        // Arrange
        const handler = new ReplayHandler().reply('PolicyStates_ListQueryResults', policy.managementGroupStates());
        const { engine: azurePolicy } = engine(handler);

        // Act
        const reading = await azurePolicy.read('11111111-2222-3333-4444-555555555555', scope(), null);

        // Assert
        assert.deepEqual(reading.results, []);
        assert.match(reading.notAssessedReason ?? '', /^Azure Policy has no recent compliance state for policy definition 11111111-2222-3333-4444-555555555555/);
    });
});

describe('Azure Policy engine: re-checking', () => {
    it('starts an evaluation scan of the target\'s subscription and reads after the wait', async () => {
        // Arrange
        const handler = new ReplayHandler()
            .reply('Resources', graph.subscriptions(SUBSCRIPTION))
            .reply('PolicyStates_TriggerSubscriptionEvaluation', policy.triggered());
        const { engine: azurePolicy } = engine(handler);
        const before = Date.now();

        // Act
        const fresh = await azurePolicy.requestFresh([POLICY_DEFINITION], scope({ azure_subscription: SUBSCRIPTION }));

        // Assert
        assert.equal(fresh.mode, 'after');
        const readAfter = fresh.mode === 'after' ? fresh.readAfter.getTime() : 0;
        assert.ok(readAfter >= before + WAIT_MS && readAfter <= Date.now() + WAIT_MS);
        const call = handler.calls('PolicyStates_TriggerSubscriptionEvaluation')[0]!;
        assert.equal(call.url.pathname, `/subscriptions/${SUBSCRIPTION}/providers/Microsoft.PolicyInsights/policyStates/latest/triggerEvaluation`);
        assert.equal(call.url.searchParams.get('api-version'), '2024-10-01');
        assert.equal(call.headers['authorization'], 'Bearer replayed-access-token');
        assert.match(call.headers['user-agent'] ?? '', /^complytrain-azure-connector\/test /);
        assert.deepEqual(handler.unused(), {});
    });

    it('starts a scan in every subscription of the management group for a target that names none', async () => {
        // Arrange
        const handler = new ReplayHandler()
            .reply('Resources', graph.subscriptions(SUBSCRIPTION, OTHER_SUBSCRIPTION))
            .reply('PolicyStates_TriggerSubscriptionEvaluation', policy.triggered(), policy.triggered());
        const { engine: azurePolicy } = engine(handler);

        // Act
        const fresh = await azurePolicy.requestFresh([POLICY_DEFINITION], scope());

        // Assert
        assert.equal(fresh.mode, 'after');
        assert.deepEqual(handler.calls('PolicyStates_TriggerSubscriptionEvaluation').map(c => c.url.pathname.split('/')[2]), [SUBSCRIPTION, OTHER_SUBSCRIPTION].sort());
    });

    it('is unavailable, and says why, when Azure refuses the scan', async () => {
        // Arrange
        const message = `The client '00000000-0000-0000-0000-000000000000' with object id '00000000-0000-0000-0000-000000000000' does not have authorization to perform action 'Microsoft.PolicyInsights/policyStates/triggerEvaluation/action' over scope '/subscriptions/${SUBSCRIPTION}' or the scope is invalid.`;
        const handler = new ReplayHandler()
            .reply('Resources', graph.subscriptions(SUBSCRIPTION))
            .reply('PolicyStates_TriggerSubscriptionEvaluation', armError(403, 'AuthorizationFailed', message));
        const { engine: azurePolicy, logger } = engine(handler);

        // Act
        const fresh = await azurePolicy.requestFresh([POLICY_DEFINITION], scope({ azure_subscription: SUBSCRIPTION }));

        // Assert
        assert.deepEqual(fresh, { mode: 'unavailable' });
        const warning = logger.lines.find(l => l.level === 'warn');
        assert.deepEqual(warning?.fields?.['notPossible'], [{ subscription: SUBSCRIPTION, reason: `HTTP 403 AuthorizationFailed: ${message}` }]);
    });

    it('asks Azure nothing when the install did not grant the right to start scans', async () => {
        // Arrange
        const handler = new ReplayHandler();
        const { engine: azurePolicy } = engine(handler, { evaluationAllowed: false });

        // Act
        const fresh = await azurePolicy.requestFresh([POLICY_DEFINITION], scope());

        // Assert
        assert.deepEqual(fresh, { mode: 'unavailable' });
        assert.equal(handler.requests.length, 0);
    });

    it('asks Azure nothing for a target outside the install\'s scope', async () => {
        // Arrange
        const handler = new ReplayHandler();
        const { engine: azurePolicy } = engine(handler, { installScope: parseInstallScope({ managementGroupId: INSTALL_GROUP, subscriptionIds: SUBSCRIPTION }) });

        // Act
        const fresh = await azurePolicy.requestFresh([POLICY_DEFINITION], scope({ azure_subscription: OTHER_SUBSCRIPTION }));

        // Assert
        assert.deepEqual(fresh, { mode: 'unavailable' });
        assert.equal(handler.requests.length, 0);
    });
});
