import { strict as assert } from 'node:assert';
import { describe, it } from 'node:test';
import { queryAll, SUBSCRIPTION_GROUP_SIZE } from '../src/resource-graph.ts';
import { SubscriptionResolver, describeScope, parseInstallScope, resolveScope } from '../src/scope.ts';
import { ReplayHandler } from './support/replay.ts';
import { INSTALL_GROUP, OTHER_SUBSCRIPTION, SUBSCRIPTION, graph, replayedClients } from './support/setup.ts';

const THIRD = '00000000-0000-0000-0000-000000000003';

function resolver(handler: ReplayHandler): SubscriptionResolver {
    return new SubscriptionResolver(replayedClients(handler).resourceGraph, INSTALL_GROUP);
}

describe('install scope', () => {
    it('reads the management group and the subscription list as the template passes them', () => {
        assert.deepEqual(parseInstallScope({ managementGroupId: ' myManagementGroup ', subscriptionIds: `${SUBSCRIPTION.toUpperCase()}, ${OTHER_SUBSCRIPTION},${SUBSCRIPTION}` }), {
            managementGroupId: 'myManagementGroup', subscriptionIds: [SUBSCRIPTION, OTHER_SUBSCRIPTION]
        });
        assert.deepEqual(parseInstallScope({ managementGroupId: 'mg-prod_(eu).1' }).subscriptionIds, []);
    });

    it('refuses values that are not a management group or subscription id', () => {
        assert.throws(() => parseInstallScope({ managementGroupId: '' }), /Management group id "" is not valid/);
        assert.throws(() => parseInstallScope({ managementGroupId: 'ends.with.' }), /is not valid/);
        assert.throws(() => parseInstallScope({ managementGroupId: 'quote\'s' }), /is not valid/);
        assert.throws(() => parseInstallScope({ managementGroupId: 'm'.repeat(91) }), /is not valid/);
        assert.throws(() => parseInstallScope({ managementGroupId: INSTALL_GROUP, subscriptionIds: 'prod' }), /Subscription id "prod" is not valid/);
    });
});

describe('target scope', () => {
    const install = parseInstallScope({ managementGroupId: INSTALL_GROUP });

    it('is the whole management group for a target without dimensions, and asks Azure nothing', async () => {
        const handler = new ReplayHandler();
        assert.deepEqual(await resolveScope(install, {}, resolver(handler)), { inScope: true, scope: { managementGroupId: INSTALL_GROUP, subscriptions: null } });
        assert.equal(handler.requests.length, 0);
    });

    it('narrows to the subscriptions of a nested management group, once per lifetime of the cache', async () => {
        // Arrange
        const handler = new ReplayHandler().reply('Resources', graph.subscriptions(SUBSCRIPTION, OTHER_SUBSCRIPTION), graph.subscriptions(SUBSCRIPTION, OTHER_SUBSCRIPTION, THIRD));
        const subscriptions = resolver(handler);

        // Act
        const first = await resolveScope(install, { azure_management_group: 'mg-prod' }, subscriptions);
        const again = await resolveScope(install, { azure_management_group: 'MG-PROD' }, subscriptions);

        // Assert
        assert.deepEqual(first, { inScope: true, scope: { managementGroupId: INSTALL_GROUP, subscriptions: [SUBSCRIPTION, OTHER_SUBSCRIPTION].sort() } });
        assert.deepEqual(again, first);
        const queries = handler.calls('Resources').map(r => r.json as { query: string; managementGroups: string[] });
        assert.match(queries[0]?.query ?? '', /\| where tostring\(ancestor\.name\) =~ 'mg-prod'\n\| project id, subscriptionId$/);
        assert.match(queries[1]?.query ?? '', /=~ 'myManagementGroup'/);
        assert.deepEqual(queries.map(q => q.managementGroups), [[INSTALL_GROUP], [INSTALL_GROUP]]);
        assert.equal(handler.calls('Resources').length, 2);
    });

    it('keeps the subscription a target names only when it is also under the group it names', async () => {
        // Arrange
        const handler = new ReplayHandler().reply('Resources', graph.subscriptions(OTHER_SUBSCRIPTION));

        // Act
        const resolution = await resolveScope(parseInstallScope({ managementGroupId: INSTALL_GROUP, subscriptionIds: SUBSCRIPTION }),
            { azure_subscription: SUBSCRIPTION, azure_management_group: 'mg-other' }, resolver(handler));

        // Assert
        assert.deepEqual(resolution, {
            inScope: false,
            reason: 'The target\'s subscriptions are outside the subscriptions this connector was installed to read (management group myManagementGroup and its subscriptionIds).'
        });
    });

    it('needs no lookup when the install lists its subscriptions and the target is the install\'s group', async () => {
        const handler = new ReplayHandler();
        const resolution = await resolveScope(parseInstallScope({ managementGroupId: INSTALL_GROUP, subscriptionIds: `${SUBSCRIPTION},${OTHER_SUBSCRIPTION}` }),
            { azure_management_group: INSTALL_GROUP }, resolver(handler));
        assert.deepEqual(resolution, { inScope: true, scope: { managementGroupId: INSTALL_GROUP, subscriptions: [SUBSCRIPTION, OTHER_SUBSCRIPTION].sort() } });
        assert.equal(handler.requests.length, 0);
    });

    it('puts a dimension value it cannot use out of scope, with the reason, instead of reading everything', async () => {
        const handler = new ReplayHandler();
        assert.deepEqual(await resolveScope(install, { azure_subscription: 'production' }, resolver(handler)), {
            inScope: false, reason: 'The target\'s azure_subscription "production" is not an Azure subscription id.'
        });
        assert.deepEqual(await resolveScope(install, { azure_management_group: 'x\' or 1==1' }, resolver(handler)), {
            inScope: false, reason: 'The target\'s azure_management_group "x\' or 1==1" is not a management group id.'
        });
        assert.equal(handler.requests.length, 0);
    });

    it('is described in words for the reasons it gives', () => {
        assert.equal(describeScope({ managementGroupId: INSTALL_GROUP, subscriptions: null }), 'every subscription in management group myManagementGroup');
        assert.equal(describeScope({ managementGroupId: INSTALL_GROUP, subscriptions: [SUBSCRIPTION] }), `subscription ${SUBSCRIPTION}`);
        assert.equal(describeScope({ managementGroupId: INSTALL_GROUP, subscriptions: Array.from({ length: 6 }, (_, i) => `${i}`) }), '6 subscriptions');
    });
});

describe('Resource Graph paging', () => {
    it('queries a long subscription list in groups', async () => {
        // Arrange
        const many = Array.from({ length: 250 }, (_, i) => `00000000-0000-0000-0000-${String(i).padStart(12, '0')}`);
        const handler = new ReplayHandler().reply('Resources', graph.documented(), graph.documented(), graph.documented());

        // Act
        const rows = await queryAll(replayedClients(handler).resourceGraph, 'Resources | project id, name', { subscriptions: many });

        // Assert
        const groups = handler.calls('Resources').map(r => (r.json as { subscriptions: string[] }).subscriptions.length);
        assert.deepEqual(groups, [SUBSCRIPTION_GROUP_SIZE, SUBSCRIPTION_GROUP_SIZE, 50]);
        assert.equal(rows.length, 3 * (graph.documented().body as { data: unknown[] }).data.length);
    });

    it('refuses an answer without a row list', async () => {
        const handler = new ReplayHandler().reply('Resources', { status: 200, body: { ...(graph.documented().body as object), data: { columns: [], rows: [] } } });
        await assert.rejects(queryAll(replayedClients(handler).resourceGraph, 'Resources | project id', { managementGroup: INSTALL_GROUP }), /without a row list/);
    });

    it('fails with Azure\'s reason when the identity may not read the management group', async () => {
        // Arrange
        const handler = new ReplayHandler().reply('Resources', {
            status: 403,
            body: { error: { code: 'AuthorizationFailed', message: `The client does not have authorization to perform action 'Microsoft.ResourceGraph/resources/read' over scope '/providers/Microsoft.Management/managementGroups/${INSTALL_GROUP}'.` } }
        });

        // Act / Assert
        await assert.rejects(queryAll(replayedClients(handler).resourceGraph, 'Resources | project id', { managementGroup: INSTALL_GROUP }), {
            name: 'RestError', statusCode: 403, code: 'AuthorizationFailed'
        });
    });
});
