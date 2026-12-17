import { strict as assert } from 'node:assert';
import { describe, it } from 'node:test';
import { DefenderEngine, assessedResource } from '../src/defender-engine.ts';
import { SubscriptionResolver, parseInstallScope, type InstallScope } from '../src/scope.ts';
import { ReplayHandler } from './support/replay.ts';
import {
    ASSESSMENT_KEY, INSTALL_GROUP, OTHER_SUBSCRIPTION, SUBSCRIPTION, assessmentRows, capturingLogger, graph, replayedClients, withStatus
} from './support/setup.ts';

const VMSS1 = `/subscriptions/${SUBSCRIPTION}/resourcegroups/myrg/providers/microsoft.compute/virtualmachinescalesets/vmss1`;
const VMSS2 = `/subscriptions/${SUBSCRIPTION}/resourcegroups/myrg/providers/microsoft.compute/virtualmachinescalesets/vmss2`;

function engine(handler: ReplayHandler, installScope: InstallScope = parseInstallScope({ managementGroupId: INSTALL_GROUP })) {
    const clients = replayedClients(handler);
    const logger = capturingLogger();
    return {
        logger,
        engine: new DefenderEngine({ clients, installScope, resolver: new SubscriptionResolver(clients.resourceGraph, installScope.managementGroupId), logger })
    };
}

const scope = (dimensions: Record<string, string> = {}) => ({ targetCode: 'azure-production', targetKind: 'azure', dimensions });

function query(handler: ReplayHandler, index = 0): { query: string; managementGroups?: string[]; subscriptions?: string[]; options: Record<string, unknown> } {
    return handler.calls('Resources')[index]?.json as never;
}

describe('Defender for Cloud engine: reading', () => {
    it('reads the recommendation across the management group: Healthy passes, NotApplicable is not examined', async () => {
        // Arrange
        const handler = new ReplayHandler().reply('Resources', graph.page(assessmentRows()));
        const { engine: defender } = engine(handler);

        // Act
        const reading = await defender.read(ASSESSMENT_KEY, scope(), null);

        // Assert
        assert.deepEqual(reading, { results: [{ resourceId: VMSS1, passed: true }], sourceEvaluatedAt: null });
        const request = query(handler);
        assert.deepEqual(request.managementGroups, [INSTALL_GROUP]);
        assert.equal(request.subscriptions, undefined);
        assert.match(request.query, /^securityresources\n\| where type == 'microsoft\.security\/assessments'\n\| where name =~ '21300918-b2e3-0346-785f-c77ff57d243b'/);
        assert.deepEqual(request.options, { $top: 1000, resultFormat: 'objectArray' });
        assert.equal(handler.calls('Resources')[0]?.url.searchParams.get('api-version'), '2024-04-01');
        assert.deepEqual(handler.unused(), {});
    });

    it('fails an Unhealthy resource, with Defender for Cloud\'s description, cause and when it became unhealthy', async () => {
        // Arrange
        const [healthy, notApplicable] = assessmentRows();
        const handler = new ReplayHandler().reply('Resources', graph.page([
            withStatus(healthy!, { code: 'Unhealthy', cause: 'NoEndpointProtection', description: 'No endpoint protection solution is installed.', statusChangeDate: '2026-12-01T10:00:00Z' }),
            notApplicable!
        ]));
        const { engine: defender } = engine(handler);

        // Act
        const reading = await defender.read(ASSESSMENT_KEY, scope(), null);

        // Assert
        assert.deepEqual(reading.results, [{
            resourceId: VMSS1, passed: false,
            detail: 'No endpoint protection solution is installed. (NoEndpointProtection) Unhealthy since 2026-12-01T10:00:00Z.'
        }]);
    });

    it('names the recommendation when an Unhealthy status carries no description', async () => {
        // Arrange
        const [healthy] = assessmentRows();
        const handler = new ReplayHandler().reply('Resources', graph.page([withStatus(healthy!, { code: 'Unhealthy' })]));
        const { engine: defender } = engine(handler);

        // Act
        const reading = await defender.read(ASSESSMENT_KEY, scope(), null);

        // Assert
        assert.deepEqual(reading.results, [{ resourceId: VMSS1, passed: false, detail: 'Install endpoint protection solution on virtual machine scale sets' }]);
    });

    it('follows Resource Graph\'s skip token to the last page, repeating the same query and scope', async () => {
        // Arrange
        const [first, second] = assessmentRows();
        const handler = new ReplayHandler().reply('Resources',
            graph.page([first!], 'eyAibm8yIjogImx1Y2syIiwgImJ1dDIiOiAibmljZTIiLCAidHJ5MiI6ICIhIiB9'),
            graph.page([withStatus(second!, { code: 'Healthy' })]));
        const { engine: defender } = engine(handler);

        // Act
        const reading = await defender.read(ASSESSMENT_KEY, scope(), null);

        // Assert
        assert.deepEqual(reading.results.map(r => r.resourceId), [VMSS1, VMSS2]);
        assert.equal(query(handler, 1).options['$skipToken'], 'eyAibm8yIjogImx1Y2syIiwgImJ1dDIiOiAibmljZTIiLCAidHJ5MiI6ICIhIiB9');
        assert.equal(query(handler, 1).query, query(handler, 0).query);
        assert.deepEqual(query(handler, 1).managementGroups, [INSTALL_GROUP]);
    });

    it('reads only the target\'s subscription, and only when it is under the install\'s management group', async () => {
        // Arrange
        const handler = new ReplayHandler().reply('Resources',
            graph.subscriptions(SUBSCRIPTION, OTHER_SUBSCRIPTION),
            graph.page(assessmentRows()));
        const { engine: defender } = engine(handler);

        // Act
        const reading = await defender.read(ASSESSMENT_KEY, scope({ azure_subscription: SUBSCRIPTION.toUpperCase() }), null);

        // Assert
        assert.equal(reading.results.length, 1);
        assert.match(query(handler, 0).query, /^resourcecontainers\n/);
        assert.match(query(handler, 0).query, /\| where tostring\(ancestor\.name\) =~ 'myManagementGroup'/);
        assert.deepEqual(query(handler, 0).managementGroups, [INSTALL_GROUP]);
        assert.deepEqual(query(handler, 1).subscriptions, [SUBSCRIPTION]);
        assert.equal(query(handler, 1).managementGroups, undefined);
    });

    it('never reads a subscription outside the install\'s scope, whatever the target names', async () => {
        // Arrange
        const handler = new ReplayHandler().reply('Resources', graph.subscriptions(OTHER_SUBSCRIPTION));
        const { engine: defender } = engine(handler);

        // Act
        const reading = await defender.read(ASSESSMENT_KEY, scope({ azure_subscription: SUBSCRIPTION }), null);

        // Assert
        assert.deepEqual(reading.results, []);
        assert.equal(reading.notAssessedReason, 'The target\'s subscriptions are outside the subscriptions this connector was installed to read (management group myManagementGroup).');
        assert.equal(handler.calls('Resources').length, 1);
    });

    it('drops an assessment of a subscription the read did not ask for', async () => {
        // Arrange
        const [healthy] = assessmentRows();
        const handler = new ReplayHandler().reply('Resources', graph.page([{ ...healthy!, subscriptionId: OTHER_SUBSCRIPTION }]));
        const { engine: defender } = engine(handler, parseInstallScope({ managementGroupId: INSTALL_GROUP, subscriptionIds: SUBSCRIPTION }));

        // Act
        const reading = await defender.read(ASSESSMENT_KEY, scope(), null);

        // Assert
        assert.deepEqual(reading.results, []);
        assert.deepEqual(query(handler).subscriptions, [SUBSCRIPTION]);
    });

    it('says why nothing was examined when every assessment is NotApplicable', async () => {
        // Arrange
        const [, notApplicable] = assessmentRows();
        const handler = new ReplayHandler().reply('Resources', graph.page([notApplicable!]));
        const { engine: defender } = engine(handler);

        // Act
        const reading = await defender.read(ASSESSMENT_KEY, scope(), null);

        // Assert
        assert.deepEqual(reading, {
            results: [], sourceEvaluatedAt: null,
            notAssessedReason: `Defender for Cloud did not examine any resource in every subscription in management group ${INSTALL_GROUP} for recommendation ${ASSESSMENT_KEY}: it reports 1 as NotApplicable (OffByPolicy).`
        });
    });

    it('is NOT ASSESSED, with the reason, when Defender for Cloud has no assessment at all', async () => {
        // Arrange
        const handler = new ReplayHandler().reply('Resources', graph.page([]));
        const { engine: defender } = engine(handler);

        // Act
        const reading = await defender.read(ASSESSMENT_KEY, scope(), null);

        // Assert
        assert.deepEqual(reading.results, []);
        assert.match(reading.notAssessedReason ?? '', /^Defender for Cloud has no assessment of recommendation 21300918-b2e3-0346-785f-c77ff57d243b in every subscription/);
    });

    it('leaves resources outside Azure to the other clouds\' connectors', async () => {
        // Arrange
        const [healthy] = assessmentRows();
        const awsRow = { ...healthy!, properties: { ...(healthy!['properties'] as object), resourceDetails: { Source: 'Aws', Id: 'arn:aws:ec2:us-east-1:123456789012:instance/i-0abc' } } };
        const handler = new ReplayHandler().reply('Resources', graph.page([awsRow]));
        const { engine: defender } = engine(handler);

        // Act
        const reading = await defender.read(ASSESSMENT_KEY, scope(), null);

        // Assert
        assert.deepEqual(reading.results, []);
        assert.match(reading.notAssessedReason ?? '', /only on resources outside Azure \(1\)/);
    });

    it('refuses a result Resource Graph truncated without a skip token, rather than report resources as missing', async () => {
        // Arrange
        const handler = new ReplayHandler().reply('Resources', { ...graph.page(assessmentRows()), body: { ...(graph.page(assessmentRows()).body as object), resultTruncated: 'true' } });
        const { engine: defender } = engine(handler);

        // Act / Assert
        await assert.rejects(defender.read(ASSESSMENT_KEY, scope(), null), { name: 'IncompleteResultError' });
    });

    it('refuses a management group answer limited to its first 10,000 subscriptions', async () => {
        // Arrange
        const handler = new ReplayHandler().reply('Resources', { ...graph.page(assessmentRows()), headers: { 'x-ms-tenant-subscription-limit-hit': 'true' } });
        const { engine: defender } = engine(handler);

        // Act / Assert
        await assert.rejects(defender.read(ASSESSMENT_KEY, scope(), null), /first 10,000 subscriptions/);
    });

    it('retries Resource Graph throttling, then reads', async () => {
        // Arrange
        const handler = new ReplayHandler().reply('Resources',
            { status: 429, headers: { 'retry-after': '0', 'x-ms-user-quota-remaining': '0', 'x-ms-user-quota-resets-after': '00:00:00' } },
            graph.page(assessmentRows()));
        const { engine: defender } = engine(handler);

        // Act
        const reading = await defender.read(ASSESSMENT_KEY, scope(), null);

        // Assert
        assert.equal(reading.results.length, 1);
        assert.equal(handler.calls('Resources').length, 2);
    });

    it('supports assessment keys only', () => {
        const { engine: defender } = engine(new ReplayHandler());
        assert.equal(defender.supports(ASSESSMENT_KEY), true);
        assert.equal(defender.supports('S3.1'), false);
        assert.equal(defender.supports(`${ASSESSMENT_KEY}' or 1==1`), false);
    });
});

describe('Defender for Cloud engine: re-checking', () => {
    it('cannot ask Defender for Cloud to evaluate again, and asks Azure nothing', async () => {
        // Arrange
        const handler = new ReplayHandler();
        const { engine: defender, logger } = engine(handler);

        // Act
        const fresh = await defender.requestFresh([ASSESSMENT_KEY], scope());

        // Assert
        assert.deepEqual(fresh, { mode: 'unavailable' });
        assert.equal(handler.requests.length, 0);
        assert.match(logger.lines[0]?.message ?? '', /cannot be asked to evaluate a recommendation again/);
    });
});

describe('the assessed resource', () => {
    it('is the resource the assessment names, in lower case, under either spelling of the field', () => {
        const [row] = assessmentRows();
        assert.equal(assessedResource(row!), VMSS1);
        assert.equal(assessedResource({ ...row!, properties: { resourceDetails: { Source: 'Azure', Id: '/subscriptions/A/resourceGroups/B' } } }), '/subscriptions/a/resourcegroups/b');
    });

    it('falls back to the assessment\'s own id without its Security provider suffix', () => {
        const [row] = assessmentRows();
        assert.equal(assessedResource({ id: row!['id'], properties: {} }), VMSS1);
    });
});
