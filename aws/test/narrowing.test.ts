/**
 * One install covers the organisation, so the shipped catalogue narrows each
 * read by what the bound target names: nothing (the organisation), an
 * organisational unit, an account, or an account and a region.
 */

import { strict as assert } from 'node:assert';
import { describe, it } from 'node:test';
import type { OccurrenceWorkItem } from '@complytrain/control-connector-core';
import { startComplyTrainStandIn } from '../../core/test/support/complytrain-stand-in.ts';
import { loadCatalogues } from '../src/catalogue.ts';
import { runWorker } from '../src/worker.ts';
import { ReplayHandler, fixture } from './support/replay.ts';
import { HOME_ACCOUNT, dynamo, finding, findingsPage, lambdaContext, secretValue } from './support/setup.ts';
import { PRODUCER, SIGNING_SECRET, enrolled, occurrence, workerDeps } from './support/worker-setup.ts';

const OU = 'ou-examplerootid111-exampleouid111';
/** An account of the documented OU (ListAccountsForParent example). */
const OU_ACCOUNT = '333333333333';
const HOME_TRAIL = 'arn:aws:cloudtrail:us-east-1:123456789012:trail/TestTrail-DO-NOT-DELETE';
const HOME_TRAIL_EAST_2 = 'arn:aws:cloudtrail:us-east-2:123456789012:trail/AWSMacieTrail-DO-NOT-EDIT';
const OU_TRAIL = `arn:aws:cloudtrail:us-east-1:${OU_ACCOUNT}:trail/TestTrail-DO-NOT-DELETE`;

/** The documented consolidated CloudTrail.2 failure, as it would read from an account in the OU. */
function ouAccountFailure(): Record<string, unknown> {
    const documented = finding('01-securityhub-control-failed-consolidated-cloudtrail2.json');
    const [resource] = documented['Resources'] as Array<Record<string, unknown>>;
    return { ...documented, Id: `${String(documented['Id'])}-ou`, AwsAccountId: OU_ACCOUNT, Resources: [{ ...resource, Id: OU_TRAIL }] };
}

/** Security Hub's answer holding failures from three resources in two accounts and two regions, whatever was asked. */
function everything() {
    return findingsPage([
        finding('01-securityhub-control-failed-consolidated-cloudtrail2.json'),
        finding('01-securityhub-control-failed-fsbp-cloudtrail2.json'),
        ouAccountFailure()
    ]);
}

async function report(target: OccurrenceWorkItem, configure: (handler: ReplayHandler) => void) {
    const standIn = await startComplyTrainStandIn({ producerCode: PRODUCER, secret: SIGNING_SECRET, work: [target] });
    try {
        const handler = new ReplayHandler()
            .reply('PutItem', dynamo.written())
            .reply('GetSecretValue', secretValue(enrolled()))
            .reply('GetItem', dynamo.noItem())
            .reply('DeleteItem', dynamo.deleted());
        configure(handler);
        const deps = workerDeps(handler, standIn.url);
        deps.catalogues = loadCatalogues();

        await runWorker('tick', lambdaContext(), deps);

        assert.deepEqual(handler.unused(), {});
        const sent = standIn.reports[0]?.report;
        assert.ok(sent, 'a report was sent');
        const filters = (handler.calls('GetFindings')[0]?.json as { Filters: Record<string, Array<{ Value: string }>> }).Filters;
        return {
            report: sent,
            failing: (sent.findings ?? []).map(f => f['resource']).sort(),
            accountsAsked: filters['AwsAccountId']?.map(f => f.Value) ?? null,
            regionsAsked: filters['Region']?.map(f => f.Value) ?? null,
            handler
        };
    } finally {
        await standIn.close();
    }
}

describe('narrowing a control to its target', () => {
    it('reads the whole organisation for a target that names nothing', async () => {
        const result = await report(occurrence('AWS-CloudTrail.2', {}), h => h.reply('GetFindings', everything()));
        assert.equal(result.accountsAsked, null);
        assert.equal(result.regionsAsked, null);
        assert.deepEqual(result.failing, [HOME_TRAIL, HOME_TRAIL_EAST_2, OU_TRAIL].sort());
        assert.equal(result.report.examined, 3);
    });

    it('reads only the accounts of an organisational unit, nested units included', async () => {
        const result = await report(occurrence('AWS-CloudTrail.2', { aws_ou: OU }), h => h
            .reply('ListAccountsForParent', { status: 200, body: fixture('aws-docs/organizations-list-accounts-for-parent.json') })
            .reply('ListOrganizationalUnitsForParent', { status: 200, body: { OrganizationalUnits: [] } })
            .reply('GetFindings', everything()));
        assert.deepEqual(result.accountsAsked, [OU_ACCOUNT, '444444444444']);
        assert.deepEqual(result.failing, [OU_TRAIL]);
        assert.equal(result.report.examined, 1);
    });

    it('reads only its own account for an account target, and never reports another account\'s failures', async () => {
        const result = await report(occurrence('AWS-CloudTrail.2', { aws_account: HOME_ACCOUNT }), h => h.reply('GetFindings', everything()));
        assert.deepEqual(result.accountsAsked, [HOME_ACCOUNT]);
        assert.equal(result.regionsAsked, null);
        assert.deepEqual(result.failing, [HOME_TRAIL, HOME_TRAIL_EAST_2]);
        assert.ok(!result.failing.includes(OU_TRAIL));
        assert.equal(result.report.examined, 2);
    });

    it('reads only that account in that region for an account-and-region target', async () => {
        const result = await report(occurrence('AWS-CloudTrail.2', { aws_account: HOME_ACCOUNT, region: 'us-east-1' }), h => h.reply('GetFindings', everything()));
        assert.deepEqual(result.accountsAsked, [HOME_ACCOUNT]);
        assert.deepEqual(result.regionsAsked, ['us-east-1']);
        assert.deepEqual(result.failing, [HOME_TRAIL]);
        assert.equal(result.report.examined, 1);
    });

    it('ignores target dimensions the route does not name', async () => {
        const result = await report(occurrence('AWS-CloudTrail.2', { business_unit: 'payments' }), h => h.reply('GetFindings', everything()));
        assert.equal(result.accountsAsked, null);
        assert.equal(result.report.examined, 3);
    });
});
