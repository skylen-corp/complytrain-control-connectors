import { strict as assert } from 'node:assert';
import { describe, it } from 'node:test';
import { AccountResolver, ScopeError, describeScope, parseStackScope, resolveScope } from '../src/scope.ts';
import { ReplayHandler, fixture, jsonError } from './support/replay.ts';
import { replayedClients } from './support/setup.ts';

const accountsAnswer = () => ({ status: 200, body: fixture('aws-docs/organizations-list-accounts-for-parent.json') });
const unitsAnswer = () => ({ status: 200, body: fixture('aws-docs/organizations-list-organizational-units-for-parent.json') });
const noAccounts = () => ({ status: 200, body: { Accounts: [] } });
const noUnits = () => ({ status: 200, body: { OrganizationalUnits: [] } });

describe('stack scope parameters', () => {
    it('reads the comma-separated parameters, empty meaning everything', () => {
        assert.deepEqual(parseStackScope({ organizationalUnitIds: '', accountIds: '', regions: '' }), { organizationalUnitIds: [], accountIds: [], regions: [] });
        assert.deepEqual(parseStackScope({
            organizationalUnitIds: 'ou-examplerootid111-exampleouid111, r-examplerootid111',
            accountIds: '123456789012,123456789012,111122223333',
            regions: 'eu-central-1,us-gov-west-1'
        }), {
            organizationalUnitIds: ['ou-examplerootid111-exampleouid111', 'r-examplerootid111'],
            accountIds: ['123456789012', '111122223333'],
            regions: ['eu-central-1', 'us-gov-west-1']
        });
    });

    it('refuses values that are not ids', () => {
        assert.throws(() => parseStackScope({ accountIds: '12345' }), ScopeError);
        assert.throws(() => parseStackScope({ organizationalUnitIds: 'o-exampleorgid' }), ScopeError);
        assert.throws(() => parseStackScope({ regions: 'Frankfurt' }), ScopeError);
    });
});

describe('resolving a target\'s scope', () => {
    it('narrows the stack\'s accounts and regions by the target\'s dimensions', async () => {
        // Arrange
        const resolver = new AccountResolver(replayedClients(new ReplayHandler()).organizations);
        const stack = parseStackScope({ accountIds: '123456789012,111122223333', regions: 'eu-central-1,eu-west-1' });

        // Act
        const narrowed = await resolveScope(stack, { aws_account: '111122223333', region: 'eu-west-1' }, resolver);
        const outside = await resolveScope(stack, { aws_account: '999999999999' }, resolver);
        const wrongRegion = await resolveScope(stack, { region: 'us-east-1' }, resolver);
        const malformed = await resolveScope(stack, { aws_account: 'prod' }, resolver);

        // Assert
        assert.deepEqual(narrowed, { inScope: true, scope: { accounts: ['111122223333'], regions: ['eu-west-1'] } });
        assert.equal(outside.inScope, false);
        assert.equal(wrongRegion.inScope, false);
        assert.deepEqual(malformed, { inScope: false, reason: 'The target\'s aws_account "prod" is not an AWS account id.' });
    });

    it('lists the accounts under an organisational unit, nested units included', async () => {
        // Arrange: the root has the two documented units; the first holds the two documented accounts.
        const handler = new ReplayHandler()
            .reply('ListAccountsForParent', noAccounts(), accountsAnswer(), noAccounts())
            .reply('ListOrganizationalUnitsForParent', unitsAnswer(), noUnits(), noUnits());
        const resolver = new AccountResolver(replayedClients(handler).organizations);

        // Act
        const resolved = await resolveScope(parseStackScope({ organizationalUnitIds: 'r-examplerootid111' }), {}, resolver);
        // A second read inside the cache's lifetime asks AWS nothing.
        await resolveScope(parseStackScope({ organizationalUnitIds: 'r-examplerootid111' }), {}, resolver);

        // Assert
        assert.deepEqual(resolved, { inScope: true, scope: { accounts: ['333333333333', '444444444444'], regions: null } });
        assert.deepEqual(handler.calls('ListAccountsForParent').map(r => (r.json as { ParentId: string }).ParentId),
            ['r-examplerootid111', 'ou-examplerootid111-exampleouid111', 'ou-examplerootid111-exampleouid222']);
        assert.deepEqual(handler.unused(), {});
    });

    it('intersects the target\'s organisational unit with the stack\'s accounts', async () => {
        // Arrange
        const handler = new ReplayHandler()
            .reply('ListAccountsForParent', accountsAnswer())
            .reply('ListOrganizationalUnitsForParent', noUnits());
        const resolver = new AccountResolver(replayedClients(handler).organizations);

        // Act
        const resolved = await resolveScope(parseStackScope({ accountIds: '444444444444,555555555555' }),
            { aws_ou: 'ou-examplerootid111-exampleouid111' }, resolver);

        // Assert
        assert.deepEqual(resolved, { inScope: true, scope: { accounts: ['444444444444'], regions: null } });
    });

    it('says how to fix it when this account may not read AWS Organizations', async () => {
        // Arrange
        const handler = new ReplayHandler().reply('ListAccountsForParent',
            jsonError(400, 'AccessDeniedException', 'You don\'t have permissions to perform the requested operation.'));
        const resolver = new AccountResolver(replayedClients(handler).organizations);

        // Act + Assert
        await assert.rejects(resolveScope(parseStackScope({ organizationalUnitIds: 'ou-examplerootid111-exampleouid111' }), {}, resolver),
            (error: Error) => error instanceof ScopeError && /delegated Organizations administration/.test(error.message));
    });

    it('describes a scope in a sentence', () => {
        assert.equal(describeScope({ accounts: null, regions: null }), 'every account in every aggregated region');
        assert.equal(describeScope({ accounts: ['123456789012'], regions: ['eu-central-1'] }), 'account 123456789012 in region eu-central-1');
        assert.equal(describeScope({ accounts: ['1', '2', '3', '4', '5', '6'], regions: ['a', 'b'] }), '6 accounts in regions a, b');
    });
});
