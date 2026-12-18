import { strict as assert } from 'node:assert';
import { describe, it } from 'node:test';
import { assetKeys, findingKeys, meetsConditions, projectNumber } from '../src/asset-counting.ts';
import { fixture } from './support/replay.ts';

const instance = fixture('google-docs/sqladmin-instance-postgres.json');

describe('asset counting: conditions on a resource', () => {
    it('reads a field, a nested field and every element of a list', () => {
        // Arrange
        const resource = { ...(instance as object), ipAddresses: [{ type: 'PRIVATE', ipAddress: '10.0.0.3' }, { type: 'PRIMARY', ipAddress: '34.1.2.3' }] };

        // Act / Assert
        assert.equal(meetsConditions([{ field: 'databaseVersion', startsWith: ['POSTGRES_'] }], resource), true);
        assert.equal(meetsConditions([{ field: 'databaseVersion', startsWith: ['MYSQL_'] }], resource), false);
        assert.equal(meetsConditions([{ field: 'settings.availabilityType', anyOf: ['REGIONAL'] }], resource), true);
        assert.equal(meetsConditions([{ field: 'ipAddresses[].type', anyOf: ['PRIMARY'] }], resource), true);
        assert.equal(meetsConditions([{ field: 'ipAddresses[].type', noneOf: ['PRIMARY'] }], resource), false);
    });

    it('treats a missing field as holding no value: noneOf holds, anyOf and startsWith do not', () => {
        // Act / Assert: the documented instance has no instanceType and no ipAddresses.
        assert.equal(meetsConditions([{ field: 'instanceType', noneOf: ['READ_REPLICA_INSTANCE'] }], instance), true);
        assert.equal(meetsConditions([{ field: 'instanceType', anyOf: ['CLOUD_SQL_INSTANCE'] }], instance), false);
        assert.equal(meetsConditions([{ field: 'ipAddresses[].type', startsWith: ['PRI'] }], instance), false);
    });

    it('requires every condition', () => {
        // Act / Assert
        assert.equal(meetsConditions([
            { field: 'databaseVersion', startsWith: ['POSTGRES_'] },
            { field: 'state', anyOf: ['SUSPENDED'] }
        ], instance), false);
    });
});

describe('asset counting: matching findings to assets', () => {
    it('reads a project number from a project name in either form', () => {
        // Act / Assert
        assert.equal(projectNumber('projects/1032183397765'), '1032183397765');
        assert.equal(projectNumber('//cloudresourcemanager.googleapis.com/projects/1032183397765'), '1032183397765');
        assert.equal(projectNumber('projects/eventapps-27705'), null);
        assert.equal(projectNumber(null), null);
    });

    it('meets a finding named with the project number and the numeric id to an asset named with the project ID and its name', () => {
        // Act
        const asset = assetKeys('//compute.googleapis.com/projects/calcium-vial-280707/global/firewalls/allow-ssh', '640212467712', '3199326669616479704');
        const failing = findingKeys('//compute.googleapis.com/projects/calcium-vial-280707/global/firewalls/3199326669616479704', '640212467712');

        // Assert
        assert.ok(failing.some(key => asset.includes(key)));
        assert.deepEqual(asset, [
            '//compute.googleapis.com/projects/640212467712/global/firewalls/allow-ssh',
            '//compute.googleapis.com/projects/640212467712/global/firewalls/3199326669616479704'
        ]);
    });

    it('meets a finding on a project with a project asset of another service on the project number', () => {
        // Act
        const asset = assetKeys('//compute.googleapis.com/projects/eventapps-27705', '1032183397765', null);
        const failing = findingKeys('//cloudresourcemanager.googleapis.com/projects/1032183397765', '1032183397765');

        // Assert
        assert.ok(failing.includes('project:1032183397765'));
        assert.ok(asset.includes('project:1032183397765'));
    });

    it('keeps a name outside any project as it is, and does not meet different resources', () => {
        // Act
        const bucket = assetKeys('//storage.googleapis.com/acme-logs', null, '1234');
        const other = findingKeys('//storage.googleapis.com/acme-backups', null);

        // Assert
        assert.deepEqual(bucket, ['//storage.googleapis.com/acme-logs', '//storage.googleapis.com/1234']);
        assert.equal(other.some(key => bucket.includes(key)), false);
    });
});
