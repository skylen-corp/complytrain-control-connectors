import { strict as assert } from 'node:assert';
import { describe, it } from 'node:test';
import shipped from '../catalogue/gcp-security-controls.json' with { type: 'json' };
import { loadCatalogue } from '../src/catalogue.ts';
import { SecurityCommandCenterEngine } from '../src/security-command-center-engine.ts';
import { parseInstallScope } from '../src/scope.ts';
import { GoogleClients } from '../src/google-clients.ts';
import { capturingLogger, presetTokenClient } from './support/setup.ts';

describe('shipped catalogue', () => {
    it('parses, with one route per Security Health Analytics category the engine supports', () => {
        // Arrange
        const catalogue = loadCatalogue();
        const engine = new SecurityCommandCenterEngine({
            clients: new GoogleClients({ endpoint: 'http://127.0.0.1:9', authClient: presetTokenClient() }), counting: catalogue.counting,
            availability: catalogue.availability, activation: { level: 'organization', parentHasStandardLegacy: false },
            installScope: parseInstallScope({ organizationId: '1' }), location: 'global', logger: capturingLogger()
        });

        // Assert
        assert.equal(catalogue.pack.code, 'gcp-security-controls');
        assert.ok(catalogue.routes.length >= 100, `${catalogue.routes.length} routes`);
        for (const route of catalogue.routes) {
            const check = route.checks[0];
            assert.equal(route.checks.length, 1);
            assert.equal(check?.engine, 'security-command-center');
            assert.ok(engine.supports(check?.checkId ?? ''), check?.checkId);
            assert.equal(route.implementationCode, `GCP-${check?.checkId}`);
            assert.deepEqual(route.targetKinds, ['gcp']);
            assert.deepEqual(route.scopeDimensions, []);
            assert.deepEqual(route.optionalDimensions, ['gcp_folder', 'gcp_project']);
            assert.ok(catalogue.counting.get(check?.checkId ?? '')?.types.length, `${check?.checkId} names the assets it examines`);
        }
        assert.equal(new Set(catalogue.routes.map(r => r.implementationCode)).size, catalogue.routes.length);
        assert.equal(catalogue.counting.size, catalogue.routes.length);
    });

    it('narrows each single-engine Cloud SQL detector to its engine\'s instances, and says why it cannot narrow the others', () => {
        // Act
        const counting = loadCatalogue().counting;

        // Assert
        assert.deepEqual(counting.get('SQL_LOG_CONNECTIONS_DISABLED'), {
            types: ['sqladmin.googleapis.com/Instance'],
            counting: 'narrowed',
            narrowing: { description: 'Cloud SQL for PostgreSQL instances (databaseVersion POSTGRES_…)', where: [{ field: 'databaseVersion', startsWith: ['POSTGRES_'] }] }
        });
        assert.deepEqual(counting.get('SQL_LOCAL_INFILE')?.narrowing?.where, [{ field: 'databaseVersion', startsWith: ['MYSQL_'] }]);
        assert.deepEqual(counting.get('SQL_TRACE_FLAG_3625')?.narrowing?.where, [{ field: 'databaseVersion', startsWith: ['SQLSERVER_'] }]);
        assert.equal(counting.get('SQL_PUBLIC_IP')?.counting, 'exact');
        assert.equal(counting.get('OPEN_FIREWALL')?.counting, 'not_narrowable');
        assert.match(counting.get('OPEN_FIREWALL')?.caveat ?? '', /Firewall rules created by GKE/);
        for (const [category, assets] of counting) {
            if (assets.counting === 'not_narrowable') assert.ok(assets.caveat, category);
            if (assets.counting === 'narrowed') assert.ok(assets.narrowing?.where || assets.narrowing?.query, category);
            if (assets.counting === 'exact') assert.equal(assets.caveat, undefined, category);
        }
    });

    it('says so when the searched type also returns resources of a type the detector is not documented for', () => {
        // Act
        const counting = loadCatalogue().counting;

        // Assert: Cloud Asset Inventory's search for BackendService and Disk also returns the regional ones.
        assert.deepEqual(counting.get('LOAD_BALANCER_LOGGING_DISABLED'), {
            types: ['compute.googleapis.com/BackendService'],
            documentedTypes: ['compute.googleapis.com/BackendServices'],
            counting: 'not_narrowable',
            caveat: 'Cloud Asset Inventory\'s search for compute.googleapis.com/BackendService also returns the resources of compute.googleapis.com/RegionBackendService, '
                + 'which the findings reference does not list for this detector; they are counted, and pass.'
        });
        const disks = counting.get('DISK_CSEK_DISABLED');
        assert.equal(disks?.counting, 'narrowed');
        assert.equal(disks?.narrowing?.query, 'sccSecurityMarks.enforce_customer_supplied_disk_encryption_keys=true');
        assert.match(disks?.caveat ?? '', /also returns the resources of compute\.googleapis\.com\/RegionDisk/);
        // A detector documented for both the regional and the global type is searched once, and only what neither names is a caveat.
        const location = counting.get('ORG_POLICY_LOCATION_RESTRICTION')?.caveat ?? '';
        assert.doesNotMatch(location, /RegionDisk/);
        assert.match(location, /searches compute\.googleapis\.com\/RegionBackendService as compute\.googleapis\.com\/BackendService; that search also returns the resources of compute\.googleapis\.com\/BackendService/);
    });

    it('searches the asset type Cloud Asset Inventory knows where the findings reference misspells one, and records both', () => {
        // Act
        const assets = loadCatalogue().counting.get('ALLOYDB_PUBLIC_IP');

        // Assert
        assert.deepEqual(assets?.types, ['alloydb.googleapis.com/Instance']);
        assert.deepEqual(assets?.documentedTypes, ['alloydb.googleapis.com/Instances']);
    });

    it('records where its categories came from and when', () => {
        // Assert
        assert.equal(shipped.source.url, 'https://cloud.google.com/security-command-center/docs/concepts-vulnerabilities-findings');
        assert.equal(shipped.source.assetTypesUrl, 'https://cloud.google.com/asset-inventory/docs/supported-asset-types');
        assert.match(shipped.source.retrieved, /^\d{4}-\d{2}-\d{2}$/);
        assert.equal(shipped.source.generator, 'gcp/scripts/generate-catalogue.ts');
    });

    it('holds the detectors of the documented examples the tests replay', () => {
        // Act
        const codes = new Set(loadCatalogue().routes.map(r => r.implementationCode));

        // Assert
        for (const code of ['GCP-API_KEY_APIS_UNRESTRICTED', 'GCP-OPEN_FIREWALL', 'GCP-ADMIN_SERVICE_ACCOUNT', 'GCP-ALLOYDB_AUTO_BACKUP_DISABLED']) {
            assert.ok(codes.has(code), code);
        }
    });

    it('refuses a check that does not say which assets its detector examines, or says it in a way the engine cannot count by', () => {
        // Arrange
        const withAssets = (assets: unknown) => ({
            schemaVersion: 1,
            pack: { code: 'gcp-security-controls', version: '1.0.0' },
            routes: [{ implementationCode: 'GCP-X', checks: [{ engine: 'security-command-center', checkId: 'X', availability: 'any_activation', ...(assets === undefined ? {} : { assets }) }], targetKinds: ['gcp'], scopeDimensions: [] }]
        });

        // Act / Assert
        assert.throws(() => loadCatalogue(withAssets(undefined)), /routes\[0\]\.checks\[0\]\.assets must say which assets the detector examines/);
        assert.throws(() => loadCatalogue(withAssets({ types: ['compute.googleapis.com/Firewall'], counting: 'roughly' })), /counting must be one of exact, narrowed, not_narrowable/);
        assert.throws(() => loadCatalogue(withAssets({ types: ['Firewall'], counting: 'exact' })), /"Firewall" is not an asset type/);
        assert.throws(() => loadCatalogue(withAssets({ types: ['compute.googleapis.com/Firewall'], counting: 'narrowed' })), /narrowing must be an object/);
        assert.throws(() => loadCatalogue(withAssets({ types: ['compute.googleapis.com/Firewall'], counting: 'not_narrowable' })), /caveat must be a non-empty text/);
        assert.throws(() => loadCatalogue(withAssets({ types: ['compute.googleapis.com/Firewall'], counting: 'exact', caveat: 'x' })), /caveat is not allowed when counting is exact/);
        assert.throws(() => loadCatalogue(withAssets({
            types: ['compute.googleapis.com/Disk'], counting: 'narrowed', narrowing: { description: 'x', query: 'y' }, caveat: ''
        })), /caveat must be a non-empty text/);
        assert.throws(() => loadCatalogue(withAssets({
            types: ['sqladmin.googleapis.com/Instance'], counting: 'narrowed', narrowing: { description: 'x', where: [{ field: 'databaseVersion', anyOf: ['A'], noneOf: ['B'] }] }
        })), /must have exactly one of anyOf, noneOf, startsWith/);
        assert.throws(() => loadCatalogue(withAssets({
            types: ['sqladmin.googleapis.com/Instance'], counting: 'narrowed', narrowing: { description: 'x', where: [{ field: 'settings..tier', anyOf: ['A'] }] }
        })), /must name a field path/);
        assert.throws(() => loadCatalogue(withAssets({ types: ['sqladmin.googleapis.com/Instance'], counting: 'narrowed', narrowing: { description: 'x' } })), /must have a query or conditions/);
    });

    it('records which Security Command Center activation offers each detector, as the findings reference says', () => {
        // Act
        const availability = loadCatalogue().availability;

        // Assert
        const tally = (offer: string) => [...availability.values()].filter(a => a === offer).length;
        assert.equal(availability.size, shipped.routes.length);
        assert.equal(tally('organization_activation'), 6);
        assert.equal(tally('project_activation_needs_standard_legacy'), 24);
        assert.equal(availability.get('MFA_NOT_ENFORCED'), 'organization_activation');
        assert.equal(availability.get('DEFAULT_NETWORK'), 'project_activation_needs_standard_legacy');
        assert.equal(availability.get('OPEN_FIREWALL'), 'any_activation');
    });

    it('refuses a check that does not say which activation offers its detector', () => {
        // Arrange
        const withAvailability = (availability: unknown) => ({
            schemaVersion: 1,
            pack: { code: 'gcp-security-controls', version: '1.0.0' },
            routes: [{
                implementationCode: 'GCP-X', targetKinds: ['gcp'], scopeDimensions: [],
                checks: [{ engine: 'security-command-center', checkId: 'X', assets: { types: ['compute.googleapis.com/Firewall'], counting: 'exact' }, ...(availability === undefined ? {} : { availability }) }]
            }]
        });

        // Act / Assert
        assert.throws(() => loadCatalogue(withAvailability(undefined)),
            /routes\[0\]\.checks\[0\]\.availability must be one of any_activation, organization_activation, project_activation_needs_standard_legacy/);
        assert.throws(() => loadCatalogue(withAvailability('premium_only')), /availability must be one of/);
        assert.equal(loadCatalogue(withAvailability('organization_activation')).availability.get('X'), 'organization_activation');
    });

    it('refuses a route to an engine this release does not have', () => {
        // Act / Assert
        assert.throws(() => loadCatalogue({
            schemaVersion: 1,
            pack: { code: 'gcp-security-controls', version: '1.0.0' },
            routes: [{ implementationCode: 'GCP-X', checks: [{ engine: 'security-hub', checkId: 'S3.1', availability: 'any_activation', assets: { types: ['compute.googleapis.com/Firewall'], counting: 'exact' } }], targetKinds: ['gcp'], scopeDimensions: [] }]
        }));
    });
});
