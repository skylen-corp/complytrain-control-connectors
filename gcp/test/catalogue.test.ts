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
        const engine = new SecurityCommandCenterEngine({
            clients: new GoogleClients({ endpoint: 'http://127.0.0.1:9', authClient: presetTokenClient() }), installScope: parseInstallScope({ organizationId: '1' }), location: 'global', logger: capturingLogger()
        });

        // Act
        const catalogue = loadCatalogue();

        // Assert
        assert.equal(catalogue.pack.code, 'gcp-security-controls');
        assert.ok(catalogue.routes.length >= 100, `${catalogue.routes.length} routes`);
        for (const route of catalogue.routes) {
            const check = route.checks[0];
            assert.equal(route.checks.length, 1);
            assert.equal(check?.engine, 'security-command-center');
            assert.ok(engine.supports(check?.checkId ?? ''), check?.checkId);
            assert.equal(route.controlCode, `GCP-${check?.checkId}`);
            assert.deepEqual(route.targetKinds, ['gcp']);
            assert.deepEqual(route.scopeDimensions, []);
            assert.deepEqual(route.optionalDimensions, ['gcp_folder', 'gcp_project']);
        }
        assert.equal(new Set(catalogue.routes.map(r => r.controlCode)).size, catalogue.routes.length);
    });

    it('records where its categories came from and when', () => {
        // Assert
        assert.equal(shipped.source.url, 'https://cloud.google.com/security-command-center/docs/concepts-vulnerabilities-findings');
        assert.match(shipped.source.retrieved, /^\d{4}-\d{2}-\d{2}$/);
        assert.equal(shipped.source.generator, 'gcp/scripts/generate-catalogue.ts');
    });

    it('holds the detectors of the documented examples the tests replay', () => {
        // Act
        const codes = new Set(loadCatalogue().routes.map(r => r.controlCode));

        // Assert
        for (const code of ['GCP-API_KEY_APIS_UNRESTRICTED', 'GCP-OPEN_FIREWALL', 'GCP-ADMIN_SERVICE_ACCOUNT', 'GCP-ALLOYDB_AUTO_BACKUP_DISABLED']) {
            assert.ok(codes.has(code), code);
        }
    });

    it('refuses a route to an engine this release does not have', () => {
        // Act / Assert
        assert.throws(() => loadCatalogue({
            schemaVersion: 1,
            pack: { code: 'gcp-security-controls', version: '1.0.0' },
            routes: [{ controlCode: 'GCP-X', checks: [{ engine: 'security-hub', checkId: 'S3.1' }], targetKinds: ['gcp'], scopeDimensions: [] }]
        }));
    });
});
