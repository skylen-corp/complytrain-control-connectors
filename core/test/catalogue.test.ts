import { strict as assert } from 'node:assert';
import { describe, it } from 'node:test';
import { CatalogueError, describePacks, findRoute, parseRoutingCatalogue, parseRoutingCatalogues } from '../src/catalogue.ts';

const valid = {
    schemaVersion: 1,
    pack: { code: 'aws-security-controls', version: '1.0.0' },
    routes: [
        { implementationCode: 'AWS-S3-1', checks: [{ engine: 'security-hub', checkId: 'S3.1' }], targetKinds: ['aws'], scopeDimensions: ['aws_account', 'region'] },
        { implementationCode: 'AWS-IAM-6', checks: [{ engine: 'security-hub', checkId: 'IAM.6' }, { engine: 'own', checkId: 'root-mfa' }], targetKinds: ['aws'], scopeDimensions: ['aws_account'] }
    ]
};

const engines = ['security-hub', 'own'];

describe('routing catalogue', () => {
    it('parses a valid catalogue and finds a control by its ComplyTrain code', () => {
        // Act
        const catalogue = parseRoutingCatalogue(structuredClone(valid), engines);

        // Assert
        assert.deepEqual(findRoute(catalogue, 'AWS-IAM-6')?.checks, [{ engine: 'security-hub', checkId: 'IAM.6' }, { engine: 'own', checkId: 'root-mfa' }]);
        assert.equal(findRoute(catalogue, 'S3.1'), null);
    });

    it('finds the route of an implementation that carries its target code, and no route by a shared beginning', () => {
        // Arrange
        const catalogue = parseRoutingCatalogue(structuredClone(valid), engines);

        // Act and assert: ComplyTrain names an implementation <recipe code>.<target code>.
        assert.equal(findRoute(catalogue, 'AWS-IAM-6.123456789012')?.implementationCode, 'AWS-IAM-6');
        assert.equal(findRoute(catalogue, 'AWS-S3-1.prod.eu-north-1')?.implementationCode, 'AWS-S3-1');
        assert.equal(findRoute(catalogue, 'AWS-IAM-60'), null);
        assert.equal(findRoute(catalogue, 'AWS-IAM-60.123456789012'), null);
        assert.equal(findRoute(catalogue, 'AWS-IAM'), null);
    });

    it('refuses at load what would fail when a control comes due', () => {
        const mutate = (change: (c: typeof valid) => void): unknown => {
            const copy = structuredClone(valid);
            change(copy);
            return copy;
        };
        const cases: Array<[string, unknown]> = [
            ['not an object', []],
            ['other schema version', mutate(c => { c.schemaVersion = 2; })],
            ['pack version not semver', mutate(c => { c.pack.version = 'v1'; })],
            ['unknown engine', mutate(c => { c.routes[0]!.checks[0]!.engine = 'config'; })],
            ['no checks', mutate(c => { c.routes[0]!.checks = []; })],
            ['the same check twice', mutate(c => { c.routes[1]!.checks[1] = { engine: 'security-hub', checkId: 'IAM.6' }; })],
            ['an implementation routed twice', mutate(c => { c.routes[1]!.implementationCode = 'AWS-S3-1'; })],
            ['a route code that begins with another and a dot', mutate(c => { c.routes[1]!.implementationCode = 'AWS-S3-1.x'; })],
            ['no target kinds', mutate(c => { c.routes[0]!.targetKinds = []; })],
            ['duplicate dimension', mutate(c => { c.routes[0]!.scopeDimensions = ['region', 'region']; })],
            ['a dimension both required and optional', mutate(c => { Object.assign(c.routes[0]!, { scopeDimensions: ['aws_account'], optionalDimensions: ['aws_account'] }); })],
            ['optional dimensions not a list', mutate(c => { Object.assign(c.routes[0]!, { optionalDimensions: 'region' }); })],
            ['implementation code with a space', mutate(c => { c.routes[0]!.implementationCode = 'AWS S3'; })],
            ['implementation code with parentheses', mutate(c => { c.routes[0]!.implementationCode = 'AWS-AC-17(2)'; })],
            ['check id with a space', mutate(c => { c.routes[0]!.checks[0]!.checkId = 'AC 17'; })],
            ['check id longer than 150 characters', mutate(c => { c.routes[0]!.checks[0]!.checkId = `A${'b'.repeat(150)}`; })]
        ];
        for (const [name, json] of cases) {
            assert.throws(() => parseRoutingCatalogue(json, engines), CatalogueError, name);
        }
    });

    it('keeps optional dimensions, and leaves them out of routes that have none', () => {
        const withOptional = structuredClone(valid);
        Object.assign(withOptional.routes[0]!, { optionalDimensions: ['aws_ou'] });
        const catalogue = parseRoutingCatalogue(withOptional, engines);
        assert.deepEqual(catalogue.routes[0]?.optionalDimensions, ['aws_ou']);
        assert.equal('optionalDimensions' in (catalogue.routes[1] ?? {}), false);
    });
});

const assurance = {
    schemaVersion: 1,
    pack: { code: 'nist-sp-800-53-r5', version: '0.9.0' },
    routes: [
        { implementationCode: 'AWSA-NIST-SP-800-53-R5-CER-06', checks: [{ engine: 'assurance', checkId: 'AWS:NIST-SP-800-53/R5/PE-3' }, { engine: 'assurance', checkId: 'AWS:NIST-SP-800-53/R5/AC-17(2)' }], targetKinds: ['aws'], scopeDimensions: [] }
    ]
};

describe('routing catalogues, one per pack', () => {
    const shipped = [...engines, 'assurance'];

    it('accepts check ids that name a framework, version and control with parentheses and slashes', () => {
        // Act
        const catalogue = parseRoutingCatalogue(structuredClone(assurance), shipped);

        // Assert
        assert.deepEqual(catalogue.routes[0]?.checks.map(c => c.checkId), ['AWS:NIST-SP-800-53/R5/PE-3', 'AWS:NIST-SP-800-53/R5/AC-17(2)']);
    });

    it('finds a route in whichever pack\'s catalogue holds it, and names every pack', () => {
        // Arrange
        const catalogues = parseRoutingCatalogues([structuredClone(valid), structuredClone(assurance)], shipped);

        // Act and assert
        assert.equal(findRoute(catalogues, 'AWS-S3-1.prod')?.implementationCode, 'AWS-S3-1');
        assert.equal(findRoute(catalogues, 'AWSA-NIST-SP-800-53-R5-CER-06.aws-org')?.implementationCode, 'AWSA-NIST-SP-800-53-R5-CER-06');
        assert.equal(findRoute(catalogues, 'AWSA-NIST-SP-800-53-R5-CER-0'), null);
        assert.equal(describePacks(catalogues), 'aws-security-controls 1.0.0, nist-sp-800-53-r5 0.9.0');
    });

    it('refuses catalogues that would make the answer depend on their order', () => {
        const other = (change: (c: typeof assurance) => void): unknown => {
            const copy = structuredClone(assurance);
            change(copy);
            return copy;
        };
        const cases: Array<[string, unknown[]]> = [
            ['no catalogue', []],
            ['one pack twice', [structuredClone(valid), other(c => { c.pack.code = 'aws-security-controls'; })]],
            ['one implementation in two packs', [structuredClone(valid), other(c => { c.routes[0]!.implementationCode = 'AWS-S3-1'; })]],
            ['a code in one pack that begins with a route of another and a dot', [structuredClone(valid), other(c => { c.routes[0]!.implementationCode = 'AWS-S3-1.nist'; })]],
            ['an invalid catalogue among valid ones', [structuredClone(valid), other(c => { c.schemaVersion = 2; })]]
        ];
        for (const [name, jsons] of cases) {
            assert.throws(() => parseRoutingCatalogues(jsons, shipped), CatalogueError, name);
        }
    });
});
