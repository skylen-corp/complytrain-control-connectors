import { strict as assert } from 'node:assert';
import { after, before, beforeEach, describe, it } from 'node:test';
import type { SccActivation } from '../src/activation.ts';
import { loadCatalogue } from '../src/catalogue.ts';
import type { InstallScope } from '../src/scope.ts';
import { parseInstallScope } from '../src/scope.ts';
import { SecurityCommandCenterEngine } from '../src/security-command-center-engine.ts';
import { GoogleReplay, fixture, googleError } from './support/replay.ts';
import {
    ACCESS_TOKEN, ORGANIZATION, asset, assetsPage, capturingLogger, finding, findingResult, findingsPage, permissionDenied, replayedClients,
    shaService, sqlInstance
} from './support/setup.ts';

const API_KEY_FINDING = 'scc-finding-sha-api-key-apis-unrestricted.json';
const FIREWALL_FINDING = 'scc-finding-sha-open-firewall-muted.json';
const ORG_RESOURCE = `//cloudresourcemanager.googleapis.com/organizations/${ORGANIZATION}`;
/** The project the documented API key finding names, by number. */
const PROJECT_NUMBER = '1032183397765';
const PROJECT = `//cloudresourcemanager.googleapis.com/projects/${PROJECT_NUMBER}`;
const OTHER_PROJECT = '//cloudresourcemanager.googleapis.com/projects/204870522184';
const PROJECT_TYPE = 'cloudresourcemanager.googleapis.com/Project';
const FIREWALL_TYPE = 'compute.googleapis.com/Firewall';
const SQL_TYPE = 'sqladmin.googleapis.com/Instance';
/** The documented OPEN_FIREWALL finding's project, by ID, and the number the tests give it. */
const FIREWALL_PROJECT = 'calcium-vial-280707';
const FIREWALL_PROJECT_NUMBER = '640212467712';
const FIREWALL_ID = '3199326669616479704';

const SHIPPED = loadCatalogue();
const COUNTING = SHIPPED.counting;
const ORGANIZATION_ACTIVATION: SccActivation = { level: 'organization', parentHasStandardLegacy: false };

let replay: GoogleReplay;

before(async () => {
    replay = await new GoogleReplay().start();
});

after(async () => {
    await replay.close();
});

function engine(installScope: InstallScope = parseInstallScope({ organizationId: ORGANIZATION }), logger = capturingLogger(), activation = ORGANIZATION_ACTIVATION) {
    return new SecurityCommandCenterEngine({
        clients: replayedClients(replay), counting: COUNTING, availability: SHIPPED.availability, activation, installScope, location: 'global', logger
    });
}

const scope = (dimensions: Record<string, string> = {}) => ({ targetCode: 'gcp-org', targetKind: 'gcp', dimensions });

const projectAsset = (name: string, number: string, folders?: string[]) =>
    asset(name, PROJECT_TYPE, { project: number, ...(folders ? { folders } : {}) });

const firewall = (name: string, id: string) => asset(`//compute.googleapis.com/projects/${FIREWALL_PROJECT}/global/firewalls/${name}`, FIREWALL_TYPE, {
    project: FIREWALL_PROJECT_NUMBER, resource: { id, name, kind: 'compute#firewall' }
});

const sqlAsset = (name: string, databaseVersion: string | null) => asset(`//cloudsql.googleapis.com/projects/eventapps-27705/instances/${name}`, SQL_TYPE, {
    project: PROJECT_NUMBER, version: 'v1beta4', ...(databaseVersion ? { resource: sqlInstance({ name, databaseVersion }) } : {})
});

function reset() {
    replay.requests.length = 0;
    replay.unanswered.length = 0;
}

describe('Security Command Center engine: counting resources', () => {
    beforeEach(reset);

    it('counts every resource Cloud Asset Inventory lists, failing those with an ACTIVE finding', async () => {
        // Arrange
        replay
            .reply('GetSecurityCenterService', shaService({ API_KEY_APIS_UNRESTRICTED: 'ENABLED' }))
            .reply('ListFindings', findingsPage([findingResult(finding(API_KEY_FINDING), undefined, PROJECT_NUMBER)]))
            .reply('SearchAllResources', assetsPage([projectAsset(PROJECT, PROJECT_NUMBER), projectAsset(OTHER_PROJECT, '204870522184')]));

        // Act
        const reading = await engine().read('API_KEY_APIS_UNRESTRICTED', scope(), null);

        // Assert
        assert.deepEqual(reading.results, [
            { resourceId: PROJECT, passed: false, detail: finding(API_KEY_FINDING)['description'] },
            { resourceId: OTHER_PROJECT, passed: true }
        ]);
        // Nothing says when Security Health Analytics last scanned the resource that passed.
        assert.equal(reading.sourceEvaluatedAt, null);
        // An exact count needs no word of explanation.
        assert.equal(reading.note, undefined);
        const findings = replay.calls('ListFindings')[0];
        assert.equal(findings?.path, `/v2/organizations/${ORGANIZATION}/sources/-/locations/global/findings`);
        assert.equal(findings?.query['filter'], 'category="API_KEY_APIS_UNRESTRICTED" AND state="ACTIVE"');
        assert.equal(findings?.query['pageSize'], '1000');
        assert.equal(findings?.headers['authorization'], `Bearer ${ACCESS_TOKEN}`);
        assert.match(findings?.headers['x-goog-api-client'] ?? '', /complytrain-gcp-connector/);
        const search = replay.calls('SearchAllResources')[0];
        assert.equal(search?.path, `/v1/organizations/${ORGANIZATION}:searchAllResources`);
        assert.deepEqual(search?.queryLists['assetTypes'], [PROJECT_TYPE]);
        assert.equal(search?.query['pageSize'], '500');
        assert.equal(search?.query['readMask'], 'name,assetType,project,folders,versionedResources');
        assert.equal(search?.query['query'], undefined);
        assert.equal(search?.headers['authorization'], `Bearer ${ACCESS_TOKEN}`);
        assert.match(search?.headers['user-agent'] ?? '', /^complytrain-gcp-connector\//);
        assert.deepEqual(replay.unused(), {});
    });

    it('says when the failures were detected when every resource fails', async () => {
        // Arrange
        replay
            .reply('GetSecurityCenterService', shaService({ API_KEY_APIS_UNRESTRICTED: 'ENABLED' }))
            .reply('ListFindings', findingsPage([findingResult(finding(API_KEY_FINDING), undefined, PROJECT_NUMBER)]))
            .reply('SearchAllResources', assetsPage([projectAsset(PROJECT, PROJECT_NUMBER)]));

        // Act
        const reading = await engine().read('API_KEY_APIS_UNRESTRICTED', scope(), null);

        // Assert
        assert.equal(reading.results.length, 1);
        assert.equal(reading.sourceEvaluatedAt?.toISOString(), '2022-12-01T14:35:42.317Z');
    });

    it('matches a finding that names the resource by its numeric id to the listed resource, and notes how the control is counted', async () => {
        // Arrange: the documented finding names the firewall by id; Cloud Asset Inventory names it by its name.
        replay
            .reply('GetSecurityCenterService', shaService({ OPEN_FIREWALL: 'ENABLED' }))
            .reply('ListFindings', findingsPage([findingResult(finding(FIREWALL_FINDING), undefined, FIREWALL_PROJECT_NUMBER)]))
            .reply('SearchAllResources', assetsPage([firewall('default-allow-ssh', FIREWALL_ID), firewall('allow-internal', '8126044953426870611')]));

        // Act
        const reading = await engine().read('OPEN_FIREWALL', scope(), null);

        // Assert
        assert.deepEqual(reading.results.map(r => [r.resourceId, r.passed]), [
            [`//compute.googleapis.com/projects/${FIREWALL_PROJECT}/global/firewalls/allow-internal`, true],
            [`//compute.googleapis.com/projects/${FIREWALL_PROJECT}/global/firewalls/default-allow-ssh`, false]
        ]);
        assert.equal(reading.results[1]?.detail, 'Security Health Analytics reports OPEN_FIREWALL. The finding is muted in Security Command Center.');
        assert.equal(reading.note, `How this control is counted: ${COUNTING.get('OPEN_FIREWALL')?.caveat}`);
    });

    it('matches a finding that names the project by number to a resource listed with the project ID', async () => {
        // Arrange
        const failing = finding(API_KEY_FINDING, {
            category: 'SQL_PUBLIC_IP', description: 'A Cloud SQL database has a public IP address.',
            resourceName: `//cloudsql.googleapis.com/projects/${PROJECT_NUMBER}/instances/orders`
        });
        replay
            .reply('GetSecurityCenterService', shaService({ SQL_PUBLIC_IP: 'ENABLED' }))
            .reply('ListFindings', findingsPage([findingResult(failing, undefined, PROJECT_NUMBER)]))
            .reply('SearchAllResources', assetsPage([sqlAsset('orders', 'POSTGRES_13')]));

        // Act
        const reading = await engine().read('SQL_PUBLIC_IP', scope(), null);

        // Assert
        assert.deepEqual(reading.results, [{
            resourceId: '//cloudsql.googleapis.com/projects/eventapps-27705/instances/orders', passed: false, detail: 'A Cloud SQL database has a public IP address.'
        }]);
    });

    it('still fails a resource the inventory does not list, as one more examined resource, and says so', async () => {
        // Arrange
        const unlisted = finding(FIREWALL_FINDING, { resourceName: `//compute.googleapis.com/projects/${FIREWALL_PROJECT}/global/firewalls/42` });
        replay
            .reply('GetSecurityCenterService', shaService({ OPEN_FIREWALL: 'ENABLED' }))
            .reply('ListFindings', findingsPage([findingResult(unlisted, undefined, FIREWALL_PROJECT_NUMBER)]))
            .reply('SearchAllResources', assetsPage([firewall('default-allow-ssh', FIREWALL_ID)]));

        // Act
        const reading = await engine().read('OPEN_FIREWALL', scope(), null);

        // Assert
        assert.deepEqual(reading.results.map(r => [r.resourceId, r.passed]), [
            [`//compute.googleapis.com/projects/${FIREWALL_PROJECT}/global/firewalls/42`, false],
            [`//compute.googleapis.com/projects/${FIREWALL_PROJECT}/global/firewalls/default-allow-ssh`, true]
        ]);
        assert.match(reading.results[0]?.detail ?? '',
            new RegExp(`muted in Security Command Center\\. Cloud Asset Inventory did not list this resource among the ${FIREWALL_TYPE} in organization ${ORGANIZATION}; it is counted as one more examined resource\\.$`));
    });

    it('notes how a control that cannot be narrowed is counted when every resource passes', async () => {
        // Arrange: a detector whose documented exclusions Cloud Asset Inventory cannot tell apart, and no finding.
        replay
            .reply('GetSecurityCenterService', shaService({ OPEN_FIREWALL: 'ENABLED' }))
            .reply('ListFindings', findingsPage([]))
            .reply('SearchAllResources', assetsPage([firewall('default-allow-ssh', FIREWALL_ID), firewall('allow-internal', '8126044953426870611')]));

        // Act
        const reading = await engine().read('OPEN_FIREWALL', scope(), null);

        // Assert
        assert.deepEqual(reading.results.map(r => r.passed), [true, true]);
        assert.equal(COUNTING.get('OPEN_FIREWALL')?.counting, 'not_narrowable');
        assert.match(reading.note ?? '', /^How this control is counted: Security Health Analytics excludes from this detector: .*Firewall rules created by GKE/);
    });

    it('notes what a narrowed count cannot reach, alongside its narrowing', async () => {
        // Arrange: the disk detector is narrowed by a security mark, but its search type also returns regional disks.
        replay
            .reply('GetSecurityCenterService', shaService({ DISK_CSEK_DISABLED: 'ENABLED' }))
            .reply('ListFindings', findingsPage([]))
            .reply('SearchAllResources', assetsPage([asset('//compute.googleapis.com/projects/eventapps-27705/zones/europe-west3-a/disks/data-1', 'compute.googleapis.com/Disk', { project: PROJECT_NUMBER })]));

        // Act
        const reading = await engine().read('DISK_CSEK_DISABLED', scope(), null);

        // Assert
        assert.equal(reading.results.length, 1);
        assert.equal(reading.note, 'How this control is counted: Cloud Asset Inventory\'s search for compute.googleapis.com/Disk also returns the resources of '
            + 'compute.googleapis.com/RegionDisk, which the findings reference does not list for this detector; they are counted, and pass.');
    });

    it('reads every page of findings and of resources, and counts each resource once', async () => {
        // Arrange: the second findings page repeats the first page's resource; the second resource page repeats one already listed.
        const first = finding(FIREWALL_FINDING);
        const second = finding(FIREWALL_FINDING, { name: 'organizations/595779152576/sources/SOURCE_ID/findings/OTHER', eventTime: '2022-07-20T07:44:38.374Z' });
        replay
            .reply('GetSecurityCenterService', shaService({ OPEN_FIREWALL: 'ENABLED' }))
            .reply('ListFindings',
                findingsPage([findingResult(first, undefined, FIREWALL_PROJECT_NUMBER)], 'page-2'),
                findingsPage([findingResult(second, undefined, FIREWALL_PROJECT_NUMBER)]))
            .reply('SearchAllResources',
                assetsPage([firewall('default-allow-ssh', FIREWALL_ID)], 'cai-page-2'),
                assetsPage([firewall('allow-internal', '8126044953426870611'), firewall('default-allow-ssh', FIREWALL_ID)]));

        // Act
        const reading = await engine().read('OPEN_FIREWALL', scope(), null);

        // Assert
        assert.deepEqual(reading.results.map(r => [r.resourceId.split('/').pop(), r.passed]), [['allow-internal', true], ['default-allow-ssh', false]]);
        assert.equal(replay.calls('ListFindings')[1]?.query['pageToken'], 'page-2');
        const searches = replay.calls('SearchAllResources');
        assert.equal(searches.length, 2);
        assert.equal(searches[1]?.query['pageToken'], 'cai-page-2');
        assert.deepEqual(searches[1]?.queryLists['assetTypes'], [FIREWALL_TYPE]);
        assert.equal(searches[0]?.query['pageToken'], undefined);
    });

    it('searches every asset type the detector examines', async () => {
        // Arrange
        replay
            .reply('GetSecurityCenterService', shaService())
            .reply('ListFindings', findingsPage([]))
            .reply('SearchAllResources', assetsPage([asset(ORG_RESOURCE, 'cloudresourcemanager.googleapis.com/Organization')]));

        // Act
        const reading = await engine().read('ADMIN_SERVICE_ACCOUNT', scope(), null);

        // Assert
        assert.deepEqual(reading.results, [{ resourceId: ORG_RESOURCE, passed: true }]);
        assert.deepEqual(replay.calls('SearchAllResources')[0]?.queryLists['assetTypes'], [
            'cloudresourcemanager.googleapis.com/Organization', 'cloudresourcemanager.googleapis.com/Folder', PROJECT_TYPE
        ]);
    });

    it('does not count a finding another service wrote under the same category', async () => {
        // Arrange: the documented threat finding, given the category asked for; its source is another service.
        const threat = (fixture('google-docs/scc-list-findings-result-threat.json') as { finding: Record<string, unknown>; resource: unknown });
        replay
            .reply('GetSecurityCenterService', shaService())
            .reply('ListFindings', findingsPage([{ ...threat, finding: { ...threat.finding, category: 'ADMIN_SERVICE_ACCOUNT' } }]))
            .reply('SearchAllResources', assetsPage([asset(ORG_RESOURCE, 'cloudresourcemanager.googleapis.com/Organization')]));

        // Act
        const reading = await engine().read('ADMIN_SERVICE_ACCOUNT', scope(), null);

        // Assert
        assert.deepEqual(reading.results, [{ resourceId: ORG_RESOURCE, passed: true }]);
    });

    it('retries a finding read Google answers UNAVAILABLE', async () => {
        // Arrange
        replay
            .reply('GetSecurityCenterService', shaService({ API_KEY_APIS_UNRESTRICTED: 'ENABLED' }))
            .reply('ListFindings', googleError(503, 'UNAVAILABLE', 'The service is currently unavailable.'), findingsPage([findingResult(finding(API_KEY_FINDING))]))
            .reply('SearchAllResources', assetsPage([projectAsset(PROJECT, PROJECT_NUMBER)]));

        // Act
        const reading = await engine().read('API_KEY_APIS_UNRESTRICTED', scope(), null);

        // Assert
        assert.equal(reading.results.length, 1);
        assert.equal(replay.calls('ListFindings').length, 2);
    });

    it('retries a resource search Google answers RESOURCE_EXHAUSTED, after its Retry-After', async () => {
        // Arrange: Google's documented RESOURCE_EXHAUSTED answer, as it is.
        replay
            .reply('GetSecurityCenterService', shaService({ API_KEY_APIS_UNRESTRICTED: 'ENABLED' }))
            .reply('ListFindings', findingsPage([]))
            .reply('SearchAllResources',
                { status: 429, body: fixture('google-docs/google-api-error-resource-exhausted.json'), headers: { 'retry-after': '0' } },
                assetsPage([projectAsset(PROJECT, PROJECT_NUMBER)]));

        // Act
        const reading = await engine().read('API_KEY_APIS_UNRESTRICTED', scope(), null);

        // Assert
        assert.deepEqual(reading.results, [{ resourceId: PROJECT, passed: true }]);
        assert.equal(replay.calls('SearchAllResources').length, 2);
    });

    it('throws an error it cannot name a reason for, so the item stays open', async () => {
        // Arrange
        replay
            .reply('GetSecurityCenterService', shaService({ API_KEY_APIS_UNRESTRICTED: 'ENABLED' }))
            .reply('ListFindings', googleError(400, 'INVALID_ARGUMENT', 'Invalid filter.'));

        // Act / Assert
        await assert.rejects(engine().read('API_KEY_APIS_UNRESTRICTED', scope(), null), /Invalid filter/);
        assert.equal(replay.calls('ListFindings').length, 1);
        assert.equal(replay.calls('SearchAllResources').length, 0);
    });
});

describe('Security Command Center engine: narrowing the count', () => {
    beforeEach(reset);

    it('counts only the instances of the detector\'s database engine', async () => {
        // Arrange: a PostgreSQL detector, two PostgreSQL instances (one failing), a MySQL and a SQL Server one.
        const failing = finding(API_KEY_FINDING, {
            category: 'SQL_LOG_CONNECTIONS_DISABLED', description: 'The log_connections database flag is not set to on.',
            resourceName: `//cloudsql.googleapis.com/projects/${PROJECT_NUMBER}/instances/orders`
        });
        replay
            .reply('GetSecurityCenterService', shaService({ SQL_LOG_CONNECTIONS_DISABLED: 'ENABLED' }))
            .reply('ListFindings', findingsPage([findingResult(failing, undefined, PROJECT_NUMBER)]))
            .reply('SearchAllResources', assetsPage([
                sqlAsset('orders', 'POSTGRES_13'), sqlAsset('billing', 'POSTGRES_16'), sqlAsset('shop', 'MYSQL_8_0'), sqlAsset('erp', 'SQLSERVER_2022_STANDARD')
            ]));

        // Act
        const reading = await engine().read('SQL_LOG_CONNECTIONS_DISABLED', scope(), null);

        // Assert
        assert.deepEqual(reading.results.map(r => [r.resourceId.split('/').pop(), r.passed]), [['billing', true], ['orders', false]]);
        assert.deepEqual(replay.calls('SearchAllResources')[0]?.queryLists['assetTypes'], [SQL_TYPE]);
    });

    it('counts a resource listed without its representation, unnarrowed, and logs it', async () => {
        // Arrange
        const logger = capturingLogger();
        replay
            .reply('GetSecurityCenterService', shaService({ SQL_LOCAL_INFILE: 'ENABLED' }))
            .reply('ListFindings', findingsPage([]))
            .reply('SearchAllResources', assetsPage([sqlAsset('shop', 'MYSQL_8_0'), sqlAsset('unknown', null), sqlAsset('orders', 'POSTGRES_13')]));

        // Act
        const reading = await engine(undefined, logger).read('SQL_LOCAL_INFILE', scope(), null);

        // Assert
        assert.deepEqual(reading.results.map(r => r.resourceId.split('/').pop()), ['shop', 'unknown']);
        const warning = logger.lines.find(l => l.level === 'warn');
        assert.match(warning?.message ?? '', /without their representation; they are counted without narrowing/);
        assert.equal(warning?.fields?.['resources'], 1);
    });

    it('has Google apply a narrowing on a documented search field', async () => {
        // Arrange
        replay
            .reply('GetSecurityCenterService', shaService({ DISK_CSEK_DISABLED: 'ENABLED' }))
            .reply('ListFindings', findingsPage([]))
            .reply('SearchAllResources', assetsPage([asset('//compute.googleapis.com/projects/eventapps-27705/zones/europe-west3-a/disks/data-1', 'compute.googleapis.com/Disk', { project: PROJECT_NUMBER })]));

        // Act
        const reading = await engine().read('DISK_CSEK_DISABLED', scope(), null);

        // Assert
        assert.equal(reading.results.length, 1);
        assert.equal(replay.calls('SearchAllResources')[0]?.query['query'], 'sccSecurityMarks.enforce_customer_supplied_disk_encryption_keys=true');
    });

    it('is not assessed when no listed resource is one the detector examines', async () => {
        // Arrange: a MySQL detector, and only a PostgreSQL instance.
        replay
            .reply('GetSecurityCenterService', shaService({ SQL_LOCAL_INFILE: 'ENABLED' }))
            .reply('ListFindings', findingsPage([]))
            .reply('SearchAllResources', assetsPage([sqlAsset('orders', 'POSTGRES_13')]));

        // Act
        const reading = await engine().read('SQL_LOCAL_INFILE', scope(), null);

        // Assert
        assert.deepEqual(reading.results, []);
        assert.equal(reading.notAssessedReason, `Cloud Asset Inventory holds no ${SQL_TYPE} that detector SQL_LOCAL_INFILE examines `
            + `(Cloud SQL for MySQL instances (databaseVersion MYSQL_…)) in organization ${ORGANIZATION}, so there is nothing to examine.`);
    });
});

describe('Security Command Center engine: nothing to count', () => {
    beforeEach(reset);

    it('is not assessed when the scope holds no resource of the detector\'s types', async () => {
        // Arrange
        replay
            .reply('GetSecurityCenterService', shaService({ OPEN_FIREWALL: 'ENABLED' }))
            .reply('ListFindings', findingsPage([]))
            .reply('SearchAllResources', assetsPage([]));

        // Act
        const reading = await engine().read('OPEN_FIREWALL', scope(), null);

        // Assert
        assert.deepEqual(reading, {
            results: [], sourceEvaluatedAt: null,
            notAssessedReason: `Cloud Asset Inventory holds no ${FIREWALL_TYPE} in organization ${ORGANIZATION}, so there is nothing to examine.`
        });
    });

    it('is not assessed when the detector is turned off, without reading findings or resources', async () => {
        // Arrange: ALLOYDB_AUTO_BACKUP_DISABLED is DISABLED in the documented answer.
        replay.reply('GetSecurityCenterService', shaService());

        // Act
        const reading = await engine().read('ALLOYDB_AUTO_BACKUP_DISABLED', scope(), null);

        // Assert
        assert.deepEqual(reading.results, []);
        assert.equal(reading.notAssessedReason,
            `Detector ALLOYDB_AUTO_BACKUP_DISABLED is not in effect for organization ${ORGANIZATION} (its effective state is DISABLED), so it examines nothing there.`);
        assert.equal(replay.calls('ListFindings').length, 0);
        assert.equal(replay.calls('SearchAllResources').length, 0);
        const request = replay.calls('GetSecurityCenterService')[0];
        assert.equal(request?.path, `/v1/organizations/${ORGANIZATION}/locations/global/securityCenterServices/security-health-analytics`);
        assert.equal(request?.query['showEligibleModulesOnly'], 'true');
    });

    it('is not assessed when the tier active there does not offer the detector', async () => {
        // Arrange
        replay.reply('GetSecurityCenterService', shaService());

        // Act
        const reading = await engine().read('OPEN_FIREWALL', scope(), null);

        // Assert
        assert.equal(reading.notAssessedReason, 'Security Health Analytics\' settings for organization 595779152576 list no detector OPEN_FIREWALL: the detector is not part '
            + 'of the Security Command Center tier active there, does not exist, or takes its configuration from a parent that was not returned.');
    });

    it('is not assessed when Security Health Analytics itself is not in effect', async () => {
        // Arrange
        replay.reply('GetSecurityCenterService', shaService(undefined, 'DISABLED'));

        // Act
        const reading = await engine().read('ADMIN_SERVICE_ACCOUNT', scope(), null);

        // Assert
        assert.match(reading.notAssessedReason ?? '', /Security Health Analytics is not in effect for organization 595779152576 \(its effective state is DISABLED\)/);
    });

    it('asks for the detectors\' states once per parent in a run', async () => {
        // Arrange
        replay
            .reply('GetSecurityCenterService', shaService())
            .reply('ListFindings', findingsPage([]), findingsPage([]))
            .reply('SearchAllResources', assetsPage([asset(ORG_RESOURCE, 'cloudresourcemanager.googleapis.com/Organization')]), assetsPage([asset(ORG_RESOURCE, 'cloudresourcemanager.googleapis.com/Organization')]));
        const shared = engine();

        // Act
        await shared.read('ADMIN_SERVICE_ACCOUNT', scope(), null);
        await shared.read('ACCESS_TRANSPARENCY_DISABLED', scope(), null);

        // Assert
        assert.equal(replay.calls('GetSecurityCenterService').length, 1);
    });

    it('retries the detectors\' states when Google answers RESOURCE_EXHAUSTED, after its Retry-After', async () => {
        // Arrange: Google's documented RESOURCE_EXHAUSTED answer, as it is.
        replay
            .reply('GetSecurityCenterService', { status: 429, body: fixture('google-docs/google-api-error-resource-exhausted.json'), headers: { 'retry-after': '0' } }, shaService())
            .reply('ListFindings', findingsPage([]))
            .reply('SearchAllResources', assetsPage([asset(ORG_RESOURCE, 'cloudresourcemanager.googleapis.com/Organization')]));

        // Act
        const reading = await engine().read('ADMIN_SERVICE_ACCOUNT', scope(), null);

        // Assert
        assert.equal(reading.results[0]?.passed, true);
        assert.equal(replay.calls('GetSecurityCenterService').length, 2);
    });
});

describe('Security Command Center engine: scope', () => {
    beforeEach(reset);

    const apiKeyRead = () => replay
        .reply('GetSecurityCenterService', shaService({ API_KEY_APIS_UNRESTRICTED: 'ENABLED' }))
        .reply('ListFindings', findingsPage([findingResult(finding(API_KEY_FINDING), undefined, PROJECT_NUMBER)]))
        .reply('SearchAllResources', assetsPage([projectAsset(PROJECT, PROJECT_NUMBER)]));

    it('reads a target project under an organisation-wide install', async () => {
        // Arrange
        apiKeyRead();

        // Act
        await engine().read('API_KEY_APIS_UNRESTRICTED', scope({ gcp_project: 'eventapps-27705' }), null);

        // Assert
        assert.equal(replay.calls('GetSecurityCenterService')[0]?.path, '/v1/projects/eventapps-27705/locations/global/securityCenterServices/security-health-analytics');
        assert.equal(replay.calls('ListFindings')[0]?.path, '/v2/projects/eventapps-27705/sources/-/locations/global/findings');
        assert.equal(replay.calls('SearchAllResources')[0]?.path, '/v1/projects/eventapps-27705:searchAllResources');
    });

    it('reads a target folder, given with or without its prefix', async () => {
        // Arrange
        apiKeyRead();
        replay
            .reply('ListFindings', findingsPage([findingResult(finding(API_KEY_FINDING), undefined, PROJECT_NUMBER)]))
            .reply('SearchAllResources', assetsPage([projectAsset(PROJECT, PROJECT_NUMBER)]));
        const shared = engine();

        // Act
        await shared.read('API_KEY_APIS_UNRESTRICTED', scope({ gcp_folder: '123456789' }), null);
        await shared.read('API_KEY_APIS_UNRESTRICTED', scope({ gcp_folder: 'folders/123456789' }), null);

        // Assert
        assert.deepEqual(replay.calls('ListFindings').map(r => r.path), [
            '/v2/folders/123456789/sources/-/locations/global/findings',
            '/v2/folders/123456789/sources/-/locations/global/findings'
        ]);
        assert.deepEqual(replay.calls('SearchAllResources').map(r => r.path), ['/v1/folders/123456789:searchAllResources', '/v1/folders/123456789:searchAllResources']);
    });

    it('counts only what lies under the target\'s folder, when the target names a project and a folder', async () => {
        // Arrange
        const target = scope({ gcp_project: 'eventapps-27705', gcp_folder: '123456789' });
        replay
            .reply('GetSecurityCenterService', shaService({ API_KEY_APIS_UNRESTRICTED: 'ENABLED' }))
            .reply('ListFindings',
                findingsPage([findingResult(finding(API_KEY_FINDING), ['777', '123456789'], PROJECT_NUMBER)]),
                findingsPage([findingResult(finding(API_KEY_FINDING), ['777'], PROJECT_NUMBER)]))
            .reply('SearchAllResources',
                assetsPage([projectAsset(PROJECT, PROJECT_NUMBER, ['777', '123456789'])]),
                assetsPage([projectAsset(PROJECT, PROJECT_NUMBER, ['777'])]));
        const shared = engine();

        // Act
        const inside = await shared.read('API_KEY_APIS_UNRESTRICTED', target, null);
        const outside = await shared.read('API_KEY_APIS_UNRESTRICTED', target, null);

        // Assert
        assert.deepEqual(inside.results.map(r => [r.resourceId, r.passed]), [[PROJECT, false]]);
        assert.deepEqual(outside.results, []);
        assert.equal(outside.notAssessedReason, 'The target names folder 123456789 and project eventapps-27705, but the project lies outside that folder.');
    });

    it('never reads a project outside an install of listed projects', async () => {
        // Act
        const reading = await engine(parseInstallScope({ projectIds: 'acme-prod,acme-test' })).read('API_KEY_APIS_UNRESTRICTED', scope({ gcp_project: 'other-project' }), null);

        // Assert
        assert.equal(reading.notAssessedReason, 'Project other-project is outside the projects this connector was installed to read (its project_ids).');
        assert.equal(replay.requests.length, 0);
    });

    it('is not assessed when Google refuses a target outside the install\'s grants', async () => {
        // Arrange
        replay.reply('GetSecurityCenterService', permissionDenied());

        // Act
        const reading = await engine(parseInstallScope({ folderIds: '111' })).read('API_KEY_APIS_UNRESTRICTED', scope({ gcp_project: 'elsewhere-1' }), null);

        // Assert
        assert.equal(reading.notAssessedReason,
            'project elsewhere-1 is outside the organisation, folders and projects this connector was installed to read, or does not exist (PERMISSION_DENIED: The caller does not have permission).');
    });

    it('names the missing role when Google refuses the detector settings of one of the install\'s own roots', async () => {
        // Arrange
        replay.reply('GetSecurityCenterService', permissionDenied());

        // Act
        const reading = await engine().read('ADMIN_SERVICE_ACCOUNT', scope(), null);

        // Assert
        assert.match(reading.notAssessedReason ?? '',
            /^The connector's service account may not read the Security Health Analytics settings of organization 595779152576 \(PERMISSION_DENIED: The caller does not have permission\)\. The Terraform module grants it roles\/securitycenter\.findingsViewer and roles\/securitycentermanagement\.viewer there/);
    });

    it('names the missing role when Google refuses the resource search of one of the install\'s own roots', async () => {
        // Arrange
        replay
            .reply('GetSecurityCenterService', shaService())
            .reply('ListFindings', findingsPage([]))
            .reply('SearchAllResources', permissionDenied('The caller does not have permission'));

        // Act
        const reading = await engine().read('ADMIN_SERVICE_ACCOUNT', scope(), null);

        // Assert
        assert.equal(reading.notAssessedReason, 'The connector\'s service account may not search the Cloud Asset Inventory of organization 595779152576 '
            + '(PERMISSION_DENIED: The caller does not have permission). The Terraform module grants it roles/cloudasset.viewer there and enables the Cloud Asset API '
            + 'in its host project; run terraform apply again to restore them.');
    });

    it('is not assessed when Cloud Asset Inventory refuses the detector\'s asset types', async () => {
        // Arrange
        replay
            .reply('GetSecurityCenterService', shaService())
            .reply('ListFindings', findingsPage([]))
            .reply('SearchAllResources', googleError(400, 'INVALID_ARGUMENT', 'Invalid asset type.'));

        // Act
        const reading = await engine().read('ADMIN_SERVICE_ACCOUNT', scope(), null);

        // Assert
        assert.match(reading.notAssessedReason ?? '', /^Cloud Asset Inventory refused to search cloudresourcemanager\.googleapis\.com\/Organization, .* in organization 595779152576 \(INVALID_ARGUMENT: Invalid asset type\.\)/);
    });

    it('is not assessed when Security Command Center is not activated for the parent', async () => {
        // Arrange
        replay
            .reply('GetSecurityCenterService', shaService())
            .reply('ListFindings', googleError(400, 'FAILED_PRECONDITION', 'Security Command Center is not activated.'));

        // Act
        const reading = await engine().read('ADMIN_SERVICE_ACCOUNT', scope({ gcp_project: 'eventapps-27705' }), null);

        // Assert
        assert.match(reading.notAssessedReason ?? '', /^Security Command Center cannot be read for project eventapps-27705: it is not activated there/);
    });

    it('refuses a dimension value that is not an id, without reading', async () => {
        // Act
        const folder = await engine().read('ADMIN_SERVICE_ACCOUNT', scope({ gcp_folder: 'Engineering' }), null);
        const project = await engine().read('ADMIN_SERVICE_ACCOUNT', scope({ gcp_project: 'Acme Prod' }), null);

        // Assert
        assert.equal(folder.notAssessedReason, 'The target\'s gcp_folder "Engineering" is not a folder id.');
        assert.equal(project.notAssessedReason, 'The target\'s gcp_project "Acme Prod" is not a project ID.');
        assert.equal(replay.requests.length, 0);
    });

    it('reads each listed folder and project, and counts a resource under both once, failing if either says so', async () => {
        // Arrange: the listed project lies inside the listed folder; its finding is seen from the folder.
        const acme = '//cloudresourcemanager.googleapis.com/projects/559102846721';
        replay
            .reply('GetSecurityCenterService', shaService({ API_KEY_APIS_UNRESTRICTED: 'ENABLED' }), shaService({ API_KEY_APIS_UNRESTRICTED: 'ENABLED' }))
            .reply('ListFindings',
                findingsPage([findingResult(finding(API_KEY_FINDING, { resourceName: acme }), undefined, '559102846721')]),
                findingsPage([]))
            .reply('SearchAllResources',
                assetsPage([projectAsset(acme, '559102846721'), projectAsset(PROJECT, PROJECT_NUMBER)]),
                assetsPage([projectAsset(acme, '559102846721')]));

        // Act
        const reading = await engine(parseInstallScope({ folderIds: '111', projectIds: 'acme-prod' })).read('API_KEY_APIS_UNRESTRICTED', scope(), null);

        // Assert
        assert.deepEqual(reading.results.map(r => [r.resourceId, r.passed]), [[PROJECT, true], [acme, false]]);
        assert.deepEqual(replay.calls('SearchAllResources').map(r => r.path), ['/v1/folders/111:searchAllResources', '/v1/projects/acme-prod:searchAllResources']);
    });

    it('reports what it could assess and logs the parts it could not', async () => {
        // Arrange: the folder's detector is in effect; the project's tier does not offer it.
        const logger = capturingLogger();
        replay
            .reply('GetSecurityCenterService', shaService({ API_KEY_APIS_UNRESTRICTED: 'ENABLED' }), shaService({}))
            .reply('ListFindings', findingsPage([findingResult(finding(API_KEY_FINDING), undefined, PROJECT_NUMBER)]))
            .reply('SearchAllResources', assetsPage([projectAsset(PROJECT, PROJECT_NUMBER)]));

        // Act
        const reading = await engine(parseInstallScope({ folderIds: '111', projectIds: 'acme-prod' }), logger).read('API_KEY_APIS_UNRESTRICTED', scope(), null);

        // Assert
        assert.equal(reading.results.length, 1);
        const warning = logger.lines.find(l => l.level === 'warn');
        assert.equal(warning?.message, 'Part of the scope could not be assessed; the report covers the rest');
        assert.match(String((warning?.fields?.['reasons'] as string[])[0]), /settings for project acme-prod list no detector API_KEY_APIS_UNRESTRICTED/);
    });

    it('reads findings in the install\'s data residency location', async () => {
        // Arrange
        apiKeyRead();
        const eu = new SecurityCommandCenterEngine({
            clients: replayedClients(replay), counting: COUNTING, availability: SHIPPED.availability, activation: ORGANIZATION_ACTIVATION,
            installScope: parseInstallScope({ organizationId: ORGANIZATION }), location: 'eu', logger: capturingLogger()
        });

        // Act
        await eu.read('API_KEY_APIS_UNRESTRICTED', scope(), null);

        // Assert
        assert.equal(replay.calls('ListFindings')[0]?.path, `/v2/organizations/${ORGANIZATION}/sources/-/locations/eu/findings`);
    });
});

describe('Security Command Center engine: the activation the install reads', () => {
    beforeEach(reset);

    const projectsOnly = parseInstallScope({ projectIds: 'acme-prod' });
    const projectActivation = (parentHasStandardLegacy: boolean): SccActivation => ({ level: 'project', parentHasStandardLegacy });
    const network = asset('//compute.googleapis.com/projects/acme-prod/global/networks/default', 'compute.googleapis.com/Network', { project: PROJECT_NUMBER });

    it('is not assessed, without reading, for a detector only an organization-level activation has', async () => {
        // Act
        const reading = await engine(projectsOnly, capturingLogger(), projectActivation(true)).read('MFA_NOT_ENFORCED', scope(), null);

        // Assert
        assert.deepEqual(reading, {
            results: [], sourceEvaluatedAt: null,
            notAssessedReason: 'Security Command Center reports MFA_NOT_ENFORCED only where it is activated for the whole organisation, and this install reads a '
                + 'project-level activation (scc_activation = project), so no finding can exist.'
        });
        assert.equal(replay.requests.length, 0);
    });

    it('is not assessed, without reading, for a detector that needs Standard-legacy on the parent organisation unless the install declares it', async () => {
        // Act
        const reading = await engine(projectsOnly, capturingLogger(), projectActivation(false)).read('DEFAULT_NETWORK', scope(), null);

        // Assert
        assert.deepEqual(reading.results, []);
        assert.equal(reading.notAssessedReason, 'With a project-level activation of the Premium tier, Security Command Center reports DEFAULT_NETWORK only if the parent '
            + 'organisation has the Standard-legacy tier, and the install does not declare it. If it does, set the module\'s parent_has_standard_legacy to true and run terraform apply.');
        assert.equal(replay.requests.length, 0);
    });

    it('reads a Standard-legacy detector under a project-level activation once the install declares the tier', async () => {
        // Arrange
        replay
            .reply('GetSecurityCenterService', shaService({ DEFAULT_NETWORK: 'ENABLED' }))
            .reply('ListFindings', findingsPage([]))
            .reply('SearchAllResources', assetsPage([network]));

        // Act
        const reading = await engine(projectsOnly, capturingLogger(), projectActivation(true)).read('DEFAULT_NETWORK', scope(), null);

        // Assert
        assert.deepEqual(reading.results, [{ resourceId: '//compute.googleapis.com/projects/acme-prod/global/networks/default', passed: true }]);
        assert.equal(replay.calls('SearchAllResources')[0]?.path, '/v1/projects/acme-prod:searchAllResources');
    });

    it('reads every detector, those of either kind included, under an organization-level activation', async () => {
        // Arrange
        replay
            // The detectors' states are read once per parent in a run.
            .reply('GetSecurityCenterService', shaService({ MFA_NOT_ENFORCED: 'ENABLED', DEFAULT_NETWORK: 'ENABLED' }))
            .reply('ListFindings', findingsPage([]), findingsPage([]))
            .reply('SearchAllResources', assetsPage([asset(ORG_RESOURCE, 'cloudresourcemanager.googleapis.com/Organization')]), assetsPage([network]));
        const shared = engine();

        // Act
        const mfa = await shared.read('MFA_NOT_ENFORCED', scope(), null);
        const defaultNetwork = await shared.read('DEFAULT_NETWORK', scope(), null);

        // Assert
        assert.deepEqual(mfa.results, [{ resourceId: ORG_RESOURCE, passed: true }]);
        assert.equal(defaultNetwork.results.length, 1);
    });

    it('reads a detector any activation has under a project-level activation', async () => {
        // Arrange
        replay
            .reply('GetSecurityCenterService', shaService({ API_KEY_APIS_UNRESTRICTED: 'ENABLED' }))
            .reply('ListFindings', findingsPage([]))
            .reply('SearchAllResources', assetsPage([projectAsset(PROJECT, PROJECT_NUMBER)]));

        // Act
        const reading = await engine(projectsOnly, capturingLogger(), projectActivation(false)).read('API_KEY_APIS_UNRESTRICTED', scope(), null);

        // Assert
        assert.deepEqual(reading.results, [{ resourceId: PROJECT, passed: true }]);
    });
});

describe('Security Command Center engine: re-checks', () => {
    it('cannot ask for a fresh scan, so a re-check reports the latest findings at once', async () => {
        // Act
        const fresh = await engine().requestFresh(['OPEN_FIREWALL'], scope());

        // Assert
        assert.deepEqual(fresh, { mode: 'unavailable' });
    });

    it('supports the finding categories the catalogue says how to count', () => {
        // Act / Assert
        assert.equal(engine().supports('OPEN_FIREWALL'), true);
        assert.equal(engine().supports('NOT_A_DETECTOR'), false);
        assert.equal(engine().supports('S3.1'), false);
        assert.equal(engine().supports('open_firewall'), false);
    });
});
