import { strict as assert } from 'node:assert';
import { after, before, beforeEach, describe, it } from 'node:test';
import type { InstallScope } from '../src/scope.ts';
import { parseInstallScope } from '../src/scope.ts';
import { SecurityCommandCenterEngine } from '../src/security-command-center-engine.ts';
import { GoogleReplay, fixture, googleError } from './support/replay.ts';
import {
    ACCESS_TOKEN, ORGANIZATION, capturingLogger, finding, findingResult, findingsPage, permissionDenied, replayedClients, shaService
} from './support/setup.ts';

const API_KEY_FINDING = 'scc-finding-sha-api-key-apis-unrestricted.json';
const FIREWALL_FINDING = 'scc-finding-sha-open-firewall-muted.json';
const ORG_RESOURCE = `//cloudresourcemanager.googleapis.com/organizations/${ORGANIZATION}`;

let replay: GoogleReplay;

before(async () => {
    replay = await new GoogleReplay().start();
});

after(async () => {
    await replay.close();
});

function engine(installScope: InstallScope = parseInstallScope({ organizationId: ORGANIZATION }), logger = capturingLogger()) {
    return new SecurityCommandCenterEngine({ clients: replayedClients(replay), installScope, location: 'global', logger });
}

const scope = (dimensions: Record<string, string> = {}) => ({ targetCode: 'gcp-org', targetKind: 'gcp', dimensions });

describe('Security Command Center engine: reading findings', () => {
    beforeEach(() => {
        replay.requests.length = 0;
        replay.unanswered.length = 0;
    });

    it('fails each resource with an ACTIVE finding, with the finding\'s description and when it was detected', async () => {
        // Arrange
        replay.reply('ListFindings', findingsPage([findingResult(finding(API_KEY_FINDING))]));

        // Act
        const reading = await engine().read('API_KEY_APIS_UNRESTRICTED', scope(), null);

        // Assert
        const documented = finding(API_KEY_FINDING);
        assert.deepEqual(reading.results, [{
            resourceId: '//cloudresourcemanager.googleapis.com/projects/1032183397765',
            passed: false,
            detail: documented['description']
        }]);
        assert.equal(reading.sourceEvaluatedAt?.toISOString(), '2022-12-01T14:35:42.317Z');
        const request = replay.calls('ListFindings')[0];
        assert.equal(request?.path, `/v2/organizations/${ORGANIZATION}/sources/-/locations/global/findings`);
        assert.equal(request?.query['filter'], 'category="API_KEY_APIS_UNRESTRICTED" AND state="ACTIVE"');
        assert.equal(request?.query['pageSize'], '1000');
        assert.equal(request?.headers['authorization'], `Bearer ${ACCESS_TOKEN}`);
        assert.match(request?.headers['x-goog-api-client'] ?? '', /complytrain-gcp-connector/);
        // A failure needs no detector state.
        assert.equal(replay.calls('GetSecurityCenterService').length, 0);
        assert.deepEqual(replay.unused(), {});
    });

    it('still fails a resource whose finding is muted, and says it was muted', async () => {
        // Arrange
        replay.reply('ListFindings', findingsPage([findingResult(finding(FIREWALL_FINDING))]));

        // Act
        const reading = await engine().read('OPEN_FIREWALL', scope(), null);

        // Assert
        assert.equal(reading.results.length, 1);
        assert.equal(reading.results[0]?.resourceId, '//compute.googleapis.com/projects/calcium-vial-280707/global/firewalls/3199326669616479704');
        assert.equal(reading.results[0]?.passed, false);
        assert.equal(reading.results[0]?.detail, 'Security Health Analytics reports OPEN_FIREWALL. The finding is muted in Security Command Center.');
        assert.equal(reading.sourceEvaluatedAt?.toISOString(), '2022-07-19T07:44:38.374Z');
    });

    it('reads every page of findings and counts each resource once', async () => {
        // Arrange: the second page repeats the first page's resource under another finding.
        const first = finding(FIREWALL_FINDING);
        const second = finding(FIREWALL_FINDING, { name: 'organizations/595779152576/sources/SOURCE_ID/findings/OTHER', eventTime: '2022-07-20T07:44:38.374Z' });
        const third = finding(FIREWALL_FINDING, { resourceName: '//compute.googleapis.com/projects/calcium-vial-280707/global/firewalls/42' });
        replay.reply('ListFindings',
            findingsPage([findingResult(first)], 'page-2'),
            findingsPage([findingResult(second), findingResult(third)]));

        // Act
        const reading = await engine().read('OPEN_FIREWALL', scope(), null);

        // Assert
        assert.deepEqual(reading.results.map(r => r.resourceId), [
            '//compute.googleapis.com/projects/calcium-vial-280707/global/firewalls/3199326669616479704',
            '//compute.googleapis.com/projects/calcium-vial-280707/global/firewalls/42'
        ]);
        assert.equal(replay.calls('ListFindings')[1]?.query['pageToken'], 'page-2');
        assert.equal(reading.sourceEvaluatedAt?.toISOString(), '2022-07-19T07:44:38.374Z');
    });

    it('does not count a finding another service wrote under the same category', async () => {
        // Arrange: the documented threat finding, given the category asked for; its source is another service.
        const threat = (fixture('google-docs/scc-list-findings-result-threat.json') as { finding: Record<string, unknown>; resource: unknown });
        replay
            .reply('ListFindings', findingsPage([{ ...threat, finding: { ...threat.finding, category: 'ADMIN_SERVICE_ACCOUNT' } }]))
            .reply('GetSecurityCenterService', shaService());

        // Act
        const reading = await engine().read('ADMIN_SERVICE_ACCOUNT', scope(), null);

        // Assert
        assert.deepEqual(reading.results, [{ resourceId: ORG_RESOURCE, passed: true }]);
    });

    it('retries a finding read Google answers UNAVAILABLE', async () => {
        // Arrange
        replay.reply('ListFindings', googleError(503, 'UNAVAILABLE', 'The service is currently unavailable.'), findingsPage([findingResult(finding(API_KEY_FINDING))]));

        // Act
        const reading = await engine().read('API_KEY_APIS_UNRESTRICTED', scope(), null);

        // Assert
        assert.equal(reading.results.length, 1);
        assert.equal(replay.calls('ListFindings').length, 2);
    });

    it('throws an error it cannot name a reason for, so the item stays open', async () => {
        // Arrange
        replay.reply('ListFindings', googleError(400, 'INVALID_ARGUMENT', 'Invalid filter.'));

        // Act / Assert
        await assert.rejects(engine().read('API_KEY_APIS_UNRESTRICTED', scope(), null), /Invalid filter/);
        assert.equal(replay.calls('ListFindings').length, 1);
    });
});

describe('Security Command Center engine: no finding', () => {
    beforeEach(() => {
        replay.requests.length = 0;
        replay.unanswered.length = 0;
    });

    it('passes the scope when the detector is in effect there', async () => {
        // Arrange: ADMIN_SERVICE_ACCOUNT is ENABLED in the documented answer.
        replay.reply('ListFindings', findingsPage([])).reply('GetSecurityCenterService', shaService());

        // Act
        const reading = await engine().read('ADMIN_SERVICE_ACCOUNT', scope(), null);

        // Assert
        assert.deepEqual(reading, { results: [{ resourceId: ORG_RESOURCE, passed: true }], sourceEvaluatedAt: null });
        const request = replay.calls('GetSecurityCenterService')[0];
        assert.equal(request?.path, `/v1/organizations/${ORGANIZATION}/locations/global/securityCenterServices/security-health-analytics`);
        assert.equal(request?.query['showEligibleModulesOnly'], 'true');
        assert.equal(request?.headers['authorization'], `Bearer ${ACCESS_TOKEN}`);
        assert.match(request?.headers['user-agent'] ?? '', /^complytrain-gcp-connector\//);
    });

    it('is not assessed when the detector is turned off', async () => {
        // Arrange: ALLOYDB_AUTO_BACKUP_DISABLED is DISABLED in the documented answer.
        replay.reply('ListFindings', findingsPage([])).reply('GetSecurityCenterService', shaService());

        // Act
        const reading = await engine().read('ALLOYDB_AUTO_BACKUP_DISABLED', scope(), null);

        // Assert
        assert.deepEqual(reading.results, []);
        assert.equal(reading.notAssessedReason,
            `Detector ALLOYDB_AUTO_BACKUP_DISABLED is not in effect for organization ${ORGANIZATION} (its effective state is DISABLED), so it reports nothing there.`);
    });

    it('is not assessed when the tier active there does not offer the detector', async () => {
        // Arrange
        replay.reply('ListFindings', findingsPage([])).reply('GetSecurityCenterService', shaService());

        // Act
        const reading = await engine().read('OPEN_FIREWALL', scope(), null);

        // Assert
        assert.match(reading.notAssessedReason ?? '', /offers no detector OPEN_FIREWALL for organization 595779152576: the detector is not part of the Security Command Center tier/);
    });

    it('is not assessed when Security Health Analytics itself is not in effect', async () => {
        // Arrange
        replay.reply('ListFindings', findingsPage([])).reply('GetSecurityCenterService', shaService(undefined, 'DISABLED'));

        // Act
        const reading = await engine().read('ADMIN_SERVICE_ACCOUNT', scope(), null);

        // Assert
        assert.match(reading.notAssessedReason ?? '', /Security Health Analytics is not in effect for organization 595779152576 \(its effective state is DISABLED\)/);
    });

    it('asks for the detectors\' states once per parent in a run', async () => {
        // Arrange
        replay.reply('ListFindings', findingsPage([]), findingsPage([])).reply('GetSecurityCenterService', shaService());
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
            .reply('ListFindings', findingsPage([]))
            .reply('GetSecurityCenterService', { status: 429, body: fixture('google-docs/google-api-error-resource-exhausted.json'), headers: { 'retry-after': '0' } }, shaService());

        // Act
        const reading = await engine().read('ADMIN_SERVICE_ACCOUNT', scope(), null);

        // Assert
        assert.equal(reading.results[0]?.passed, true);
        assert.equal(replay.calls('GetSecurityCenterService').length, 2);
    });
});

describe('Security Command Center engine: scope', () => {
    beforeEach(() => {
        replay.requests.length = 0;
        replay.unanswered.length = 0;
    });

    it('reads a target project under an organisation-wide install', async () => {
        // Arrange
        replay.reply('ListFindings', findingsPage([findingResult(finding(API_KEY_FINDING))]));

        // Act
        await engine().read('API_KEY_APIS_UNRESTRICTED', scope({ gcp_project: 'eventapps-27705' }), null);

        // Assert
        assert.equal(replay.calls('ListFindings')[0]?.path, '/v2/projects/eventapps-27705/sources/-/locations/global/findings');
    });

    it('reads a target folder, given with or without its prefix', async () => {
        // Arrange
        replay.reply('ListFindings', findingsPage([findingResult(finding(API_KEY_FINDING))]), findingsPage([findingResult(finding(API_KEY_FINDING))]));

        // Act
        await engine().read('API_KEY_APIS_UNRESTRICTED', scope({ gcp_folder: '123456789' }), null);
        await engine().read('API_KEY_APIS_UNRESTRICTED', scope({ gcp_folder: 'folders/123456789' }), null);

        // Assert
        assert.deepEqual(replay.calls('ListFindings').map(r => r.path), [
            '/v2/folders/123456789/sources/-/locations/global/findings',
            '/v2/folders/123456789/sources/-/locations/global/findings'
        ]);
    });

    it('counts only a project\'s findings under the target\'s folder, when the target names both', async () => {
        // Arrange
        replay.reply('ListFindings',
            findingsPage([findingResult(finding(API_KEY_FINDING), ['777', '123456789'])]),
            findingsPage([findingResult(finding(API_KEY_FINDING), ['777'])]));
        const target = scope({ gcp_project: 'eventapps-27705', gcp_folder: '123456789' });

        // Act
        const inside = await engine().read('API_KEY_APIS_UNRESTRICTED', target, null);
        const outside = await engine().read('API_KEY_APIS_UNRESTRICTED', target, null);

        // Assert
        assert.equal(inside.results.length, 1);
        assert.deepEqual(outside.results, []);
        assert.equal(outside.notAssessedReason, 'The target names folder 123456789 and project eventapps-27705, but the project\'s findings lie outside that folder.');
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
        replay.reply('ListFindings', permissionDenied());

        // Act
        const reading = await engine(parseInstallScope({ folderIds: '111' })).read('API_KEY_APIS_UNRESTRICTED', scope({ gcp_project: 'elsewhere-1' }), null);

        // Assert
        assert.equal(reading.notAssessedReason,
            'project elsewhere-1 is outside the organisation, folders and projects this connector was installed to read, or does not exist (PERMISSION_DENIED: The caller does not have permission).');
    });

    it('names the missing role when Google refuses one of the install\'s own roots', async () => {
        // Arrange
        replay.reply('ListFindings', findingsPage([])).reply('GetSecurityCenterService', permissionDenied());

        // Act
        const reading = await engine().read('ADMIN_SERVICE_ACCOUNT', scope(), null);

        // Assert
        assert.match(reading.notAssessedReason ?? '',
            /^The connector's service account may not read the Security Health Analytics settings of organization 595779152576 \(PERMISSION_DENIED: The caller does not have permission\)\. The Terraform module grants it roles\/securitycenter\.findingsViewer and roles\/securitycentermanagement\.viewer there/);
    });

    it('is not assessed when Security Command Center is not activated for the parent', async () => {
        // Arrange
        replay.reply('ListFindings', googleError(400, 'FAILED_PRECONDITION', 'Security Command Center is not activated.'));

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

    it('reads each listed folder and project, and reports the passing ones beside the failures', async () => {
        // Arrange: the folder has a failure; the project has none, and its detector is in effect.
        const logger = capturingLogger();
        replay
            .reply('ListFindings', findingsPage([findingResult(finding(API_KEY_FINDING))]), findingsPage([]))
            .reply('GetSecurityCenterService', shaService({ API_KEY_APIS_UNRESTRICTED: 'ENABLED' }));

        // Act
        const reading = await engine(parseInstallScope({ folderIds: '111', projectIds: 'acme-prod' }), logger).read('API_KEY_APIS_UNRESTRICTED', scope(), null);

        // Assert
        assert.deepEqual(reading.results.map(r => [r.resourceId, r.passed]), [
            ['//cloudresourcemanager.googleapis.com/projects/1032183397765', false],
            ['//cloudresourcemanager.googleapis.com/projects/acme-prod', true]
        ]);
        assert.deepEqual(replay.calls('ListFindings').map(r => r.path), [
            '/v2/folders/111/sources/-/locations/global/findings',
            '/v2/projects/acme-prod/sources/-/locations/global/findings'
        ]);
    });

    it('reports what it could assess and logs the parts it could not', async () => {
        // Arrange
        const logger = capturingLogger();
        replay
            .reply('ListFindings', findingsPage([findingResult(finding(API_KEY_FINDING))]), findingsPage([]))
            .reply('GetSecurityCenterService', shaService({}));

        // Act
        const reading = await engine(parseInstallScope({ folderIds: '111', projectIds: 'acme-prod' }), logger).read('API_KEY_APIS_UNRESTRICTED', scope(), null);

        // Assert
        assert.equal(reading.results.length, 1);
        const warning = logger.lines.find(l => l.level === 'warn');
        assert.equal(warning?.message, 'Part of the scope could not be assessed; the report covers the rest');
        assert.match(String((warning?.fields?.['reasons'] as string[])[0]), /offers no detector API_KEY_APIS_UNRESTRICTED for project acme-prod/);
    });

    it('reads findings in the install\'s data residency location', async () => {
        // Arrange
        replay.reply('ListFindings', findingsPage([findingResult(finding(API_KEY_FINDING))]));
        const eu = new SecurityCommandCenterEngine({
            clients: replayedClients(replay), installScope: parseInstallScope({ organizationId: ORGANIZATION }), location: 'eu', logger: capturingLogger()
        });

        // Act
        await eu.read('API_KEY_APIS_UNRESTRICTED', scope(), null);

        // Assert
        assert.equal(replay.calls('ListFindings')[0]?.path, `/v2/organizations/${ORGANIZATION}/sources/-/locations/eu/findings`);
    });
});

describe('Security Command Center engine: re-checks', () => {
    it('cannot ask for a fresh scan, so a re-check reports the latest findings at once', async () => {
        // Act
        const fresh = await engine().requestFresh(['OPEN_FIREWALL'], scope());

        // Assert
        assert.deepEqual(fresh, { mode: 'unavailable' });
    });

    it('supports finding categories only', () => {
        // Act / Assert
        assert.equal(engine().supports('OPEN_FIREWALL'), true);
        assert.equal(engine().supports('S3.1'), false);
        assert.equal(engine().supports('open_firewall'), false);
    });
});
