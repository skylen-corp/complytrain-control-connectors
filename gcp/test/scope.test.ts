import { strict as assert } from 'node:assert';
import { describe, it } from 'node:test';
import { ScopeError, describeScope, installRoots, parseInstallScope, resolveScope } from '../src/scope.ts';

describe('install scope', () => {
    it('reads the organisation when no folder or project is listed', () => {
        // Act
        const scope = parseInstallScope({ organizationId: '595779152576', folderIds: '', projectIds: ' ' });

        // Assert
        assert.deepEqual(installRoots(scope), ['organizations/595779152576']);
    });

    it('reads the listed folders and projects instead, with or without their prefixes, each once', () => {
        // Act
        const scope = parseInstallScope({ organizationId: 'organizations/595779152576', folderIds: '111, folders/222,111', projectIds: 'projects/acme-prod,acme-test' });

        // Assert
        assert.equal(scope.organizationId, '595779152576');
        assert.deepEqual(installRoots(scope), ['folders/111', 'folders/222', 'projects/acme-prod', 'projects/acme-test']);
    });

    it('needs something to read', () => {
        // Act / Assert
        assert.throws(() => parseInstallScope({}), new ScopeError('The install reads nothing: give an organization id, or folder ids or project IDs'));
    });

    it('refuses values that are not ids, naming them', () => {
        // Act / Assert
        assert.throws(() => parseInstallScope({ organizationId: 'acme.com' }), /Organization id "acme.com" is not valid/);
        assert.throws(() => parseInstallScope({ folderIds: 'Engineering' }), /Folder id "Engineering" is not valid/);
        // Project numbers are not accepted: the connector compares project IDs.
        assert.throws(() => parseInstallScope({ projectIds: '1032183397765' }), /Project ID "1032183397765" is not valid/);
        assert.throws(() => parseInstallScope({ projectIds: 'Acme-Prod' }), /Project ID "Acme-Prod" is not valid/);
    });
});

describe('scope narrowed by a target', () => {
    const org = parseInstallScope({ organizationId: '595779152576' });
    const folders = parseInstallScope({ folderIds: '111,222' });
    const projects = parseInstallScope({ projectIds: 'acme-prod' });

    it('reads every root for a target that names neither a folder nor a project', () => {
        // Act
        const resolved = resolveScope(folders, {});

        // Assert
        assert.deepEqual(resolved, { inScope: true, scope: { parents: [{ name: 'folders/111', root: true }, { name: 'folders/222', root: true }], folderId: null } });
    });

    it('reads a target project or folder by itself, marked as not one of the roots', () => {
        // Act / Assert
        assert.deepEqual(resolveScope(org, { gcp_project: 'acme-prod' }), { inScope: true, scope: { parents: [{ name: 'projects/acme-prod', root: false }], folderId: null } });
        assert.deepEqual(resolveScope(folders, { gcp_folder: '333' }), { inScope: true, scope: { parents: [{ name: 'folders/333', root: false }], folderId: null } });
        assert.deepEqual(resolveScope(folders, { gcp_folder: 'folders/111' }), { inScope: true, scope: { parents: [{ name: 'folders/111', root: true }], folderId: null } });
        assert.deepEqual(resolveScope(projects, { gcp_project: 'projects/acme-prod' }), { inScope: true, scope: { parents: [{ name: 'projects/acme-prod', root: true }], folderId: null } });
    });

    it('reads a target naming both as its project, narrowed to the folder', () => {
        // Act
        const resolved = resolveScope(org, { gcp_project: 'acme-prod', gcp_folder: '111' });

        // Assert
        assert.deepEqual(resolved, { inScope: true, scope: { parents: [{ name: 'projects/acme-prod', root: false }], folderId: '111' } });
        assert.equal(resolved.inScope ? describeScope(resolved.scope) : '', 'project acme-prod under folder 111');
    });

    it('keeps an install of listed projects to those projects', () => {
        // Act / Assert
        assert.deepEqual(resolveScope(projects, { gcp_project: 'acme-test' }), {
            inScope: false, reason: 'Project acme-test is outside the projects this connector was installed to read (its project_ids).'
        });
        assert.deepEqual(resolveScope(projects, { gcp_folder: '111' }), {
            inScope: false,
            reason: 'This connector was installed to read projects acme-prod only (its project_ids); folder 111 is read only by an install that lists it in folder_ids or reads the whole organisation.'
        });
    });

    it('describes many parents by their number', () => {
        // Arrange
        const many = parseInstallScope({ folderIds: '1,2,3', projectIds: 'acme-a1,acme-b2,acme-c3' });

        // Act
        const resolved = resolveScope(many, {});

        // Assert
        assert.equal(resolved.inScope ? describeScope(resolved.scope) : '', '6 folders and projects');
        const two = resolveScope(folders, {});
        assert.equal(two.inScope ? describeScope(two.scope) : '', 'folder 111, folder 222');
    });
});
