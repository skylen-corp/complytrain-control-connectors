/**
 * What the connector may read: the install's scope (organization_id,
 * folder_ids, project_ids), narrowed by the dimensions of the target a work
 * item is bound to (`gcp_folder`, `gcp_project`).
 *
 * The install reads the folders and projects it lists, or the whole
 * organisation when it lists none. The Terraform module grants the connector's
 * service account its Security Command Center roles on exactly those
 * resources, so Google refuses (PERMISSION_DENIED) a target outside them: the
 * customer's module inputs are the boundary, whatever ComplyTrain asks.
 */

/** Target dimensions the connector understands. */
export const DIMENSIONS = {
    folder: 'gcp_folder',
    project: 'gcp_project'
} as const;

const NUMERIC_ID = /^[1-9][0-9]{0,19}$/;
/** A project ID as Google defines it: 6 to 30 lowercase letters, digits and hyphens, starting with a letter. */
const PROJECT_ID = /^[a-z][a-z0-9-]{4,28}[a-z0-9]$/;

export interface InstallScope {
    /** The organisation read when no folder or project is listed; also the account ComplyTrain enrolls. */
    organizationId: string | null;
    folderIds: string[];
    /** Project IDs (not numbers). */
    projectIds: string[];
}

export class ScopeError extends Error {
    constructor(message: string) {
        super(message);
        this.name = 'ScopeError';
    }
}

/** A value with or without its collection prefix (`123` or `folders/123`), or null when it is neither. */
function bare(value: string, collection: string, pattern: RegExp): string | null {
    const id = value.startsWith(`${collection}/`) ? value.slice(collection.length + 1) : value;
    return pattern.test(id) ? id : null;
}

function list(raw: string | undefined, collection: string, pattern: RegExp, what: string): string[] {
    const values = (raw ?? '').split(',').map(v => v.trim()).filter(v => v.length > 0);
    const ids: string[] = [];
    for (const value of values) {
        const id = bare(value, collection, pattern);
        if (id === null) throw new ScopeError(`${what} "${value}" is not valid`);
        ids.push(id);
    }
    return [...new Set(ids)];
}

/** The module inputs as the Terraform module passes them: comma-separated lists, empty meaning "none". */
export function parseInstallScope(raw: { organizationId?: string; folderIds?: string; projectIds?: string }): InstallScope {
    const org = raw.organizationId?.trim() ?? '';
    const organizationId = org === '' ? null : bare(org, 'organizations', NUMERIC_ID);
    if (org !== '' && organizationId === null) throw new ScopeError(`Organization id "${org}" is not valid`);
    const scope = {
        organizationId,
        folderIds: list(raw.folderIds, 'folders', NUMERIC_ID, 'Folder id'),
        projectIds: list(raw.projectIds, 'projects', PROJECT_ID, 'Project ID')
    };
    if (scope.organizationId === null && scope.folderIds.length === 0 && scope.projectIds.length === 0) {
        throw new ScopeError('The install reads nothing: give an organization id, or folder ids or project IDs');
    }
    return scope;
}

/** The resources the install reads, as Security Command Center parents (`folders/123`, `projects/acme-prod`, `organizations/456`). */
export function installRoots(scope: InstallScope): string[] {
    if (scope.folderIds.length === 0 && scope.projectIds.length === 0) return [`organizations/${scope.organizationId as string}`];
    return [...scope.folderIds.map(id => `folders/${id}`), ...scope.projectIds.map(id => `projects/${id}`)];
}

export interface ReadParent {
    /** A Security Command Center parent, e.g. `projects/acme-prod`. */
    name: string;
    /** One of the install's own roots. A refusal there is a broken install, not a target out of scope. */
    root: boolean;
}

/** What one read covers. */
export interface EffectiveScope {
    parents: ReadParent[];
    /** A folder the findings must lie under, when the target names a project and a folder. */
    folderId: string | null;
}

export type ScopeResolution =
    | { inScope: true; scope: EffectiveScope }
    | { inScope: false; reason: string };

/**
 * The install's scope narrowed by a target's dimensions. A dimension value the
 * connector cannot use (a folder id that is not one, say) puts the target out
 * of scope with the reason, rather than silently reading everything.
 */
export function resolveScope(install: InstallScope, dimensions: Record<string, string>): ScopeResolution {
    const roots = installRoots(install);
    const parent = (name: string): ReadParent => ({ name, root: roots.includes(name) });

    let folderId: string | null = null;
    const folder = dimensions[DIMENSIONS.folder];
    if (folder !== undefined) {
        folderId = bare(folder, 'folders', NUMERIC_ID);
        if (folderId === null) return { inScope: false, reason: `The target's ${DIMENSIONS.folder} "${folder}" is not a folder id.` };
    }
    let projectId: string | null = null;
    const project = dimensions[DIMENSIONS.project];
    if (project !== undefined) {
        projectId = bare(project, 'projects', PROJECT_ID);
        if (projectId === null) return { inScope: false, reason: `The target's ${DIMENSIONS.project} "${project}" is not a project ID.` };
    }

    // An install of listed projects only has no folder or organisation grant a target could fall under.
    const projectsOnly = install.folderIds.length === 0 && install.projectIds.length > 0;
    if (projectId !== null) {
        if (projectsOnly && !install.projectIds.includes(projectId)) {
            return { inScope: false, reason: `Project ${projectId} is outside the projects this connector was installed to read (its project_ids).` };
        }
        return { inScope: true, scope: { parents: [parent(`projects/${projectId}`)], folderId } };
    }
    if (folderId !== null) {
        if (projectsOnly) {
            return {
                inScope: false,
                reason: `This connector was installed to read projects ${install.projectIds.join(', ')} only (its project_ids); `
                    + `folder ${folderId} is read only by an install that lists it in folder_ids or reads the whole organisation.`
            };
        }
        return { inScope: true, scope: { parents: [parent(`folders/${folderId}`)], folderId: null } };
    }
    return { inScope: true, scope: { parents: roots.map(parent), folderId: null } };
}

/** "project acme-prod", "folder 123", "organization 456". */
export function describeParent(name: string): string {
    const [collection, id] = name.split('/') as [string, string];
    return `${collection.replace(/s$/, '')} ${id}`;
}

export function describeScope(scope: EffectiveScope): string {
    const parents = scope.parents.length <= 5
        ? scope.parents.map(p => describeParent(p.name)).join(', ')
        : `${scope.parents.length} folders and projects`;
    return scope.folderId === null ? parents : `${parents} under folder ${scope.folderId}`;
}
