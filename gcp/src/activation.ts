/**
 * Which Security Command Center activation the install reads, and which
 * detectors that activation offers.
 *
 * The findings reference says of some detectors that they exist only where
 * Security Command Center is activated for the whole organisation ("This
 * finding isn't available for project-level activations."), and of others
 * that a project-level activation of the Premium tier has them only when the
 * parent organisation has the Standard-legacy tier. The catalogue records
 * this per check (`availability`).
 *
 * Google documents no API that says how Security Command Center was
 * activated or which tier the parent organisation has. So it is decided from
 * what the install names and what the customer declares: an install that
 * names the organisation or folders reads an organization-level activation
 * (a project-level activation has no organisation or folder scope); an
 * install of listed projects only says which it is (`scc_activation`), and
 * whether the parent organisation has the Standard-legacy tier
 * (`parent_has_standard_legacy`, false unless declared). A detector the
 * activation does not offer writes no finding, so its resources would all
 * pass: the control is NOT ASSESSED instead, with what to declare.
 */

import { CatalogueError } from '@complytrain/control-connector-core';
import type { InstallScope } from './scope.ts';

export const AVAILABILITIES = ['any_activation', 'organization_activation', 'project_activation_needs_standard_legacy'] as const;
export type Availability = typeof AVAILABILITIES[number];

export const ACTIVATION_LEVELS = ['organization', 'project'] as const;
export type ActivationLevel = typeof ACTIVATION_LEVELS[number];

export interface SccActivation {
    level: ActivationLevel;
    /** Declared by the customer; only meaningful for a project-level activation. */
    parentHasStandardLegacy: boolean;
}

export class ActivationError extends Error {
    constructor(message: string) {
        super(message);
        this.name = 'ActivationError';
    }
}

/** A check's `availability` as the catalogue records it. */
export function parseAvailability(value: unknown, at: string): Availability {
    if (typeof value !== 'string' || !(AVAILABILITIES as readonly string[]).includes(value)) {
        throw new CatalogueError(`${at} must be one of ${AVAILABILITIES.join(', ')}`);
    }
    return value as Availability;
}

/** The module inputs as the Terraform module passes them, checked against the install's scope. */
export function parseActivation(scope: InstallScope, raw: { level?: string; parentHasStandardLegacy?: string }): SccActivation {
    const level = raw.level?.trim() ?? '';
    if (!(ACTIVATION_LEVELS as readonly string[]).includes(level)) {
        throw new ActivationError(`scc_activation must be organization or project, got "${level}"`);
    }
    const legacy = raw.parentHasStandardLegacy?.trim() ?? '';
    if (legacy !== 'true' && legacy !== 'false') {
        throw new ActivationError(`parent_has_standard_legacy must be true or false, got "${legacy}"`);
    }
    if (level === 'project' && (scope.organizationId !== null || scope.folderIds.length > 0)) {
        throw new ActivationError('scc_activation is project, but the install names an organisation or folders, which only an organization-level activation covers');
    }
    if (level === 'organization' && legacy === 'true') {
        throw new ActivationError('parent_has_standard_legacy applies only to a project-level activation (scc_activation = project)');
    }
    return { level: level as ActivationLevel, parentHasStandardLegacy: legacy === 'true' };
}

/** Why the install's activation offers no detector for this check, or null when it does. */
export function unavailableReason(checkId: string, availability: Availability, activation: SccActivation): string | null {
    if (activation.level === 'organization' || availability === 'any_activation') return null;
    if (availability === 'organization_activation') {
        return `Security Command Center reports ${checkId} only where it is activated for the whole organisation, and this install reads a project-level activation `
            + '(scc_activation = project), so no finding can exist.';
    }
    if (activation.parentHasStandardLegacy) return null;
    return `With a project-level activation of the Premium tier, Security Command Center reports ${checkId} only if the parent organisation has the Standard-legacy tier, `
        + 'and the install does not declare it. If it does, set the module\'s parent_has_standard_legacy to true and run terraform apply.';
}
