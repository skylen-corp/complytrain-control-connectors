/**
 * The routing catalogues this release ships, one per pack it answers:
 * - `aws-security-controls`: each ComplyTrain control of the AWS pack on a
 *   Security Hub control;
 * - `nist-sp-800-53-r5`: each control of ComplyTrain's NIST SP 800-53 pack on
 *   the AWS Assurance controls it is mapped to (#5198).
 * They are checked when the function starts, so a broken catalogue fails the
 * release's tests and its first run, never a control at the moment it comes due.
 */

import { parseRoutingCatalogues, type RoutingCatalogue } from '@complytrain/control-connector-core';
import securityHub from '../catalogue/aws-security-controls.json' with { type: 'json' };
import nist80053 from '../catalogue/aws-assurance-nist-sp-800-53-r5.json' with { type: 'json' };
import { ASSURANCE_ENGINE } from './assurance-engine.ts';
import { SECURITY_HUB_ENGINE } from './security-hub-engine.ts';

export const ENGINE_NAMES = [SECURITY_HUB_ENGINE, ASSURANCE_ENGINE] as const;

export const SHIPPED_CATALOGUES: readonly unknown[] = [securityHub, nist80053];

export function loadCatalogues(jsons: readonly unknown[] = SHIPPED_CATALOGUES): RoutingCatalogue[] {
    return parseRoutingCatalogues(jsons, ENGINE_NAMES);
}
