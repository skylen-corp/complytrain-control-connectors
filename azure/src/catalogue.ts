/**
 * The routing catalogue this release ships: which Defender for Cloud
 * recommendation, and where it has one, which Azure Policy definition answers
 * each ComplyTrain control of the Azure pack. It is checked when the function
 * starts, so a broken catalogue fails the release's tests and its first run,
 * never a control at the moment it comes due.
 */

import { parseRoutingCatalogue, type RoutingCatalogue } from '@complytrain/control-connector-core';
import shipped from '../catalogue/azure-security-controls.json' with { type: 'json' };
import { DEFENDER_ENGINE } from './defender-engine.ts';
import { POLICY_ENGINE } from './policy-engine.ts';

export const ENGINE_NAMES = [DEFENDER_ENGINE, POLICY_ENGINE] as const;

export function loadCatalogue(json: unknown = shipped): RoutingCatalogue {
    return parseRoutingCatalogue(json, ENGINE_NAMES);
}
