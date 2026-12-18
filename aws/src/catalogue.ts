/**
 * The routing catalogue this release ships: which Security Hub control answers
 * each ComplyTrain control of the AWS pack. It is checked when the function
 * starts, so a broken catalogue fails the release's tests and its first run,
 * never a control at the moment it comes due.
 */

import { parseRoutingCatalogue, type RoutingCatalogue } from '@complytrain/control-connector-core';
import shipped from '../catalogue/aws-security-controls.json' with { type: 'json' };
import { SECURITY_HUB_ENGINE } from './security-hub-engine.ts';

export const ENGINE_NAMES = [SECURITY_HUB_ENGINE] as const;

export function loadCatalogue(json: unknown = shipped): RoutingCatalogue {
    return parseRoutingCatalogue(json, ENGINE_NAMES);
}
