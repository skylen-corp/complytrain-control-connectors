/**
 * The routing catalogue this release ships: which Security Health Analytics
 * detector answers each ComplyTrain control of the Google Cloud pack. It is
 * checked when the connector starts, so a broken catalogue fails the release's
 * tests and its first run, never a control at the moment it comes due.
 */

import { parseRoutingCatalogue, type RoutingCatalogue } from '@complytrain/control-connector-core';
import shipped from '../catalogue/gcp-security-controls.json' with { type: 'json' };
import { SECURITY_COMMAND_CENTER_ENGINE } from './security-command-center-engine.ts';

export const ENGINE_NAMES = [SECURITY_COMMAND_CENTER_ENGINE] as const;

export function loadCatalogue(json: unknown = shipped): RoutingCatalogue {
    return parseRoutingCatalogue(json, ENGINE_NAMES);
}
