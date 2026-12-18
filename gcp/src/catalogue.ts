/**
 * The routing catalogue this release ships: which Security Health Analytics
 * detector answers each ComplyTrain control of the Google Cloud pack, and
 * which Cloud Asset Inventory types it examines (see asset-counting.ts). It
 * is checked when the connector starts, so a broken catalogue fails the
 * release's tests and its first run, never a control at the moment it comes
 * due.
 *
 * The core's parser checks the routes and keeps only the fields it knows;
 * each check's `assets` is this connector's own, read here.
 */

import { CatalogueError, parseRoutingCatalogue, type RoutingCatalogue } from '@complytrain/control-connector-core';
import shipped from '../catalogue/gcp-security-controls.json' with { type: 'json' };
import { parseAssetCounting, type AssetCounting } from './asset-counting.ts';
import { SECURITY_COMMAND_CENTER_ENGINE } from './security-command-center-engine.ts';

export const ENGINE_NAMES = [SECURITY_COMMAND_CENTER_ENGINE] as const;

export interface ShippedCatalogue extends RoutingCatalogue {
    /** Per Security Health Analytics category: the assets its detector examines. */
    counting: ReadonlyMap<string, AssetCounting>;
}

export function loadCatalogue(json: unknown = shipped): ShippedCatalogue {
    const catalogue = parseRoutingCatalogue(json, ENGINE_NAMES);
    const counting = new Map<string, AssetCounting>();
    // parseRoutingCatalogue has checked the shape these casts rely on.
    const routes = (json as { routes: Array<{ checks: Array<Record<string, unknown>> }> }).routes;
    routes.forEach((route, r) => route.checks.forEach((check, c) => {
        const checkId = check['checkId'] as string;
        const assets = parseAssetCounting(check['assets'], `routes[${r}].checks[${c}].assets`);
        const earlier = counting.get(checkId);
        if (earlier && JSON.stringify(earlier) !== JSON.stringify(assets)) {
            throw new CatalogueError(`routes[${r}].checks[${c}]: check ${checkId} is given other assets than in an earlier route`);
        }
        counting.set(checkId, assets);
    }));
    return { ...catalogue, counting };
}
