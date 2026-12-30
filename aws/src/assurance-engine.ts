/**
 * The AWS Assurance check engine (#5198): a check id names one control of a
 * framework Assurance evaluates, as `<framework>/<version>/<control id>`
 * (`AWS:NIST-SP-800-53/R5/AC-17(2)`), and its result is that control's status
 * in the customer's Assurance environment and project.
 *
 * Counting (owner, 2026-12-02):
 * - Each applicable Assurance requirement (`AC-17(2)-R1`) is one item examined.
 * - Only `met` passes. `partial`, `not_met` and `unable_to_assess` fail, each
 *   with Assurance's rationale. This is stricter than Assurance's own score,
 *   which gives half credit for `partial`; the report says so.
 * - A requirement Assurance found not applicable, or that the customer declared
 *   not applicable there, is not examined.
 * - A control Assurance has not assessed is NOT ASSESSED, never a guess:
 *   Assurance then lists every requirement as `unable_to_assess`, which here
 *   means "not looked at yet", not a failure.
 * - A control Assurance found not applicable has nothing examined, and is
 *   reported as not assessed with Assurance's reasons.
 *
 * Scope: Assurance answers for its environment and project as a whole. It
 * cannot be narrowed to a target's account or region, so the routes name no
 * dimensions and the report says what was assessed.
 *
 * Not set up: a stack without an Assurance environment still ships the routes,
 * and every Assurance check reads as not assessed, saying which settings to
 * fill in, rather than as a check this release does not know.
 *
 * Re-checking: StartAssessment evaluates one control again. The runner reads
 * after the stack's re-check wait and reports what Assurance has by then, with
 * when it was assessed.
 */

import {
    GetControlStatusCommand, StartAssessmentCommand,
    type AssuranceClient, type GetControlStatusCommandOutput, type RequirementStatus
} from '@aws-sdk/client-assurance';
import type { CheckEngine, CheckReading, CheckScope, FreshEvaluation, Logger, ResourceResult } from '@complytrain/control-connector-core';

export const ASSURANCE_ENGINE = 'assurance';

/** `<framework>/<version>/<control id>`: the framework has no slash, the version neither, the control id may carry parentheses. */
const CHECK_ID = /^([A-Za-z0-9][A-Za-z0-9:._-]*)\/([A-Za-z0-9][A-Za-z0-9._-]*)\/([A-Za-z0-9][A-Za-z0-9._()-]*)$/;
const DETAIL_MAX_CHARS = 500;

export interface AssuranceSettings {
    /** The Assurance environment the customer's stack names. Its Region is the client's. */
    environmentArn: string;
    project: string;
}

export interface AssuranceEngineOptions {
    /** Null when the stack names no Assurance environment. */
    settings: AssuranceSettings | null;
    /** A client in the environment's Region; null with the settings. */
    client: AssuranceClient | null;
    /** Completes "AWS Assurance is not set up for this connector: …" with the settings to fill in. */
    howToSetUp: string;
    /** How long after starting an assessment its result is read. */
    recheckWaitMs: number;
    logger: Logger;
}

export interface AssuranceControl {
    framework: string;
    frameworkVersion: string;
    controlId: string;
}

export function parseAssuranceCheckId(checkId: string): AssuranceControl | null {
    const match = CHECK_ID.exec(checkId);
    if (!match) return null;
    return { framework: match[1] as string, frameworkVersion: match[2] as string, controlId: match[3] as string };
}

function shorten(text: string): string {
    return text.length <= DETAIL_MAX_CHARS ? text : `${text.slice(0, DETAIL_MAX_CHARS - 1)}…`;
}

function declaredNotApplicable(requirement: RequirementStatus): boolean {
    return requirement.status === 'not_applicable' || requirement.statusOverride?.type === 'NOT_APPLICABLE';
}

function failureDetail(requirement: RequirementStatus): string {
    const why = requirement.rationale?.trim() || requirement.description?.trim() || 'No rationale given.';
    return shorten(`${requirement.status}: ${why}`);
}

export class AssuranceEngine implements CheckEngine {
    readonly name = ASSURANCE_ENGINE;
    private readonly options: AssuranceEngineOptions;

    constructor(options: AssuranceEngineOptions) {
        this.options = options;
    }

    supports(checkId: string): boolean {
        return parseAssuranceCheckId(checkId) !== null;
    }

    async read(checkId: string, _scope: CheckScope, _notBefore: Date | null): Promise<CheckReading> {
        // Assurance keeps each control's latest assessment only, so what it has
        // now is read either way, and `sourceEvaluatedAt` says how fresh it is.
        const control = parseAssuranceCheckId(checkId);
        if (!control) throw new Error(`Not an AWS Assurance check id: ${checkId}`);
        const { settings, client } = this.options;
        if (settings === null || client === null) {
            return { results: [], sourceEvaluatedAt: null, notAssessedReason: `AWS Assurance is not set up for this connector: ${this.options.howToSetUp}.` };
        }
        const status = await client.send(new GetControlStatusCommand({ ...settings, ...control }));
        const name = `${control.framework} ${control.frameworkVersion} control ${control.controlId}`;
        const where = `project ${settings.project} of AWS Assurance environment ${settings.environmentArn}`;
        const assessedAt = status.lastAssessedAt ?? null;

        if (status.status === 'NOT_ASSESSED') {
            const last = status.lastAssessmentStatus ? ` Its last assessment ended ${status.lastAssessmentStatus}.` : '';
            return { results: [], sourceEvaluatedAt: null, notAssessedReason: `AWS Assurance has not assessed ${name} in ${where}.${last}` };
        }

        const results: ResourceResult[] = [];
        for (const requirement of status.requirementStatuses ?? []) {
            if (!requirement.requirementId || declaredNotApplicable(requirement)) continue;
            const resourceId = `${control.framework} ${control.frameworkVersion} ${requirement.requirementId}`;
            results.push(requirement.status === 'met'
                ? { resourceId, passed: true }
                : { resourceId, passed: false, detail: failureDetail(requirement) });
        }
        results.sort((a, b) => a.resourceId.localeCompare(b.resourceId));

        if (results.length > 0) {
            return {
                results,
                sourceEvaluatedAt: assessedAt,
                note: `AWS Assurance assessed ${where}; it does not narrow by account or region. Each requirement counts once and only a met `
                    + 'requirement passes, so a partly met requirement counts as failed: stricter than Assurance\'s own score.'
            };
        }
        return { results, sourceEvaluatedAt: null, notAssessedReason: whyNothing(name, where, status) };
    }

    async requestFresh(checkIds: string[], _scope: CheckScope): Promise<FreshEvaluation> {
        const log = this.options.logger;
        const { settings, client } = this.options;
        if (settings === null || client === null) return { mode: 'unavailable' };
        let started = 0;
        for (const checkId of checkIds) {
            const control = parseAssuranceCheckId(checkId);
            if (!control) continue;
            try {
                await client.send(new StartAssessmentCommand({ ...settings, ...control }));
                started++;
            } catch (error) {
                // Throttling was already retried by the client; what is left is reported, and the latest result is read.
                log.warn('AWS Assurance could not start an assessment', { checkId, reason: `${(error as Error).name}: ${(error as Error).message}` });
            }
        }
        if (started === 0) {
            log.info('Fresh evaluation not possible; the re-check reports AWS Assurance\'s latest result', { checkIds });
            return { mode: 'unavailable' };
        }
        const readAfter = new Date(Date.now() + this.options.recheckWaitMs);
        log.info('Fresh evaluation requested from AWS Assurance', { checkIds, assessments: started, readAfter: readAfter.toISOString() });
        return { mode: 'after', readAfter };
    }
}

/** Why a control had nothing to examine, in Assurance's words where it gives them. */
function whyNothing(name: string, where: string, status: GetControlStatusCommandOutput): string {
    const reasons = [...new Set((status.requirementStatuses ?? [])
        .map(r => r.statusOverride?.type === 'NOT_APPLICABLE' ? r.statusOverride.justification : r.rationale)
        .filter((r): r is string => typeof r === 'string' && r.trim().length > 0)
        .map(r => r.trim()))];
    const because = reasons.length > 0 ? ` ${shorten(reasons.join(' '))}` : '';
    if (status.status === 'NOT_APPLICABLE') return `AWS Assurance found ${name} not applicable in ${where}.${because}`;
    return `AWS Assurance reports no applicable requirement of ${name} in ${where}.${because}`;
}
