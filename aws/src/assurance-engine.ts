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
 * Scope (#15): Assurance answers for its environment and project as a whole;
 * its verdict cannot be narrowed to an account or a region. So a target's
 * coordinates (`aws_account`, `aws_ou`, `region`) do not narrow the read: they
 * decide whether the environment's verdict is the target's at all.
 * - A target without coordinates stands for everything the connector sees,
 *   and gets the environment's verdict.
 * - A SINGLE_ACCOUNT environment answers for its own account (the one its ARN
 *   names, which the stack only accepts as its own): a target naming that
 *   account gets the verdict, and a target region only when the environment
 *   evaluates exactly that Region.
 * - An ORGANIZATION environment answers for the organisation or its units as
 *   a whole, so a target naming any account, unit or region is not assessed.
 * - Which of the two it is comes from GetEnvironment, once per worker run. A
 *   stack that may not call it (installed before release 0.10.0) answers only
 *   targets without coordinates, and says how to fix that.
 * Anything else is not assessed, with the reason, rather than reported as the
 * target's own result.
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
    AccessDeniedException, GetControlStatusCommand, GetEnvironmentCommand, StartAssessmentCommand,
    type AssuranceClient, type Environment, type GetControlStatusCommandOutput, type RequirementStatus
} from '@aws-sdk/client-assurance';
import type { CheckEngine, CheckReading, CheckScope, FreshEvaluation, Logger, ResourceResult } from '@complytrain/control-connector-core';
import { ACCOUNT_ID, DIMENSIONS, OU_ID, REGION } from './scope.ts';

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

/** What GetEnvironment said the environment covers, or that the stack may not ask. */
type Coverage =
    | { readable: true; scope: Environment['environmentScope']; regions: string[] }
    | { readable: false; reason: string };

type ScopeDecision = { inScope: true } | { inScope: false; reason: string };

/** The account an Assurance environment ARN names: `arn:<partition>:assurance:<region>:<account>:environment/<id>`. */
function environmentAccount(environmentArn: string): string {
    const account = environmentArn.split(':')[4];
    if (!account || !ACCOUNT_ID.test(account)) throw new Error(`Not an AWS Assurance environment ARN: ${environmentArn}`);
    return account;
}

export class AssuranceEngine implements CheckEngine {
    readonly name = ASSURANCE_ENGINE;
    private readonly options: AssuranceEngineOptions;
    /** GetEnvironment's answer, asked at most once: the engine lives for one worker run. */
    private coverage: Promise<Coverage> | null = null;

    constructor(options: AssuranceEngineOptions) {
        this.options = options;
    }

    /**
     * Whether the environment's verdict is the target's (see the file comment).
     * Only called with settings and a client.
     */
    private async decide(dimensions: Record<string, string>, settings: AssuranceSettings, client: AssuranceClient): Promise<ScopeDecision> {
        const account = dimensions[DIMENSIONS.account];
        const unit = dimensions[DIMENSIONS.organizationalUnit];
        const region = dimensions[DIMENSIONS.region];
        if (account === undefined && unit === undefined && region === undefined) return { inScope: true };
        if (account !== undefined && !ACCOUNT_ID.test(account)) return { inScope: false, reason: `The target's ${DIMENSIONS.account} "${account}" is not an AWS account id.` };
        if (unit !== undefined && !OU_ID.test(unit)) return { inScope: false, reason: `The target's ${DIMENSIONS.organizationalUnit} "${unit}" is not an organizational unit id.` };
        if (region !== undefined && !REGION.test(region)) return { inScope: false, reason: `The target's ${DIMENSIONS.region} "${region}" is not an AWS region.` };

        this.coverage ??= this.readCoverage(settings, client);
        const coverage = await this.coverage;
        const environment = `AWS Assurance environment ${settings.environmentArn}`;
        const reassign = 'assign this check to a system that stands for everything the connection can see';
        if (!coverage.readable) {
            return { inScope: false, reason: `${environment} answers for everything it evaluates as a whole, and ${coverage.reason}, so it cannot tell whether that is only this target. Update the stack to connector release 0.10.0 or later, or ${reassign}.` };
        }
        if (coverage.scope !== 'SINGLE_ACCOUNT') {
            return { inScope: false, reason: `${environment} evaluates the organisation${coverage.scope === 'ORGANIZATION' ? ' (or its organizational units)' : ''} as a whole, so its result is not limited to this target's ${describeCoordinates(dimensions)}. To use it, ${reassign}.` };
        }
        const own = environmentAccount(settings.environmentArn);
        if (unit !== undefined) {
            return { inScope: false, reason: `${environment} evaluates account ${own} only, so it cannot answer for organizational unit ${unit}. Name the account instead, or ${reassign}.` };
        }
        if (account !== undefined && account !== own) {
            return { inScope: false, reason: `${environment} evaluates account ${own} only, not account ${account}. Assign this check to a system for account ${own}, or to one that stands for everything the connection can see.` };
        }
        if (region !== undefined && !(coverage.regions.length === 1 && coverage.regions[0] === region)) {
            const evaluated = coverage.regions.length === 0 ? 'every Region' : `Regions ${coverage.regions.join(', ')}`;
            return { inScope: false, reason: `${environment} evaluates ${evaluated} as a whole, so its result is not limited to region ${region}. Remove the region from the system, or ${reassign}.` };
        }
        return { inScope: true };
    }

    private async readCoverage(settings: AssuranceSettings, client: AssuranceClient): Promise<Coverage> {
        try {
            const answer = await client.send(new GetEnvironmentCommand({ lookup: { environmentArn: settings.environmentArn } }));
            return { readable: true, scope: answer.environment?.environmentScope, regions: [...(answer.environment?.regions ?? [])].sort() };
        } catch (error) {
            if (!(error instanceof AccessDeniedException)) throw error;
            this.options.logger.warn('The connector may not read the AWS Assurance environment\'s settings; checks on systems with coordinates are not assessed', {
                environmentArn: settings.environmentArn, reason: error.message
            });
            return { readable: false, reason: 'this connector may not read its settings (assurance:GetEnvironment)' };
        }
    }

    supports(checkId: string): boolean {
        return parseAssuranceCheckId(checkId) !== null;
    }

    async read(checkId: string, scope: CheckScope, _notBefore: Date | null): Promise<CheckReading> {
        // Assurance keeps each control's latest assessment only, so what it has
        // now is read either way, and `sourceEvaluatedAt` says how fresh it is.
        const control = parseAssuranceCheckId(checkId);
        if (!control) throw new Error(`Not an AWS Assurance check id: ${checkId}`);
        const { settings, client } = this.options;
        if (settings === null || client === null) {
            return { results: [], sourceEvaluatedAt: null, notAssessedReason: `AWS Assurance is not set up for this connector: ${this.options.howToSetUp}.` };
        }
        const decision = await this.decide(scope.dimensions, settings, client);
        if (!decision.inScope) return { results: [], sourceEvaluatedAt: null, notAssessedReason: decision.reason };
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

    async requestFresh(checkIds: string[], scope: CheckScope): Promise<FreshEvaluation> {
        const log = this.options.logger;
        const { settings, client } = this.options;
        if (settings === null || client === null) return { mode: 'unavailable' };
        // A target the environment's verdict is not limited to is not assessed (read says why): nothing to start.
        if (!(await this.decide(scope.dimensions, settings, client)).inScope) return { mode: 'unavailable' };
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

/** "account 111122223333 and region eu-west-1". */
function describeCoordinates(dimensions: Record<string, string>): string {
    const parts: string[] = [];
    if (dimensions[DIMENSIONS.account] !== undefined) parts.push(`account ${dimensions[DIMENSIONS.account]}`);
    if (dimensions[DIMENSIONS.organizationalUnit] !== undefined) parts.push(`organizational unit ${dimensions[DIMENSIONS.organizationalUnit]}`);
    if (dimensions[DIMENSIONS.region] !== undefined) parts.push(`region ${dimensions[DIMENSIONS.region]}`);
    return parts.join(' and ');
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
