/**
 * The Security Hub CSPM check engine: a check id is a Security Hub control id
 * (`S3.1`, `CloudTrail.2`), and its result is that control's findings in the
 * target's accounts and regions.
 *
 * Reading:
 * - Findings are selected by `Compliance.SecurityControlId`, never by
 *   `GeneratorId`, which differs per standard. With consolidated control
 *   findings off, a resource has one finding per enabled standard; with it on,
 *   one. Either way each resource counts once, at its latest evaluation.
 * - Only ACTIVE records count. Security Hub archives a finding when its
 *   resource is deleted or its control disabled.
 * - PASSED passes and FAILED fails. NOT_AVAILABLE and WARNING mean Security
 *   Hub could not decide: such a resource is not examined, so it neither
 *   passes nor fails.
 * - A finding whose workflow status is SUPPRESSED still fails: suppressing it
 *   in Security Hub does not make the resource compliant. The finding says it
 *   was suppressed; ComplyTrain's own control exceptions are where a tolerated
 *   failure is recorded as evidence.
 * - No finding at all is NOT ASSESSED, never passed. The report says why: the
 *   control is disabled, unknown, or has nothing to check in the scope.
 *
 * Re-checking: Security Hub has no "evaluate now" API, but most controls are
 * AWS Config rules Security Hub created (`securityhub-…`), named in each
 * finding. The engine asks Config to evaluate those rules again
 * (StartConfigRulesEvaluation), which is possible only for rules in the
 * connector's own account; member accounts' rules are theirs. It then has the
 * runner read again after a bounded wait, and reports what Security Hub has
 * by then, with when it was evaluated.
 */

import {
    LimitExceededException, NoSuchConfigRuleException, ResourceInUseException,
    StartConfigRulesEvaluationCommand
} from '@aws-sdk/client-config-service';
import {
    BatchGetSecurityControlsCommand, paginateGetFindings,
    type AwsSecurityFinding, type AwsSecurityFindingFilters, type StringFilter
} from '@aws-sdk/client-securityhub';
import type {
    CheckEngine, CheckReading, CheckScope, FreshEvaluation, Logger, ResourceResult
} from '@complytrain/control-connector-core';
import type { AwsClients } from './aws-clients.ts';
import { describeScope, resolveScope, type AccountResolver, type EffectiveScope, type StackScope } from './scope.ts';

export const SECURITY_HUB_ENGINE = 'security-hub';

/** A Security Hub control id: a service prefix and a number, e.g. `S3.1`, `CloudTrail.2`, `EC2.182`. */
const CONTROL_ID = /^[A-Za-z][A-Za-z0-9]*\.\d{1,4}$/;

/** Security Hub accepts at most 20 values per filter field. */
const MAX_FILTER_VALUES = 20;
const PAGE_SIZE = 100;
/** StartConfigRulesEvaluation takes at most 25 rule names per call. */
const MAX_RULES_PER_EVALUATION = 25;
const DETAIL_MAX_CHARS = 500;

export interface SecurityHubEngineOptions {
    clients: AwsClients;
    /** The account the connector runs in: the Security Hub delegated administrator. */
    homeAccountId: string;
    stackScope: StackScope;
    resolver: AccountResolver;
    /** How long after requesting a fresh evaluation the result is read. */
    recheckWaitMs: number;
    logger: Logger;
    /**
     * Set when the connector is installed not to read Security Hub (it reads only AWS Assurance):
     * completes "This connector is installed not to read Security Hub: …". Its controls are then
     * reported as not assessed, and AWS is asked nothing.
     */
    notRead?: string;
}

interface Evaluated {
    resourceId: string;
    status: string;
    evaluatedAt: Date | null;
    finding: AwsSecurityFinding;
}

function chunks<T>(values: T[], size: number): T[][] {
    const out: T[][] = [];
    for (let i = 0; i < values.length; i += size) out.push(values.slice(i, i + size));
    return out;
}

function equals(values: string[]): StringFilter[] {
    return values.map(Value => ({ Comparison: 'EQUALS', Value }));
}

function parseTime(value: string | undefined): Date | null {
    if (!value) return null;
    const at = new Date(value);
    return Number.isNaN(at.getTime()) ? null : at;
}

function shorten(text: string): string {
    return text.length <= DETAIL_MAX_CHARS ? text : `${text.slice(0, DETAIL_MAX_CHARS - 1)}…`;
}

/**
 * The resource a control finding is about. An ARN names its resource
 * uniquely. A resource that is not an ARN (`AWS::::Account:111122223333`)
 * is the account itself, which regional controls (EC2.7, EBS default
 * encryption) evaluate once per region: each region is its own resource.
 */
export function resourceIdentity(finding: AwsSecurityFinding): string | null {
    const id = finding.Resources?.[0]?.Id?.trim();
    if (!id) return null;
    if (id.startsWith('arn:')) return id;
    return finding.Region ? `${id} (${finding.Region})` : id;
}

/** When Security Hub last evaluated the finding's resource. */
export function evaluatedAt(finding: AwsSecurityFinding): Date | null {
    return parseTime(finding.LastObservedAt) ?? parseTime(finding.UpdatedAt);
}

function failureDetail(finding: AwsSecurityFinding): string {
    const reasons = (finding.Compliance?.StatusReasons ?? [])
        .map(r => r.Description ?? r.ReasonCode)
        .filter((r): r is string => typeof r === 'string' && r.length > 0);
    const parts = [reasons.length > 0 ? reasons.join(' ') : (finding.Title ?? 'Failed')];
    if (finding.Workflow?.Status === 'SUPPRESSED') parts.push('The finding is suppressed in Security Hub.');
    return shorten(parts.join(' '));
}

/** The Config rules behind a finding, from its `RelatedAWSResources:N/…` product fields. */
export function configRulesOf(finding: AwsSecurityFinding): string[] {
    const fields = finding.ProductFields ?? {};
    const rules: string[] = [];
    for (const [key, value] of Object.entries(fields)) {
        const match = /^RelatedAWSResources:(\d+)\/type$/.exec(key);
        if (!match || value !== 'AWS::Config::ConfigRule') continue;
        const name = fields[`RelatedAWSResources:${match[1]}/name`];
        if (name) rules.push(name);
    }
    return rules;
}

export class SecurityHubEngine implements CheckEngine {
    readonly name = SECURITY_HUB_ENGINE;
    private readonly options: SecurityHubEngineOptions;

    constructor(options: SecurityHubEngineOptions) {
        this.options = options;
    }

    supports(checkId: string): boolean {
        return CONTROL_ID.test(checkId);
    }

    async read(checkId: string, scope: CheckScope, _notBefore: Date | null): Promise<CheckReading> {
        if (this.options.notRead !== undefined) {
            return { results: [], sourceEvaluatedAt: null, notAssessedReason: `This connector is installed not to read Security Hub: ${this.options.notRead}.` };
        }
        // Security Hub keeps only each finding's current state, so there is
        // nothing older or newer to choose between: what it has now is read,
        // and `sourceEvaluatedAt` says how fresh that is.
        const resolved = await resolveScope(this.options.stackScope, scope.dimensions, this.options.resolver);
        if (!resolved.inScope) return { results: [], sourceEvaluatedAt: null, notAssessedReason: resolved.reason };

        const latest = new Map<string, Evaluated>();
        for (const finding of await this.findings(checkId, resolved.scope)) {
            const resourceId = resourceIdentity(finding);
            if (resourceId === null) {
                this.options.logger.warn('Skipped a Security Hub finding without a resource', { checkId, findingId: finding.Id });
                continue;
            }
            const candidate: Evaluated = { resourceId, status: finding.Compliance?.Status ?? 'NOT_AVAILABLE', evaluatedAt: evaluatedAt(finding), finding };
            const current = latest.get(resourceId);
            if (!current || isNewer(candidate, current)) latest.set(resourceId, candidate);
        }

        const results: ResourceResult[] = [];
        const undetermined = new Map<string, number>();
        let oldest: Date | null = null;
        for (const evaluated of latest.values()) {
            if (evaluated.status !== 'PASSED' && evaluated.status !== 'FAILED') {
                const reasons = evaluated.finding.Compliance?.StatusReasons?.map(r => r.ReasonCode).filter(Boolean) ?? [];
                const key = reasons.length > 0 ? `${evaluated.status} (${reasons.join(', ')})` : evaluated.status;
                undetermined.set(key, (undetermined.get(key) ?? 0) + 1);
                continue;
            }
            results.push(evaluated.status === 'PASSED'
                ? { resourceId: evaluated.resourceId, passed: true }
                : { resourceId: evaluated.resourceId, passed: false, detail: failureDetail(evaluated.finding) });
            if (evaluated.evaluatedAt && (oldest === null || evaluated.evaluatedAt < oldest)) oldest = evaluated.evaluatedAt;
        }
        results.sort((a, b) => a.resourceId.localeCompare(b.resourceId));

        if (results.length > 0) return { results, sourceEvaluatedAt: oldest };
        return { results, sourceEvaluatedAt: null, notAssessedReason: await this.whyNothing(checkId, resolved.scope, undetermined) };
    }

    async requestFresh(checkIds: string[], scope: CheckScope): Promise<FreshEvaluation> {
        if (this.options.notRead !== undefined) return { mode: 'unavailable' };
        const log = this.options.logger;
        const resolved = await resolveScope(this.options.stackScope, scope.dimensions, this.options.resolver);
        if (!resolved.inScope) return { mode: 'unavailable' };

        // Only this account's rules can be started from here.
        const home = this.options.homeAccountId;
        const accounts = resolved.scope.accounts;
        if (accounts === null || accounts.some(a => a !== home)) {
            log.info('AWS Config rules in other accounts cannot be re-evaluated from this account; their results are Security Hub\'s latest', {
                checkIds, scope: describeScope(resolved.scope)
            });
        }
        const rulesByRegion = new Map<string, Set<string>>();
        if (accounts === null || accounts.includes(home)) {
            const own: EffectiveScope = { accounts: [home], regions: resolved.scope.regions };
            for (const checkId of checkIds) {
                for (const finding of await this.findings(checkId, own)) {
                    if (!finding.Region) continue;
                    const rules = rulesByRegion.get(finding.Region) ?? new Set<string>();
                    for (const rule of configRulesOf(finding)) rules.add(rule);
                    rulesByRegion.set(finding.Region, rules);
                }
            }
        }

        let requested = 0;
        const notPossible: Array<{ region: string; rules: string[]; reason: string }> = [];
        for (const [region, rules] of rulesByRegion) {
            for (const batch of chunks([...rules].sort(), MAX_RULES_PER_EVALUATION)) {
                if (batch.length === 0) continue;
                try {
                    await this.options.clients.config(region).send(new StartConfigRulesEvaluationCommand({ ConfigRuleNames: batch }));
                    requested += batch.length;
                } catch (error) {
                    // An evaluation of these rules is already running: a fresh result is coming either way.
                    if (error instanceof LimitExceededException || error instanceof ResourceInUseException) {
                        requested += batch.length;
                        continue;
                    }
                    const reason = error instanceof NoSuchConfigRuleException
                        ? 'the rule does not exist in this account and region'
                        : `${(error as Error).name}: ${(error as Error).message}`;
                    notPossible.push({ region, rules: batch, reason });
                }
            }
        }

        if (notPossible.length > 0) {
            log.warn('AWS Config could not be asked to re-evaluate some rules', { checkIds, notPossible });
        }
        if (requested === 0) {
            log.info('Fresh evaluation not possible; the re-check reports Security Hub\'s latest result', {
                checkIds, reason: rulesByRegion.size === 0 ? 'no AWS Config rule of this account is behind these controls in scope' : 'every request was refused'
            });
            return { mode: 'unavailable' };
        }
        const readAfter = new Date(Date.now() + this.options.recheckWaitMs);
        log.info('Fresh evaluation requested from AWS Config', { checkIds, rules: requested, readAfter: readAfter.toISOString() });
        return { mode: 'after', readAfter };
    }

    /**
     * Every ACTIVE finding of the control in scope, across Security Hub's
     * pages. Accounts and regions are filtered by Security Hub (in groups of
     * at most 20 values, its limit) and checked again here, so a finding
     * outside the scope is never counted.
     */
    private async findings(checkId: string, scope: EffectiveScope): Promise<AwsSecurityFinding[]> {
        const accountGroups = scope.accounts === null ? [null] : chunks(scope.accounts, MAX_FILTER_VALUES);
        const regionGroups = scope.regions === null ? [null] : chunks(scope.regions, MAX_FILTER_VALUES);
        const accounts = scope.accounts === null ? null : new Set(scope.accounts);
        const regions = scope.regions === null ? null : new Set(scope.regions);

        const found: AwsSecurityFinding[] = [];
        const seen = new Set<string>();
        for (const accountGroup of accountGroups) {
            for (const regionGroup of regionGroups) {
                const filters: AwsSecurityFindingFilters = {
                    ComplianceSecurityControlId: equals([checkId]),
                    RecordState: equals(['ACTIVE']),
                    ...(accountGroup ? { AwsAccountId: equals(accountGroup) } : {}),
                    ...(regionGroup ? { Region: equals(regionGroup) } : {})
                };
                const pages = paginateGetFindings({ client: this.options.clients.securityHub, pageSize: PAGE_SIZE }, { Filters: filters, MaxResults: PAGE_SIZE });
                for await (const page of pages) {
                    for (const finding of page.Findings ?? []) {
                        if (finding.Compliance?.SecurityControlId !== checkId) continue;
                        if (finding.RecordState !== 'ACTIVE') continue;
                        if (accounts !== null && (!finding.AwsAccountId || !accounts.has(finding.AwsAccountId))) continue;
                        if (regions !== null && (!finding.Region || !regions.has(finding.Region))) continue;
                        const key = finding.Id ?? '';
                        if (key && seen.has(key)) continue;
                        seen.add(key);
                        found.push(finding);
                    }
                }
            }
        }
        return found;
    }

    /** Why a control had nothing to examine, as precisely as Security Hub says. */
    private async whyNothing(checkId: string, scope: EffectiveScope, undetermined: Map<string, number>): Promise<string> {
        const where = describeScope(scope);
        if (undetermined.size > 0) {
            const counts = [...undetermined].map(([status, n]) => `${n} as ${status}`).join(', ');
            return `Security Hub could not determine compliance with control ${checkId} for any resource in ${where}: it reports ${counts}.`;
        }
        try {
            const answer = await this.options.clients.securityHub.send(new BatchGetSecurityControlsCommand({ SecurityControlIds: [checkId] }));
            const unprocessed = answer.UnprocessedIds?.find(u => u.SecurityControlId === checkId);
            if (unprocessed) {
                // NOT_FOUND is the deprecated name of RESOURCE_NOT_FOUND; older answers may still carry it.
                return unprocessed.ErrorCode === 'RESOURCE_NOT_FOUND' || unprocessed.ErrorCode === 'NOT_FOUND'
                    ? `Security Hub has no control ${checkId}.`
                    : `Security Hub has no current findings for control ${checkId} in ${where}, and could not describe the control (${unprocessed.ErrorCode ?? 'unknown error'}).`;
            }
            const control = answer.SecurityControls?.find(c => c.SecurityControlId === checkId);
            if (control?.SecurityControlStatus === 'DISABLED') {
                return `Control ${checkId} is disabled in Security Hub, so it has no findings in ${where}.`;
            }
        } catch (error) {
            this.options.logger.warn('Could not describe the Security Hub control', { checkId, error: (error as Error).message });
        }
        return `Security Hub has no current findings for control ${checkId} in ${where}: nothing it checks exists there, `
            + 'the service is not used there, or the control has not been evaluated there yet.';
    }
}

/** The later evaluation wins; at the same instant, a failure wins over a pass. */
function isNewer(candidate: Evaluated, current: Evaluated): boolean {
    const a = candidate.evaluatedAt?.getTime() ?? -Infinity;
    const b = current.evaluatedAt?.getTime() ?? -Infinity;
    if (a !== b) return a > b;
    return candidate.status === 'FAILED' && current.status !== 'FAILED';
}
