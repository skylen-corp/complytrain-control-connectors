/**
 * Compares the CloudFormation template with the Terraform module and lists
 * every way they differ, for the drift test.
 *
 * Both installs are read into what their values mean: a CloudFormation
 * `!Ref ConnectorSecret` and a Terraform `aws_secretsmanager_secret.connector.arn`
 * both become `<ConnectorSecret.arn>`, `${AWS::Region}` and
 * `data.aws_region.current.region` both become `<region>`, a condition on
 * IsPoll and one on `var.trigger_mode == "poll"` become the same choice. Then
 * every resource of the template must have its counterpart in the module, with
 * the same properties, the same condition and the same IAM policy statements,
 * and the module may hold nothing the template does not explain. A property
 * either install gains is a difference until this file says how the other
 * install matches it.
 */

import { CfnTag, parseCfnYaml, type CfnValue } from './cfn-yaml.ts';
import { parseHcl, type Block, type Body, type Expr } from './hcl.ts';

/** A value reduced to what it means. Symbols are written `<...>`. */
export type Canon = string | number | boolean | null | Canon[] | { [key: string]: Canon };

type CfnMap = { [key: string]: CfnValue };

/** The template's parameters and the module's variables. */
export const PARAMETERS: Record<string, string> = {
    ApiUrl: 'api_url',
    ProducerCode: 'producer_code',
    EnrollmentToken: 'enrollment_token',
    TriggerMode: 'trigger_mode',
    OrganizationalUnitIds: 'organizational_unit_ids',
    AccountIds: 'account_ids',
    Regions: 'regions',
    SecurityHub: 'security_hub',
    AssuranceEnvironmentArn: 'assurance_environment_arn',
    AssuranceProject: 'assurance_project',
    RecheckWaitSeconds: 'recheck_wait_seconds',
    LogRetentionInDays: 'log_retention_in_days'
};

const RESOURCE_TYPES: Record<string, string> = {
    'AWS::SecretsManager::Secret': 'aws_secretsmanager_secret',
    'AWS::DynamoDB::Table': 'aws_dynamodb_table',
    'AWS::Scheduler::ScheduleGroup': 'aws_scheduler_schedule_group',
    'AWS::Scheduler::Schedule': 'aws_scheduler_schedule',
    'AWS::Logs::LogGroup': 'aws_cloudwatch_log_group',
    'AWS::IAM::Role': 'aws_iam_role',
    'AWS::Lambda::Function': 'aws_lambda_function',
    'AWS::Lambda::Url': 'aws_lambda_function_url',
    'AWS::Lambda::Permission': 'aws_lambda_permission',
    'Custom::ComplyTrainEnrollment': 'aws_lambda_invocation'
};

/** What `!Ref` of a resource gives, by type. */
const CFN_REF: Record<string, string> = {
    'AWS::SecretsManager::Secret': 'arn',
    'AWS::DynamoDB::Table': 'name',
    'AWS::Scheduler::ScheduleGroup': 'name',
    'AWS::Logs::LogGroup': 'name',
    'AWS::IAM::Role': 'name',
    'AWS::Lambda::Function': 'name'
};

/** What a Terraform attribute holds, by resource type. */
const TF_ATTRIBUTES: Record<string, Record<string, string>> = {
    aws_secretsmanager_secret: { arn: 'arn', id: 'arn' },
    aws_dynamodb_table: { arn: 'arn', name: 'name', id: 'name' },
    aws_scheduler_schedule_group: { arn: 'arn', name: 'name', id: 'name' },
    // Without CloudFormation's ":*" suffix; see logGroupArn.
    aws_cloudwatch_log_group: { arn: 'arn', name: 'name', id: 'name' },
    aws_iam_role: { arn: 'arn', name: 'name', id: 'name' },
    aws_lambda_function: { arn: 'arn', function_name: 'name' },
    aws_lambda_function_url: { function_url: 'url' },
    aws_lambda_invocation: { result: 'result' }
};

/** The module's stand-ins for CloudFormation's pseudo parameters. */
const DATA_SYMBOLS: Record<string, string> = {
    'aws_partition.current.partition': '<partition>',
    'aws_region.current.region': '<region>',
    'aws_caller_identity.current.account_id': '<account>'
};

/** Resources only the module has, and why. */
const MODULE_ONLY: Record<string, string> = {
    'random_uuid.install': 'plays the stack id\'s part: unique to the install, it names the resources',
    'aws_secretsmanager_secret_version.enrollment_token': 'is the secret\'s SecretString, a separate resource in Terraform',
    'terraform_data.enrollment': 'holds the Enrollment custom resource\'s properties, whose change re-runs the enrollment'
};

/** Outputs only the template has, and why. */
const TEMPLATE_ONLY_OUTPUTS: Record<string, string> = {
    ProducerCode: 'the install contract names only the fingerprint and the log group as the module\'s outputs',
    TriggerMode: 'the install contract names only the fingerprint and the log group as the module\'s outputs',
    TriggerUrl: 'the install contract names only the fingerprint and the log group as the module\'s outputs'
};

const OUTPUTS: Record<string, string> = { SecretFingerprint: 'secret_fingerprint', WorkerLogGroup: 'worker_log_group' };

/** Terraform arguments that are about Terraform itself, not the resource. */
const META_ARGUMENTS = new Set(['count', 'depends_on', 'lifecycle', 'provider']);

interface ResourcePair {
    cfn: string;
    tf: string;
    /** Template property path and module argument path whose values must mean the same. */
    same: Array<[string, string]>;
    /** Module arguments the template has no counterpart for, and why. */
    moduleOnly?: Record<string, string>;
    /** Compared by a check of its own, which also reports the paths it covered. */
    custom?: (context: Context, pair: ResourcePair) => Covered;
}

interface Covered {
    cfn: string[];
    tf: string[];
}

const FUNCTION_PROPERTIES: Array<[string, string]> = [
    ['Description', 'description'], ['Runtime', 'runtime'], ['Architectures', 'architectures'], ['Handler', 'handler'],
    ['MemorySize', 'memory_size'], ['Timeout', 'timeout'], ['Role', 'role'], ['Code.S3Bucket', 's3_bucket'], ['Code.S3Key', 's3_key'],
    ['LoggingConfig.LogGroup', 'logging_config.log_group'], ['LoggingConfig.LogFormat', 'logging_config.log_format']
];

const NAMED_BY_TERRAFORM = 'Terraform needs a name where CloudFormation generates one; the install id keeps it unique';

const PAIRS: ResourcePair[] = [
    {
        cfn: 'ConnectorSecret', tf: 'aws_secretsmanager_secret.connector',
        same: [['Description', 'description']],
        moduleOnly: { name: NAMED_BY_TERRAFORM },
        custom: secretValue
    },
    {
        cfn: 'StateTable', tf: 'aws_dynamodb_table.state',
        same: [
            ['BillingMode', 'billing_mode'],
            ['TimeToLiveSpecification.AttributeName', 'ttl.attribute_name'], ['TimeToLiveSpecification.Enabled', 'ttl.enabled'],
            ['SSESpecification.SSEEnabled', 'server_side_encryption.enabled']
        ],
        moduleOnly: { name: NAMED_BY_TERRAFORM },
        custom: tableKeys
    },
    { cfn: 'ScheduleGroup', tf: 'aws_scheduler_schedule_group.connector', same: [], moduleOnly: { name: NAMED_BY_TERRAFORM } },
    { cfn: 'WorkerLogGroup', tf: 'aws_cloudwatch_log_group.worker', same: [['RetentionInDays', 'retention_in_days']], moduleOnly: { name: NAMED_BY_TERRAFORM } },
    { cfn: 'ReceiverLogGroup', tf: 'aws_cloudwatch_log_group.receiver', same: [['RetentionInDays', 'retention_in_days']], moduleOnly: { name: NAMED_BY_TERRAFORM } },
    { cfn: 'WorkerRole', tf: 'aws_iam_role.worker', same: [['Description', 'description']], moduleOnly: { name: NAMED_BY_TERRAFORM }, custom: rolePolicies },
    { cfn: 'SchedulerRole', tf: 'aws_iam_role.scheduler', same: [['Description', 'description']], moduleOnly: { name: NAMED_BY_TERRAFORM }, custom: rolePolicies },
    { cfn: 'ReceiverRole', tf: 'aws_iam_role.receiver', same: [['Description', 'description']], moduleOnly: { name: NAMED_BY_TERRAFORM }, custom: rolePolicies },
    {
        cfn: 'WorkerFunction', tf: 'aws_lambda_function.worker',
        same: [['FunctionName', 'function_name'], ...FUNCTION_PROPERTIES],
        custom: functionEnvironment
    },
    {
        cfn: 'ReceiverFunction', tf: 'aws_lambda_function.receiver',
        same: [...FUNCTION_PROPERTIES],
        moduleOnly: { function_name: NAMED_BY_TERRAFORM },
        custom: functionEnvironment
    },
    { cfn: 'Enrollment', tf: 'aws_lambda_invocation.enrollment', same: [], custom: enrollment },
    {
        cfn: 'TickSchedule', tf: 'aws_scheduler_schedule.tick',
        same: [
            ['GroupName', 'group_name'], ['Description', 'description'], ['ScheduleExpression', 'schedule_expression'],
            ['FlexibleTimeWindow.Mode', 'flexible_time_window.mode'], ['State', 'state'],
            ['Target.Arn', 'target.arn'], ['Target.RoleArn', 'target.role_arn'], ['Target.Input', 'target.input'],
            ['Target.RetryPolicy.MaximumRetryAttempts', 'target.retry_policy.maximum_retry_attempts'],
            ['Target.RetryPolicy.MaximumEventAgeInSeconds', 'target.retry_policy.maximum_event_age_in_seconds']
        ],
        moduleOnly: { name: 'Terraform needs a name where CloudFormation generates one; it is unique within the install\'s own schedule group' },
        custom: tickInput
    },
    { cfn: 'ReceiverUrl', tf: 'aws_lambda_function_url.receiver', same: [['AuthType', 'authorization_type'], ['TargetFunctionArn', 'function_name']] },
    {
        cfn: 'ReceiverUrlPermission', tf: 'aws_lambda_permission.receiver_url',
        same: [['Action', 'action'], ['FunctionName', 'function_name'], ['FunctionUrlAuthType', 'function_url_auth_type'], ['Principal', 'principal']]
    },
    {
        cfn: 'ReceiverUrlInvokePermission', tf: 'aws_lambda_permission.receiver_url_invoke',
        same: [['Action', 'action'], ['FunctionName', 'function_name'], ['InvokedViaFunctionUrl', 'invoked_via_function_url'], ['Principal', 'principal']]
    }
];

export interface DriftHooks {
    /** Whether the worker recognises the module's enrollment invocation input. */
    isEnrollInvocation(event: unknown): boolean;
    /** The worker action a schedule's input asks for (throws on an unknown one). */
    workerAction(event: unknown): string;
    /** The Lambda entry points the bundle exports. */
    entryPoints: Record<string, unknown>;
}

interface Template {
    parameters: Record<string, CfnMap>;
    conditions: CfnMap;
    mappings: CfnMap;
    resources: Record<string, CfnMap>;
    outputs: Record<string, CfnMap>;
}

interface Module {
    resources: Map<string, Block>;
    data: Map<string, Block>;
    locals: Map<string, Expr>;
    variables: Map<string, Block>;
    outputs: Map<string, Block>;
}

class Context {
    readonly template: Template;
    readonly module: Module;
    readonly hooks: DriftHooks;
    readonly differences: string[] = [];
    private readonly tfToCfn = new Map(PAIRS.map(p => [p.tf, p.cfn]));
    private readonly evaluatingLocals = new Set<string>();

    constructor(template: Template, module: Module, hooks: DriftHooks) {
        this.template = template;
        this.module = module;
        this.hooks = hooks;
    }

    differ(message: string): void {
        this.differences.push(message);
    }

    // ------------------------------------------------------------ the template's values

    cfn(value: CfnValue, subVariables: Record<string, Canon> = {}): Canon {
        if (value instanceof CfnTag) return this.intrinsic(value, subVariables);
        if (Array.isArray(value)) return value.map(v => this.cfn(v, subVariables));
        if (value !== null && typeof value === 'object') {
            return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, this.cfn(v, subVariables)]));
        }
        return value;
    }

    private intrinsic(tag: CfnTag, subVariables: Record<string, Canon>): Canon {
        const args = tag.value;
        switch (tag.tag) {
            case 'Ref': return this.cfnRef(expectString(args, '!Ref'));
            case 'GetAtt': {
                const [name, attribute] = Array.isArray(args) ? args.map(a => expectString(a, '!GetAtt')) : expectString(args, '!GetAtt').split(/\.(.*)/s);
                return this.cfnGetAtt(name as string, attribute as string);
            }
            case 'Sub': {
                const [text, variables] = Array.isArray(args) ? [args[0], args[1]] : [args, {}];
                const vars = { ...subVariables, ...(this.cfn(variables ?? {}) as Record<string, Canon>) };
                return expectString(text ?? null, '!Sub').replace(/\$\{([^}]+)\}/g, (_, name: string) => {
                    if (name.startsWith('!')) return `\${${name.slice(1)}}`;
                    const resolved = name in vars ? vars[name] : name.includes('.') ? this.cfnGetAtt(...(name.split(/\.(.*)/s) as [string, string])) : this.cfnRef(name);
                    if (typeof resolved !== 'string' && typeof resolved !== 'number') throw new Error(`!Sub cannot place ${JSON.stringify(resolved)} in a string`);
                    return String(resolved);
                });
            }
            case 'Select': {
                const [index, list] = expectArray(args, '!Select');
                const items = this.cfn(list ?? null, subVariables);
                // A stack id is arn:<partition>:cloudformation:<region>:<account>:stack/<name>/<uuid>: part 2 after "/" is the uuid.
                if (index === 2 && isSplit(items, '/', '<stack-id>')) return '<install-id>';
                if (Array.isArray(items) && typeof index === 'number' && index < items.length) return items[index] as Canon;
                throw new Error(`!Select ${JSON.stringify(index)} of ${JSON.stringify(items)} is not evaluated`);
            }
            case 'Split': {
                const [delimiter, source] = expectArray(args, '!Split');
                const text = this.cfn(source ?? null, subVariables);
                if (typeof text === 'string' && !text.includes('<')) return text.split(expectString(delimiter ?? null, '!Split'));
                return { split: [expectString(delimiter ?? null, '!Split'), text] };
            }
            case 'Join': {
                const [delimiter, list] = expectArray(args, '!Join');
                const items = this.cfn(list ?? null, subVariables);
                if (Array.isArray(items) && items.every(i => typeof i === 'string')) return items.join(expectString(delimiter ?? null, '!Join'));
                return { join: [expectString(delimiter ?? null, '!Join'), items] };
            }
            case 'If': {
                const [condition, then, otherwise] = expectArray(args, '!If');
                return choice(this.cfnCondition(expectString(condition ?? null, '!If')), this.cfn(then ?? null, subVariables), this.cfn(otherwise ?? null, subVariables));
            }
            case 'FindInMap': {
                const [map, first, second] = expectArray(args, '!FindInMap').map(a => expectString(a, '!FindInMap'));
                const value = ((this.template.mappings[map as string] as CfnMap | undefined)?.[first as string] as CfnMap | undefined)?.[second as string];
                if (value === undefined) throw new Error(`!FindInMap ${map}.${first}.${second} is not in the template`);
                return this.cfn(value, subVariables);
            }
            default: throw new Error(`The drift test does not evaluate !${tag.tag}`);
        }
    }

    cfnRef(name: string): string {
        const pseudo: Record<string, string> = { 'AWS::Partition': '<partition>', 'AWS::Region': '<region>', 'AWS::AccountId': '<account>', 'AWS::StackId': '<stack-id>' };
        if (name in pseudo) return pseudo[name] as string;
        if (name in this.template.parameters) return `<param:${name}>`;
        const resource = this.template.resources[name];
        if (!resource) throw new Error(`!Ref ${name} names nothing in the template`);
        const meaning = CFN_REF[String(resource['Type'])];
        if (!meaning) throw new Error(`The drift test does not know what !Ref of a ${String(resource['Type'])} gives`);
        return `<${name}.${meaning}>`;
    }

    private cfnGetAtt(name: string, attribute: string): string {
        const type = String(this.template.resources[name]?.['Type'] ?? '');
        if (type === '') throw new Error(`!GetAtt ${name}.${attribute} names nothing in the template`);
        if (type.startsWith('Custom::')) return `<${name}.${attribute}>`;
        if (attribute === 'Arn') return type === 'AWS::Logs::LogGroup' ? logGroupArn(name) : `<${name}.arn>`;
        if (type === 'AWS::Lambda::Url' && attribute === 'FunctionUrl') return `<${name}.url>`;
        throw new Error(`The drift test does not know !GetAtt ${type}.${attribute}`);
    }

    cfnCondition(name: string): string {
        const definition = this.template.conditions[name];
        if (!(definition instanceof CfnTag) || definition.tag !== 'Equals') throw new Error(`The condition ${name} is not an !Equals the drift test reads`);
        const [left, right] = expectArray(definition.value, '!Equals').map(v => this.cfn(v));
        return triggerModeIs(left ?? null, right ?? null);
    }

    // ------------------------------------------------------------ the module's values

    tf(expr: Expr): Canon {
        switch (expr.kind) {
            case 'literal': return expr.value;
            case 'template': return expr.parts.map(part => {
                if (typeof part === 'string') return part;
                const value = this.tf(part);
                if (typeof value !== 'string' && typeof value !== 'number') throw new Error(`A template cannot place ${JSON.stringify(value)} in a string`);
                return String(value);
            }).join('');
            case 'tuple': return expr.items.map(i => this.tf(i));
            case 'object': return Object.fromEntries(expr.items.map(({ key, value }) => [String(this.tf(key)), this.tf(value)]));
            case 'conditional': {
                const condition = this.tf(expr.condition);
                if (typeof condition !== 'string') throw new Error(`A condition the drift test cannot read: ${JSON.stringify(condition)}`);
                return choice(condition, this.tf(expr.then), this.tf(expr.else));
            }
            case 'binary': {
                if (expr.op !== '==') throw new Error(`The drift test does not evaluate "${expr.op}"`);
                return triggerModeIs(this.tf(expr.left), this.tf(expr.right));
            }
            case 'call': return this.tfCall(expr.name, expr.args);
            case 'variable': case 'attr': case 'index': return this.tfReference(expr);
            default: throw new Error(`The drift test does not evaluate a ${expr.kind} expression here`);
        }
    }

    private tfCall(name: string, args: Expr[]): Canon {
        if (name === 'jsonencode' && args.length === 1) return stable(this.tf(args[0] as Expr));
        if (name === 'tostring' && args.length === 1) return this.tf(args[0] as Expr);
        if (name === 'jsondecode' && args.length === 1) return { jsondecode: this.tf(args[0] as Expr) };
        if (name === 'join' && args.length === 2) {
            const delimiter = this.tf(args[0] as Expr);
            const items = this.tf(args[1] as Expr);
            if (Array.isArray(items) && items.every(i => typeof i === 'string')) return items.join(String(delimiter));
            return { join: [delimiter, items] };
        }
        throw new Error(`The drift test does not evaluate ${name}()`);
    }

    private tfReference(expr: Expr): Canon {
        const path = traversal(expr);
        if (path === null) {
            // An attribute of a computed value: the enrollment's answer.
            if (expr.kind === 'attr') {
                const object = this.tf(expr.object);
                const decoded = (object as { jsondecode?: Canon } | null)?.jsondecode;
                const match = typeof decoded === 'string' ? /^<(\w+)\.result>$/.exec(decoded) : null;
                if (match) return `<${match[1]}.${expr.name.charAt(0).toUpperCase()}${expr.name.slice(1)}>`;
            }
            throw new Error('The drift test cannot read this reference');
        }
        const [root, ...steps] = path;
        if (root === 'var') {
            const name = steps[0];
            const parameter = Object.entries(PARAMETERS).find(([, v]) => v === name)?.[0];
            if (!parameter || steps.length !== 1) throw new Error(`var.${steps.join('.')} is not one of the template's parameters`);
            return `<param:${parameter}>`;
        }
        if (root === 'local') {
            const name = steps[0] as string;
            const definition = this.module.locals.get(name);
            if (!definition || steps.length !== 1) throw new Error(`local.${steps.join('.')} is not defined`);
            if (this.evaluatingLocals.has(name)) throw new Error(`local.${name} refers to itself`);
            this.evaluatingLocals.add(name);
            try {
                return this.tf(definition);
            } finally {
                this.evaluatingLocals.delete(name);
            }
        }
        if (root === 'data') {
            const symbol = DATA_SYMBOLS[steps.join('.')];
            if (!symbol) throw new Error(`data.${steps.join('.')} is not a pseudo parameter the drift test knows`);
            return symbol;
        }
        const [name, ...rest] = steps;
        const address = `${root}.${name}`;
        const resource = this.module.resources.get(address);
        if (!resource) throw new Error(`${address} is not a resource of the module`);
        let attribute = rest;
        if (rest[0] === '[0]') {
            if (!resource.body.attributes.has('count')) throw new Error(`${address}[0] indexes a resource without count`);
            attribute = rest.slice(1);
        }
        if (attribute.length !== 1) throw new Error(`${address}.${rest.join('.')} is not read by the drift test`);
        if (address === 'random_uuid.install' && attribute[0] === 'result') return '<install-id>';
        const logical = this.tfToCfn.get(address);
        const meaning = TF_ATTRIBUTES[root as string]?.[attribute[0] as string];
        if (!logical || !meaning) throw new Error(`The drift test does not know what ${address}.${attribute[0]} is`);
        return `<${logical}.${meaning}>`;
    }

    /** The module's argument at a path: attributes, then nested blocks, then keys of an object value. */
    tfPath(body: Body, path: string): Canon | undefined {
        const [first, ...rest] = path.split('.');
        const attribute = body.attributes.get(first as string);
        if (attribute !== undefined) {
            let value: Canon = this.tf(attribute);
            for (const key of rest) {
                if (value === null || typeof value !== 'object' || Array.isArray(value) || !(key in value)) return undefined;
                value = (value as Record<string, Canon>)[key] as Canon;
            }
            return value;
        }
        const blocks = body.blocks.filter(b => b.type === first);
        if (blocks.length === 1 && rest.length > 0) return this.tfPath((blocks[0] as Block).body, rest.join('.'));
        return undefined;
    }

    tfReferencesParameters(expr: Expr, found = new Set<string>()): Set<string> {
        const path = traversal(expr);
        if (path?.[0] === 'var') {
            const parameter = Object.entries(PARAMETERS).find(([, v]) => v === path[1])?.[0];
            if (parameter) found.add(parameter);
            return found;
        }
        if (path?.[0] === 'local') {
            const definition = this.module.locals.get(path[1] as string);
            if (definition) this.tfReferencesParameters(definition, found);
            return found;
        }
        for (const child of children(expr)) this.tfReferencesParameters(child, found);
        return found;
    }
}

// ---------------------------------------------------------------- the comparison

export function installDrift(templateSource: string, moduleFiles: Record<string, string>, hooks: DriftHooks): string[] {
    const context = new Context(readTemplate(templateSource), readModule(moduleFiles), hooks);
    compareResources(context);
    compareParameters(context);
    compareOutputs(context);
    return context.differences;
}

function readTemplate(source: string): Template {
    const parsed = parseCfnYaml(source) as CfnMap;
    return {
        parameters: (parsed['Parameters'] ?? {}) as Record<string, CfnMap>,
        conditions: (parsed['Conditions'] ?? {}) as CfnMap,
        mappings: (parsed['Mappings'] ?? {}) as CfnMap,
        resources: (parsed['Resources'] ?? {}) as Record<string, CfnMap>,
        outputs: (parsed['Outputs'] ?? {}) as Record<string, CfnMap>
    };
}

function readModule(files: Record<string, string>): Module {
    const module: Module = { resources: new Map(), data: new Map(), locals: new Map(), variables: new Map(), outputs: new Map() };
    for (const [file, source] of Object.entries(files)) {
        for (const block of parseHcl(source, file).blocks) {
            const key = block.labels.join('.');
            const target = block.type === 'resource' ? module.resources : block.type === 'data' ? module.data
                : block.type === 'variable' ? module.variables : block.type === 'output' ? module.outputs : null;
            if (target !== null) {
                if (target.has(key)) throw new Error(`${file}: ${block.type} ${key} is declared twice`);
                target.set(key, block);
            } else if (block.type === 'locals') {
                for (const [name, expr] of block.body.attributes) {
                    if (module.locals.has(name)) throw new Error(`${file}: local.${name} is declared twice`);
                    module.locals.set(name, expr);
                }
            } else if (block.type !== 'terraform') {
                throw new Error(`${file}: the drift test does not know the ${block.type} block`);
            }
        }
    }
    return module;
}

function compareResources(context: Context): void {
    const { template, module } = context;
    const paired = new Set<string>();
    for (const [logical, resource] of Object.entries(template.resources)) {
        const pair = PAIRS.find(p => p.cfn === logical);
        if (!pair) {
            context.differ(`The template's resource ${logical} (${String(resource['Type'])}) has no counterpart in the module`);
            continue;
        }
        paired.add(pair.tf);
        const block = module.resources.get(pair.tf);
        if (!block) {
            context.differ(`The module has no ${pair.tf}, the template's ${logical}`);
            continue;
        }
        const expectedType = RESOURCE_TYPES[String(resource['Type'])];
        if (pair.tf.split('.')[0] !== expectedType) context.differ(`${pair.tf} is not a ${expectedType}, as the template's ${logical} (${String(resource['Type'])}) needs`);
        try {
            compareResource(context, pair, resource, block);
        } catch (error) {
            context.differ(`${logical} / ${pair.tf}: ${(error as Error).message}`);
        }
    }
    for (const [address, block] of module.resources) {
        if (paired.has(address) || address in MODULE_ONLY) continue;
        if (address.startsWith('aws_iam_role_policy.')) continue;
        context.differ(`The module's ${address} has no counterpart in the template (line ${block.line})`);
    }
    for (const address of module.data.keys()) {
        if (!Object.keys(DATA_SYMBOLS).some(s => s.startsWith(`${address}.`))) context.differ(`The module reads data.${address}, which the template has no counterpart for`);
    }
    for (const address of Object.keys(MODULE_ONLY)) {
        if (!module.resources.has(address)) context.differ(`The module no longer has ${address}; remove it from the drift test's MODULE_ONLY`);
    }
}

function compareResource(context: Context, pair: ResourcePair, resource: CfnMap, block: Block): void {
    const properties = (resource['Properties'] ?? {}) as CfnMap;
    const label = `${pair.cfn} / ${pair.tf}`;

    // Created under the same condition.
    const condition = resource['Condition'];
    const count = block.body.attributes.get('count');
    if (condition === undefined) {
        if (count !== undefined) context.differ(`${label}: the module creates it conditionally, the template always`);
    } else {
        const expected = choice(context.cfnCondition(expectString(condition, 'Condition')), 1, 0);
        const actual = count === undefined ? 1 : context.tf(count);
        if (!same(expected, actual)) context.differ(`${label}: created when ${show(expected)} in the template, ${show(actual)} in the module`);
    }

    // Deleted on uninstall in both.
    for (const policy of ['DeletionPolicy', 'UpdateReplacePolicy']) {
        if (resource[policy] !== undefined && resource[policy] !== 'Delete') context.differ(`${label}: the template keeps it (${policy}: ${String(resource[policy])}), the module deletes it`);
    }

    // Created after the same resources.
    const dependsOn = resource['DependsOn'];
    const cfnDependencies = dependsOn === undefined ? [] : Array.isArray(dependsOn) ? dependsOn.map(d => String(d)) : [String(dependsOn)];
    const tfDependencies = new Set((block.body.attributes.get('depends_on')?.kind === 'tuple'
        ? (block.body.attributes.get('depends_on') as Extract<Expr, { kind: 'tuple' }>).items.map(i => (traversal(i) ?? []).join('.'))
        : []));
    for (const dependency of cfnDependencies) {
        const address = PAIRS.find(p => p.cfn === dependency)?.tf;
        if (!address || !tfDependencies.has(address)) context.differ(`${label}: the template creates it after ${dependency}, the module does not depend on ${address ?? dependency}`);
    }

    // The same properties.
    for (const [cfnPath, tfPath] of pair.same) {
        const cfnValue = cfnAt(properties, cfnPath);
        const expected = cfnValue === undefined ? undefined : context.cfn(cfnValue);
        const actual = context.tfPath(block.body, tfPath);
        if (!same(expected, actual)) context.differ(`${label}: ${cfnPath} is ${show(expected)} in the template, ${tfPath} is ${show(actual)} in the module`);
    }
    const covered = pair.custom ? pair.custom(context, pair) : { cfn: [], tf: [] };

    // Nothing left unexplained on either side.
    const cfnCovered = [...pair.same.map(([c]) => c), ...covered.cfn];
    for (const path of leafPaths(properties)) {
        if (!cfnCovered.some(c => path === c || path.startsWith(`${c}.`))) context.differ(`${label}: the template sets ${path}, which the drift test does not compare with the module`);
    }
    const tfCovered = [...pair.same.map(([, t]) => t), ...covered.tf, ...Object.keys(pair.moduleOnly ?? {})];
    for (const path of tfLeafPaths(block.body)) {
        if (META_ARGUMENTS.has(path.split('.')[0] as string)) continue;
        if (!tfCovered.some(t => path === t || path.startsWith(`${t}.`))) context.differ(`${label}: the module sets ${path}, which the template has no counterpart for`);
    }
}

// ---------------------------------------------------------------- checks of their own

/** The secret's first value, the token: SecretString in the template, a write-only secret version in the module. */
function secretValue(context: Context, pair: ResourcePair): Covered {
    const label = `${pair.cfn} / ${pair.tf}`;
    const properties = (context.template.resources[pair.cfn]?.['Properties'] ?? {}) as CfnMap;
    const version = context.module.resources.get('aws_secretsmanager_secret_version.enrollment_token');
    if (!version) {
        context.differ(`${label}: the module has no aws_secretsmanager_secret_version.enrollment_token for the template's SecretString`);
        return { cfn: ['SecretString'], tf: [] };
    }
    const secretId = context.tfPath(version.body, 'secret_id');
    if (secretId !== `<${pair.cfn}.arn>`) context.differ(`${label}: the secret version is of ${show(secretId)}, not of the secret`);
    const expected = context.cfn(properties['SecretString'] ?? null);
    const actual = context.tfPath(version.body, 'secret_string_wo');
    if (!same(expected, actual)) context.differ(`${label}: SecretString is ${show(expected)} in the template, the secret version writes ${show(actual)}`);
    const tokenVersion = version.body.attributes.get('secret_string_wo_version');
    if (!tokenVersion || !context.tfReferencesParameters(tokenVersion).has('EnrollmentToken')) {
        context.differ(`${label}: the secret version does not change with the token, so a new token would not be written`);
    }
    for (const path of tfLeafPaths(version.body)) {
        if (!['secret_id', 'secret_string_wo', 'secret_string_wo_version'].includes(path)) context.differ(`aws_secretsmanager_secret_version.enrollment_token: the module sets ${path}, which the template has no counterpart for`);
    }
    return { cfn: ['SecretString'], tf: [] };
}

function tableKeys(context: Context, pair: ResourcePair): Covered {
    const label = `${pair.cfn} / ${pair.tf}`;
    const properties = (context.template.resources[pair.cfn]?.['Properties'] ?? {}) as CfnMap;
    const block = context.module.resources.get(pair.tf) as Block;
    const definitions = (context.cfn(properties['AttributeDefinitions'] ?? []) as Array<Record<string, Canon>>)
        .map(d => ({ name: d['AttributeName'] ?? null, type: d['AttributeType'] ?? null }));
    const attributes = block.body.blocks.filter(b => b.type === 'attribute')
        .map(b => ({ name: context.tfPath(b.body, 'name') ?? null, type: context.tfPath(b.body, 'type') ?? null }));
    if (!same(sortedByJson(definitions), sortedByJson(attributes))) context.differ(`${label}: AttributeDefinitions ${show(definitions)} in the template, attribute blocks ${show(attributes)} in the module`);
    const keys = context.cfn(properties['KeySchema'] ?? []) as Array<Record<string, Canon>>;
    const hash = keys.find(k => k['KeyType'] === 'HASH')?.['AttributeName'];
    const range = keys.find(k => k['KeyType'] === 'RANGE')?.['AttributeName'];
    if (!same(hash, context.tfPath(block.body, 'hash_key'))) context.differ(`${label}: the partition key is ${show(hash)} in the template, ${show(context.tfPath(block.body, 'hash_key'))} in the module`);
    if (!same(range, context.tfPath(block.body, 'range_key'))) context.differ(`${label}: the sort key is ${show(range)} in the template, ${show(context.tfPath(block.body, 'range_key'))} in the module`);
    // SSEType KMS without a key is the AWS-managed key, which Terraform uses when no kms_key_arn is given.
    const sse = (context.cfn(properties['SSESpecification'] ?? {}) as Record<string, Canon>);
    if (sse['SSEType'] !== 'KMS' || 'KMSMasterKeyId' in sse || context.tfPath(block.body, 'server_side_encryption.kms_key_arn') !== undefined) {
        context.differ(`${label}: the template encrypts with ${show(sse)}, which the module's server_side_encryption does not match`);
    }
    return { cfn: ['AttributeDefinitions', 'KeySchema', 'SSESpecification.SSEType'], tf: ['attribute.name', 'attribute.type', 'hash_key'] };
}

function rolePolicies(context: Context, pair: ResourcePair): Covered {
    const label = `${pair.cfn} / ${pair.tf}`;
    const properties = (context.template.resources[pair.cfn]?.['Properties'] ?? {}) as CfnMap;
    const block = context.module.resources.get(pair.tf) as Block;
    comparePolicy(context, `${label} trust policy`, properties['AssumeRolePolicyDocument'] ?? null, block.body.attributes.get('assume_role_policy'));

    const roleName = `<${pair.cfn}.name>`;
    const modulePolicies = [...context.module.resources].filter(([address, policy]) => {
        if (!address.startsWith('aws_iam_role_policy.')) return false;
        const role = policy.body.attributes.get('role');
        return role !== undefined && context.tf(role) === roleName;
    });
    const templatePolicies = (properties['Policies'] ?? []) as CfnMap[];
    for (const templatePolicy of templatePolicies) {
        const name = expectString(templatePolicy['PolicyName'] ?? null, 'PolicyName');
        const matches = modulePolicies.filter(([, p]) => context.tfPath(p.body, 'name') === name);
        if (matches.length !== 1) {
            context.differ(`${label}: the template's policy ${name} has ${matches.length} counterparts among the module's aws_iam_role_policy resources for this role`);
            continue;
        }
        const [address, policy] = matches[0] as [string, Block];
        const role = context.module.resources.get(pair.tf) as Block;
        if (!same(policy.body.attributes.has('count') ? context.tf(policy.body.attributes.get('count') as Expr) : 1, role.body.attributes.has('count') ? context.tf(role.body.attributes.get('count') as Expr) : 1)) {
            context.differ(`${label}: ${address} is not created under the same condition as its role`);
        }
        comparePolicy(context, `${label} policy ${name}`, templatePolicy['PolicyDocument'] ?? null, policy.body.attributes.get('policy'));
        for (const path of tfLeafPaths(policy.body)) {
            if (!['name', 'role', 'policy', 'count'].includes(path)) context.differ(`${address}: the module sets ${path}, which the template's policy has no counterpart for`);
        }
    }
    for (const [address, policy] of modulePolicies) {
        const name = context.tfPath(policy.body, 'name');
        if (!templatePolicies.some(p => p['PolicyName'] === name)) context.differ(`${address}: the module gives ${pair.cfn} a policy ${show(name)} the template does not`);
    }
    return { cfn: ['AssumeRolePolicyDocument', 'Policies'], tf: ['assume_role_policy'] };
}

function comparePolicy(context: Context, label: string, cfnDocument: CfnValue, tfDocument: Expr | undefined): void {
    if (tfDocument?.kind !== 'call' || tfDocument.name !== 'jsonencode' || tfDocument.args.length !== 1) {
        context.differ(`${label}: the module's document is not a jsonencode() of the policy, which the drift test reads`);
        return;
    }
    const expected = context.cfn(cfnDocument) as Record<string, Canon>;
    const actual = context.tf(tfDocument.args[0] as Expr) as Record<string, Canon>;
    if (expected['Version'] !== actual['Version']) context.differ(`${label}: Version ${show(expected['Version'])} in the template, ${show(actual['Version'])} in the module`);
    for (const key of Object.keys(actual)) if (key !== 'Version' && key !== 'Statement') context.differ(`${label}: the module's document has ${key}`);
    const statements = (document: Record<string, Canon>) => new Map(((document['Statement'] ?? []) as Array<Record<string, Canon>>).map(s => {
        const normal = normalStatement(s);
        return [typeof normal['Sid'] === 'string' ? `Sid ${normal['Sid']}` : `the statement ${JSON.stringify(normal)}`, normal] as const;
    }));
    const want = statements(expected);
    const have = statements(actual);
    for (const [key, statement] of want) {
        const other = have.get(key);
        if (!other) context.differ(`${label}: ${key} is missing from the module`);
        else if (!same(statement, other)) context.differ(`${label}: ${key} is ${show(statement)} in the template, ${show(other)} in the module`);
    }
    for (const key of have.keys()) if (!want.has(key)) context.differ(`${label}: ${key} is in the module only`);
}

/** IAM reads a single value as a one-element list, and the order of actions or resources means nothing. */
function normalStatement(statement: Record<string, Canon>): Record<string, Canon> {
    const list = (value: Canon | undefined) => (Array.isArray(value) ? [...value] : [value ?? null]).map(v => (typeof v === 'string' ? v : JSON.stringify(v))).sort();
    const normal: Record<string, Canon> = {};
    for (const [key, value] of Object.entries(statement)) {
        if (['Action', 'NotAction', 'Resource', 'NotResource'].includes(key)) normal[key] = list(value);
        else if (key === 'Principal' && value !== null && typeof value === 'object' && !Array.isArray(value)) {
            normal[key] = Object.fromEntries(Object.entries(value).map(([k, v]) => [k, list(v)]));
        } else if (key === 'Condition' && value !== null && typeof value === 'object' && !Array.isArray(value)) {
            normal[key] = Object.fromEntries(Object.entries(value).map(([operator, entries]) => [operator,
                Object.fromEntries(Object.entries(entries as Record<string, Canon>).map(([k, v]) => [k, list(v)]))]));
        } else normal[key] = value;
    }
    return normal;
}

/** The functions' environment: the same variables, except INSTALLED_WITH, which names each install. */
function functionEnvironment(context: Context, pair: ResourcePair): Covered {
    const label = `${pair.cfn} / ${pair.tf}`;
    const properties = (context.template.resources[pair.cfn]?.['Properties'] ?? {}) as CfnMap;
    const block = context.module.resources.get(pair.tf) as Block;
    const expected = { ...(context.cfn(cfnAt(properties, 'Environment.Variables') ?? {}) as Record<string, Canon>) };
    const actual = { ...((context.tfPath(block.body, 'environment.variables') ?? {}) as Record<string, Canon>) };
    if ('INSTALLED_WITH' in expected || 'INSTALLED_WITH' in actual) {
        if (expected['INSTALLED_WITH'] !== 'cloudformation') context.differ(`${label}: the template's INSTALLED_WITH is ${show(expected['INSTALLED_WITH'])}, not "cloudformation"`);
        if (actual['INSTALLED_WITH'] !== 'terraform') context.differ(`${label}: the module's INSTALLED_WITH is ${show(actual['INSTALLED_WITH'])}, not "terraform"`);
        delete expected['INSTALLED_WITH'];
        delete actual['INSTALLED_WITH'];
    }
    for (const name of new Set([...Object.keys(expected), ...Object.keys(actual)])) {
        if (!same(expected[name], actual[name])) context.differ(`${label}: the environment variable ${name} is ${show(expected[name])} in the template, ${show(actual[name])} in the module`);
    }
    const handler = context.tfPath(block.body, 'handler');
    const exported = typeof handler === 'string' ? context.hooks.entryPoints[handler.replace(/^index\./, '')] : undefined;
    if (typeof exported !== 'function') context.differ(`${label}: the module's handler ${show(handler)} is not exported by the bundle`);
    return { cfn: ['Environment.Variables'], tf: ['environment.variables'] };
}

/** The enrollment: a custom resource in the template, an invocation re-run by terraform_data in the module. */
function enrollment(context: Context, pair: ResourcePair): Covered {
    const label = `${pair.cfn} / ${pair.tf}`;
    const properties = (context.template.resources[pair.cfn]?.['Properties'] ?? {}) as CfnMap;
    const block = context.module.resources.get(pair.tf) as Block;

    const serviceToken = context.cfn(properties['ServiceToken'] ?? null);
    const functionName = context.tfPath(block.body, 'function_name');
    const functionOf = (value: Canon | undefined) => (typeof value === 'string' ? /^<(\w+)\.(?:arn|name)>$/.exec(value)?.[1] : undefined);
    if (functionOf(serviceToken) === undefined || functionOf(serviceToken) !== functionOf(functionName)) {
        context.differ(`${label}: the template's custom resource is served by ${show(serviceToken)}, the module invokes ${show(functionName)}`);
    }

    const input = context.tfPath(block.body, 'input');
    let event: unknown = null;
    try {
        event = JSON.parse(String(input));
    } catch {
        context.differ(`${label}: the invocation's input ${show(input)} is not JSON`);
    }
    if (!context.hooks.isEnrollInvocation(event)) context.differ(`${label}: the worker does not take the invocation's input ${show(input)} for an enrollment`);

    // A change of any of the custom resource's properties re-runs the enrollment in the stack.
    const reruns = new Set(Object.entries(properties).filter(([key]) => key !== 'ServiceToken')
        .flatMap(([, value]) => [...JSON.stringify(context.cfn(value)).matchAll(/<param:(\w+)>/g)].map(m => m[1] as string)));
    const trigger = context.module.resources.get('terraform_data.enrollment');
    const triggered = trigger?.body.attributes.get('input');
    const moduleReruns = triggered ? context.tfReferencesParameters(triggered) : new Set<string>();
    if (!same([...reruns].sort(), [...moduleReruns].sort())) {
        context.differ(`${label}: the template enrolls again when ${show([...reruns].sort())} change, the module when ${show([...moduleReruns].sort())} change`);
    }
    const lifecycle = block.body.blocks.find(b => b.type === 'lifecycle');
    const replacedBy = lifecycle?.body.attributes.get('replace_triggered_by');
    const replacers = replacedBy?.kind === 'tuple' ? replacedBy.items.map(i => (traversal(i) ?? []).join('.')) : [];
    if (!replacers.includes('terraform_data.enrollment')) context.differ(`${label}: the invocation is not replaced when terraform_data.enrollment changes`);
    return { cfn: Object.keys(properties), tf: ['function_name', 'input'] };
}

/** The schedule's input is a tick the worker knows, in both installs (they are compared as equal above). */
function tickInput(context: Context, pair: ResourcePair): Covered {
    const block = context.module.resources.get(pair.tf) as Block;
    const input = context.tfPath(block.body, 'target.input');
    try {
        const action = context.hooks.workerAction(JSON.parse(String(input)));
        if (action !== 'tick') context.differ(`${pair.cfn} / ${pair.tf}: the schedule asks the worker for "${action}", not a tick`);
    } catch (error) {
        context.differ(`${pair.cfn} / ${pair.tf}: the worker does not take the schedule's input ${show(input)}: ${(error as Error).message}`);
    }
    return { cfn: [], tf: [] };
}

// ---------------------------------------------------------------- parameters and outputs

function compareParameters(context: Context): void {
    const { template, module } = context;
    for (const name of Object.keys(template.parameters)) if (!(name in PARAMETERS)) context.differ(`The template's parameter ${name} has no variable in the module`);
    for (const name of module.variables.keys()) if (!Object.values(PARAMETERS).includes(name)) context.differ(`The module's variable ${name} has no parameter in the template`);

    for (const [parameter, variable] of Object.entries(PARAMETERS)) {
        const cfn = template.parameters[parameter];
        const tf = module.variables.get(variable);
        if (!cfn || !tf) {
            if (!cfn) context.differ(`The template has no parameter ${parameter}`);
            if (!tf) context.differ(`The module has no variable ${variable}`);
            continue;
        }
        const label = `${parameter} / var.${variable}`;
        const type = String(cfn['Type']);
        const expectedType = ({ String: 'string', Number: 'number', CommaDelimitedList: 'list(string)' } as Record<string, string>)[type];
        const actualType = tf.body.attributes.get('type');
        if (expectedType === undefined) context.differ(`${label}: the drift test does not know the parameter type ${type}`);
        else if (actualType === undefined || typeText(actualType) !== expectedType) context.differ(`${label}: the type is ${type} in the template, ${actualType ? typeText(actualType) : 'not set'} in the module`);

        const cfnDefault = cfn['Default'];
        const expectedDefault: Canon | undefined = cfnDefault === undefined ? undefined : type === 'CommaDelimitedList'
            ? (cfnDefault === '' ? [] : String(cfnDefault).split(',')) : (cfnDefault as Canon);
        const tfDefault = tf.body.attributes.get('default');
        const actualDefault = tfDefault === undefined ? undefined : context.tf(tfDefault);
        if (!same(expectedDefault, actualDefault)) context.differ(`${label}: the default is ${show(expectedDefault)} in the template, ${show(actualDefault)} in the module`);

        const sensitive = tf.body.attributes.get('sensitive');
        if ((cfn['NoEcho'] === true) !== (sensitive !== undefined && context.tf(sensitive) === true)) {
            context.differ(`${label}: NoEcho is ${String(cfn['NoEcho'] ?? false)} in the template, sensitive is ${sensitive ? show(context.tf(sensitive)) : 'not set'} in the module`);
        }

        const validations = tf.body.blocks.filter(b => b.type === 'validation').map(b => b.body.attributes.get('condition')).filter((c): c is Expr => c !== undefined);
        const strings = new Set(validations.flatMap(c => literals(c)).filter((v): v is string => typeof v === 'string'));
        const numbers = new Set(validations.flatMap(c => literals(c)).filter((v): v is number => typeof v === 'number'));
        if (typeof cfn['AllowedPattern'] === 'string') {
            // A list parameter's pattern allows the empty string, which is how CloudFormation passes an empty list.
            const pattern = type === 'CommaDelimitedList' ? cfn['AllowedPattern'].replace(/^\^\$\|/, '') : cfn['AllowedPattern'];
            if (!strings.has(pattern)) context.differ(`${label}: the module's validation does not check the template's pattern ${pattern}`);
        }
        if (Array.isArray(cfn['AllowedValues'])) {
            const allowed = JSON.stringify([...cfn['AllowedValues']].map(v => String(v)).sort());
            const tuples = validations.flatMap(c => literalTuples(c)).map(t => JSON.stringify(t.map(v => String(v)).sort()));
            if (!tuples.includes(allowed)) context.differ(`${label}: the module's validation does not allow exactly the template's values ${allowed}`);
        }
        for (const bound of ['MinValue', 'MaxValue']) {
            if (typeof cfn[bound] === 'number' && !numbers.has(cfn[bound])) context.differ(`${label}: the module's validation does not check the template's ${bound} ${cfn[bound]}`);
        }
        if (validations.length === 0 && (cfn['AllowedPattern'] !== undefined || cfn['AllowedValues'] !== undefined || cfn['MinValue'] !== undefined)) {
            context.differ(`${label}: the template constrains the value, the module does not validate it`);
        }
    }
}

function compareOutputs(context: Context): void {
    const { template, module } = context;
    for (const [name, output] of Object.entries(template.outputs)) {
        if (name in TEMPLATE_ONLY_OUTPUTS) continue;
        const variable = OUTPUTS[name];
        const tf = variable ? module.outputs.get(variable) : undefined;
        if (!variable || !tf) {
            context.differ(`The template's output ${name} has no counterpart in the module`);
            continue;
        }
        const expected = context.cfn(output['Value'] ?? null);
        const actual = context.tfPath(tf.body, 'value');
        if (!same(expected, actual)) context.differ(`${name} / output.${variable}: ${show(expected)} in the template, ${show(actual)} in the module`);
        if (output['Description'] !== undefined && context.tfPath(tf.body, 'description') !== output['Description']) {
            context.differ(`${name} / output.${variable}: the descriptions differ`);
        }
    }
    for (const name of module.outputs.keys()) {
        if (!Object.values(OUTPUTS).includes(name)) context.differ(`The module's output ${name} has no counterpart in the template`);
    }
    for (const name of Object.keys(TEMPLATE_ONLY_OUTPUTS)) {
        if (!(name in template.outputs)) context.differ(`The template no longer has the output ${name}; remove it from the drift test's TEMPLATE_ONLY_OUTPUTS`);
    }
}

// ---------------------------------------------------------------- helpers

/** CloudFormation's log group ARN ends in ":*", covering its streams; Terraform's does not. */
function logGroupArn(name: string): string {
    return `<${name}.arn>:*`;
}

function choice(condition: string, then: Canon, otherwise: Canon): Canon {
    // TriggerMode is poll or webhook (AllowedValues, and the variable's validation), so "poll" is "not webhook".
    if (condition === '<poll>') return { '?': '<webhook>', then: otherwise, else: then };
    if (condition === '<webhook>') return { '?': '<webhook>', then, else: otherwise };
    throw new Error(`The drift test reads only conditions on the trigger mode, not ${condition}`);
}

function triggerModeIs(left: Canon, right: Canon): string {
    const [parameter, value] = left === '<param:TriggerMode>' ? [left, right] : [right, left];
    if (parameter !== '<param:TriggerMode>' || (value !== 'poll' && value !== 'webhook')) {
        throw new Error(`The drift test reads only comparisons of the trigger mode with poll or webhook, not ${JSON.stringify([left, right])}`);
    }
    return `<${value}>`;
}

function isSplit(value: Canon, delimiter: string, source: string): boolean {
    const split = (value as { split?: Canon } | null)?.split;
    return Array.isArray(split) && split[0] === delimiter && split[1] === source;
}

/** A reference's root and steps (`aws_iam_role.receiver[0].arn` → aws_iam_role, receiver, [0], arn), or null. */
function traversal(expr: Expr): string[] | null {
    if (expr.kind === 'variable') return [expr.name];
    if (expr.kind === 'attr') {
        const head = traversal(expr.object);
        return head === null ? null : [...head, expr.name];
    }
    if (expr.kind === 'index' && expr.key.kind === 'literal' && typeof expr.key.value === 'number') {
        const head = traversal(expr.object);
        return head === null ? null : [...head, `[${expr.key.value}]`];
    }
    return null;
}

function children(expr: Expr): Expr[] {
    switch (expr.kind) {
        case 'literal': case 'variable': return [];
        case 'template': return expr.parts.filter((p): p is Expr => typeof p !== 'string');
        case 'attr': return [expr.object];
        case 'index': return [expr.object, expr.key];
        case 'call': return expr.args;
        case 'tuple': return expr.items;
        case 'object': return expr.items.flatMap(i => [i.key, i.value]);
        case 'conditional': return [expr.condition, expr.then, expr.else];
        case 'binary': return [expr.left, expr.right];
        case 'unary': return [expr.operand];
        case 'for': return [expr.collection, ...(expr.key ? [expr.key] : []), expr.value, ...(expr.condition ? [expr.condition] : [])];
    }
}

function literals(expr: Expr): Array<string | number | boolean | null> {
    return expr.kind === 'literal' ? [expr.value] : children(expr).flatMap(literals);
}

function literalTuples(expr: Expr): Array<Array<string | number | boolean | null>> {
    const own = expr.kind === 'tuple' && expr.items.every(i => i.kind === 'literal')
        ? [expr.items.map(i => (i as Extract<Expr, { kind: 'literal' }>).value)] : [];
    return [...own, ...children(expr).flatMap(literalTuples)];
}

function typeText(expr: Expr): string {
    if (expr.kind === 'variable') return expr.name;
    if (expr.kind === 'call') return `${expr.name}(${expr.args.map(typeText).join(', ')})`;
    return `<${expr.kind}>`;
}

function cfnAt(properties: CfnMap, path: string): CfnValue | undefined {
    let value: CfnValue | undefined = properties;
    for (const key of path.split('.')) {
        if (value === null || typeof value !== 'object' || Array.isArray(value) || value instanceof CfnTag) return undefined;
        value = (value as CfnMap)[key];
    }
    return value;
}

/** The template's property paths, down to values that are not plain mappings. */
function leafPaths(value: CfnMap, prefix = ''): string[] {
    return Object.entries(value).flatMap(([key, child]) => {
        const path = prefix ? `${prefix}.${key}` : key;
        return child !== null && typeof child === 'object' && !Array.isArray(child) && !(child instanceof CfnTag) ? leafPaths(child, path) : [path];
    });
}

function tfLeafPaths(body: Body, prefix = ''): string[] {
    const join = (name: string) => (prefix ? `${prefix}.${name}` : name);
    return [...[...body.attributes.keys()].map(join), ...body.blocks.flatMap(b => {
        const inner = tfLeafPaths(b.body, join(b.type));
        return inner.length === 0 ? [join(b.type)] : inner;
    })];
}

function same(a: Canon | undefined, b: Canon | undefined): boolean {
    return stable(a) === stable(b);
}

/** JSON with every object's keys sorted, as Terraform's jsonencode() writes it, so key order means nothing. */
function stable(value: Canon | undefined): string {
    if (value === undefined) return 'undefined';
    if (Array.isArray(value)) return `[${value.map(stable).join(',')}]`;
    if (value !== null && typeof value === 'object') {
        return `{${Object.keys(value).sort().map(k => `${JSON.stringify(k)}:${stable(value[k])}`).join(',')}}`;
    }
    return JSON.stringify(value);
}

function sortedByJson<T>(items: T[]): T[] {
    return [...items].sort((a, b) => JSON.stringify(a).localeCompare(JSON.stringify(b)));
}

function show(value: Canon | undefined): string {
    return value === undefined ? 'not set' : JSON.stringify(value);
}

function expectString(value: CfnValue, where: string): string {
    if (typeof value !== 'string') throw new Error(`${where} expects a string, got ${JSON.stringify(value)}`);
    return value;
}

function expectArray(value: CfnValue, where: string): CfnValue[] {
    if (!Array.isArray(value)) throw new Error(`${where} expects a list, got ${JSON.stringify(value)}`);
    return value;
}
