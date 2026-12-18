/**
 * Compares the two installs as written: the ARM template the Bicep template compiles to
 * (template/connector.json, which the Deploy to Azure button opens) and the Terraform module
 * (terraform/*.tf). Nothing is deployed and no credentials are needed.
 *
 * Both sides are translated into one notation for values (Sym): an install input by its Terraform
 * name, a literal, something Azure decides (an endpoint, the managed identity, the tenant), or a
 * function of those. `[parameters('apiUrl')]` and `var.api_url` both become `var.api_url`;
 * `[format('ct-connector-{0}', variables('suffix'))]` and `"ct-connector-${local.install_id}"`
 * both become `concat("ct-connector-", <installId>)`. A construct either translator does not know
 * throws, so the module or the template cannot grow something this comparison silently misreads.
 *
 * Compared: the inputs (type, default, allowed values, ranges, secrecy), the outputs, which
 * resources exist and under which condition, each resource's properties, the app settings, every
 * role assignment and role definition, and what each resource depends on.
 */

import { parseHcl, type Block, type Body, type Expr } from './hcl.ts';

// ---------------------------------------------------------------- the shared notation

export type Sym =
    | { k: 'lit'; v: string | number | boolean | null }
    | { k: 'input'; name: string }
    | { k: 'ref'; name: string }
    | { k: 'fn'; name: string; args: Sym[] }
    | { k: 'list'; items: Sym[] }
    | { k: 'obj'; entries: Array<[string, Sym]> };

const lit = (v: string | number | boolean | null): Sym => ({ k: 'lit', v });
const ref = (name: string): Sym => ({ k: 'ref', name });
const fn = (name: string, ...args: Sym[]): Sym => ({ k: 'fn', name, args });

export function show(s: Sym): string {
    switch (s.k) {
        case 'lit': return JSON.stringify(s.v);
        case 'input': return `var.${s.name}`;
        case 'ref': return `<${s.name}>`;
        case 'fn': return `${s.name}(${s.args.map(show).join(', ')})`;
        case 'list': return `[${s.items.map(show).join(', ')}]`;
        case 'obj': return `{${[...s.entries].sort(([a], [b]) => a.localeCompare(b)).map(([key, value]) => `${key}: ${show(value)}`).join(', ')}}`;
    }
}

/** A string built from parts: nested concatenations flattened, adjacent literals joined, one part alone is that part. */
function concat(parts: Sym[]): Sym {
    const flat: Sym[] = [];
    for (const part of parts) {
        const pieces = part.k === 'fn' && part.name === 'concat' ? part.args : [part];
        for (const piece of pieces) {
            const last = flat[flat.length - 1];
            if (piece.k === 'lit' && typeof piece.v === 'string' && last?.k === 'lit' && typeof last.v === 'string') {
                flat[flat.length - 1] = lit(last.v + piece.v);
            } else if (!(piece.k === 'lit' && piece.v === '')) {
                flat.push(piece);
            }
        }
    }
    if (flat.length === 0) return lit('');
    if (flat.length === 1) return flat[0] as Sym;
    return { k: 'fn', name: 'concat', args: flat };
}

/** The resources an install creates, by one name on both sides. */
const KINDS = [
    'resourceGroup', 'workspace', 'insights', 'storage', 'container', 'table', 'queue', 'vault', 'secret', 'vaultAudit',
    'plan', 'site', 'roleAssignment', 'roleDefinition', 'codeDeployment', 'enrollment'
] as const;
type Kind = typeof KINDS[number];

/**
 * Resources only the ARM template declares. Every storage account has its default blob, table and
 * queue service, under which azurerm creates containers, tables and queues directly; the template
 * names them as parents. The site's scm publishing-credentials policy is an argument of the Terraform
 * Function App (webdeploy_publish_basic_authentication_enabled) and is compared as one.
 */
const ARM_ONLY_TYPES: Record<string, string> = {
    'Microsoft.Storage/storageAccounts/blobServices': 'storage',
    'Microsoft.Storage/storageAccounts/tableServices': 'storage',
    'Microsoft.Storage/storageAccounts/queueServices': 'storage',
    'Microsoft.Web/sites/basicPublishingCredentialsPolicies': 'site'
};

const ARM_KINDS: Record<string, Kind> = {
    'Microsoft.Resources/resourceGroups': 'resourceGroup',
    'Microsoft.OperationalInsights/workspaces': 'workspace',
    'Microsoft.Insights/components': 'insights',
    'Microsoft.Storage/storageAccounts': 'storage',
    'Microsoft.Storage/storageAccounts/blobServices/containers': 'container',
    'Microsoft.Storage/storageAccounts/tableServices/tables': 'table',
    'Microsoft.Storage/storageAccounts/queueServices/queues': 'queue',
    'Microsoft.KeyVault/vaults': 'vault',
    'Microsoft.KeyVault/vaults/secrets': 'secret',
    'Microsoft.Insights/diagnosticSettings': 'vaultAudit',
    'Microsoft.Web/serverfarms': 'plan',
    'Microsoft.Web/sites': 'site',
    'Microsoft.Authorization/roleAssignments': 'roleAssignment',
    'Microsoft.Authorization/roleDefinitions': 'roleDefinition',
    'Microsoft.Web/sites/extensions': 'codeDeployment',
    'Microsoft.Resources/deploymentScripts': 'enrollment'
};

const TF_KINDS: Record<string, Kind> = {
    azurerm_resource_group: 'resourceGroup',
    azurerm_log_analytics_workspace: 'workspace',
    azurerm_application_insights: 'insights',
    azurerm_storage_account: 'storage',
    azurerm_storage_container: 'container',
    azurerm_storage_table: 'table',
    azurerm_storage_queue: 'queue',
    azurerm_key_vault: 'vault',
    azurerm_monitor_diagnostic_setting: 'vaultAudit',
    azurerm_service_plan: 'plan',
    azurerm_function_app_flex_consumption: 'site',
    azurerm_role_assignment: 'roleAssignment',
    azurerm_role_definition: 'roleDefinition',
    azurerm_resource_deployment_script_azure_cli: 'enrollment'
};

/** azapi resources say what they are in their type argument, as the ARM type and API version. */
function azapiKind(type: string): Kind {
    const kind = ARM_KINDS[type.split('@')[0] as string];
    if (!kind) throw new Error(`The module's azapi type ${type} has no counterpart this comparison knows`);
    return kind;
}

/** Values Azure decides, read on the ARM side as reference(<resource>).<path>. */
const ARM_ATTRIBUTES: Record<string, string> = {
    'storage:primaryEndpoints.blob': 'storage.blobEndpoint',
    'storage:primaryEndpoints.table': 'storage.tableEndpoint',
    'storage:primaryEndpoints.queue': 'storage.queueEndpoint',
    'vault:vaultUri': 'vault.uri',
    'insights:ConnectionString': 'insights.connectionString',
    'site:identity.principalId': 'site.principalId',
    'site:defaultHostName': 'site.hostname'
};

/** The same values on the Terraform side, as <resource type>.<attribute path>. */
const TF_ATTRIBUTES: Record<string, string> = {
    'azurerm_storage_account.primary_blob_endpoint': 'storage.blobEndpoint',
    'azurerm_storage_account.primary_table_endpoint': 'storage.tableEndpoint',
    'azurerm_storage_account.primary_queue_endpoint': 'storage.queueEndpoint',
    'azurerm_key_vault.vault_uri': 'vault.uri',
    'azurerm_application_insights.connection_string': 'insights.connectionString',
    'azurerm_function_app_flex_consumption.identity[0].principal_id': 'site.principalId',
    'azurerm_function_app_flex_consumption.default_hostname': 'site.hostname',
    'azurerm_role_definition.role_definition_resource_id': 'policyEvaluationRole.id'
};

/**
 * The template's parameters by the module's input names. The template's host subscription is
 * the azurerm provider's subscription in the module, so both read as <hostSubscription>.
 */
const PARAMETERS: Record<string, string | Sym> = {
    apiUrl: 'api_url',
    producerCode: 'producer_code',
    enrollmentToken: 'enrollment_token',
    triggerMode: 'trigger_mode',
    managementGroupId: 'management_group_id',
    subscriptionIds: 'subscription_ids',
    location: 'location',
    hostSubscriptionId: ref('hostSubscription'),
    hostResourceGroupName: 'resource_group_name',
    recheckWaitSeconds: 'recheck_wait_seconds',
    logRetentionInDays: 'log_retention_in_days',
    allowPolicyEvaluation: 'allow_policy_evaluation',
    packageUri: 'package_uri'
};

const OUTPUTS: Record<string, string> = {
    secretFingerprint: 'secret_fingerprint',
    functionAppName: 'function_app_name'
};

const ROLE_DEFINITIONS = '/providers/Microsoft.Authorization/roleDefinitions/';

// ---------------------------------------------------------------- ARM template expressions

type ArmExpr =
    | { t: 'str'; v: string }
    | { t: 'num'; v: number }
    | { t: 'call'; name: string; args: ArmExpr[] }
    | { t: 'prop'; object: ArmExpr; name: string }
    | { t: 'index'; object: ArmExpr; key: ArmExpr };

/** Parses the inside of a template expression ("[...]"): function calls, strings, integers, property and index access. */
export function parseArmExpression(text: string): ArmExpr {
    let i = 0;
    const fail = (message: string): never => {
        throw new Error(`${message} at ${i} in the template expression [${text}]`);
    };
    const space = () => {
        while (i < text.length && /\s/.test(text[i] as string)) i++;
    };
    const primary = (): ArmExpr => {
        space();
        const c = text[i];
        if (c === "'") {
            let value = '';
            i++;
            for (;;) {
                if (i >= text.length) fail('An unterminated string');
                if (text[i] === "'") {
                    if (text[i + 1] === "'") {
                        value += "'";
                        i += 2;
                        continue;
                    }
                    i++;
                    return { t: 'str', v: value };
                }
                value += text[i];
                i++;
            }
        }
        const number = /^-?[0-9]+/.exec(text.slice(i));
        if (number) {
            i += number[0].length;
            return { t: 'num', v: Number(number[0]) };
        }
        const name = /^[A-Za-z_][A-Za-z0-9_]*/.exec(text.slice(i));
        if (!name) return fail('Expected a function, string or number');
        i += name[0].length;
        space();
        if (text[i] !== '(') return fail(`Expected "(" after ${name[0]}`);
        i++;
        const args: ArmExpr[] = [];
        space();
        if (text[i] === ')') {
            i++;
        } else {
            for (;;) {
                args.push(expression());
                space();
                if (text[i] === ',') {
                    i++;
                } else if (text[i] === ')') {
                    i++;
                    break;
                } else {
                    fail('Expected "," or ")"');
                }
            }
        }
        return { t: 'call', name: name[0], args };
    };
    const expression = (): ArmExpr => {
        let expr = primary();
        for (;;) {
            space();
            if (text[i] === '.') {
                i++;
                const name = /^[A-Za-z_$][A-Za-z0-9_$]*/.exec(text.slice(i));
                if (!name) fail('Expected a property name');
                i += (name as RegExpExecArray)[0].length;
                expr = { t: 'prop', object: expr, name: (name as RegExpExecArray)[0] };
            } else if (text[i] === '[') {
                i++;
                const key = expression();
                space();
                if (text[i] !== ']') fail('Expected "]"');
                i++;
                expr = { t: 'index', object: expr, key };
            } else {
                return expr;
            }
        }
    };
    const result = expression();
    space();
    if (i !== text.length) fail('Unexpected text');
    return result;
}

function renderArm(e: ArmExpr): string {
    switch (e.t) {
        case 'str': return `'${e.v}'`;
        case 'num': return String(e.v);
        case 'call': return `${e.name}(${e.args.map(renderArm).join(', ')})`;
        case 'prop': return `${renderArm(e.object)}.${e.name}`;
        case 'index': return `${renderArm(e.object)}[${renderArm(e.key)}]`;
    }
}

/** A call's property path, e.g. reference(x).identity.principalId as reference(x) and ['identity', 'principalId']. */
function unwind(e: ArmExpr): { root: ArmExpr; path: string[] } {
    const path: string[] = [];
    let node = e;
    while (node.t === 'prop' || node.t === 'index') {
        if (node.t === 'prop') path.unshift(node.name);
        else if (node.key.t === 'str') path.unshift(node.key.v);
        else throw new Error(`An index the comparison does not read: ${renderArm(node)}`);
        node = node.object;
    }
    return { root: node, path };
}

type Json = string | number | boolean | null | Json[] | { [key: string]: Json };
type JsonObject = { [key: string]: Json };

interface ArmScope {
    template: JsonObject;
    params: Record<string, Sym>;
    /** managementGroup().id where this template is deployed at a management group. */
    managementGroupId: Sym | null;
    /** The nested deployments of this template, by their name expression. */
    deployments: Map<string, ArmScope>;
}

interface ArmResource {
    kind: Kind | null;
    type: string;
    raw: JsonObject;
    scope: ArmScope;
}

function armKindOf(type: string, where: string): Kind {
    const kind = ARM_KINDS[type];
    if (!kind) throw new Error(`${where}: the template's resource type ${type} has no counterpart this comparison knows`);
    return kind;
}

function argString(e: ArmExpr | undefined, where: string): string {
    if (e?.t !== 'str') throw new Error(`${where} expects a string argument`);
    return e.v;
}

function armEval(e: ArmExpr, scope: ArmScope): Sym {
    if (e.t === 'str') return lit(e.v);
    if (e.t === 'num') return lit(e.v);
    if (e.t === 'prop' || e.t === 'index') return armPath(e, scope);
    const args = e.args;
    const arg = (n: number) => armEval(args[n] as ArmExpr, scope);
    switch (e.name) {
        case 'parameters': {
            const name = argString(args[0], 'parameters()');
            const value = scope.params[name];
            if (!value) throw new Error(`The template reads parameter ${name}, which it does not declare or pass`);
            return value;
        }
        case 'variables': {
            const name = argString(args[0], 'variables()');
            const variables = scope.template['variables'] as JsonObject | undefined;
            if (!variables || !(name in variables)) throw new Error(`The template reads variable ${name}, which it does not declare`);
            return armValue(variables[name] as Json, scope);
        }
        // Both installs name their resources after the install (its subscription and resource
        // group): uniqueString() in the template, a hash in the module.
        case 'uniqueString': return ref('installId');
        // Names of role assignments and definitions: unique per install on both sides, not compared.
        case 'guid': return ref('guid');
        case 'utcNow': return ref('utcNow');
        case 'format': {
            const pieces = argString(args[0], 'format()').split(/\{(\d+)\}/);
            return concat(pieces.map((piece, n) => n % 2 === 0 ? lit(piece) : arg(Number(piece) + 1)));
        }
        case 'concat': return concat(args.map((_, n) => arg(n)));
        case 'if': return fn('if', arg(0), arg(1), arg(2));
        case 'equals': return fn('eq', arg(0), arg(1));
        case 'not': return fn('not', arg(0));
        case 'join': return fn('join', arg(1), arg(0));
        case 'string': return fn('string', arg(0));
        case 'resourceId': return ref(`${armKindOf(argString(args[0], 'resourceId()'), 'resourceId()')}.id`);
        case 'subscriptionResourceId': {
            if (args.length !== 2) throw new Error(`subscriptionResourceId() with another subscription is not read: ${renderArm(e)}`);
            return concat([lit('/subscriptions/'), ref('hostSubscription'), lit(`/providers/${argString(args[0], 'subscriptionResourceId()')}/`), arg(1)]);
        }
        case 'tenantResourceId': return concat([lit(`/providers/${argString(args[0], 'tenantResourceId()')}/`), arg(1)]);
        case 'extensionResourceId': {
            if (argString(args[1], 'extensionResourceId()') === 'Microsoft.Authorization/roleDefinitions') return ref('policyEvaluationRole.id');
            throw new Error(`An extension resource id the comparison does not read: ${renderArm(e)}`);
        }
        default:
            throw new Error(`The template function ${e.name}() is not read by the comparison: ${renderArm(e)}`);
    }
}

function armPath(e: ArmExpr, scope: ArmScope): Sym {
    const { root, path } = unwind(e);
    if (root.t !== 'call') throw new Error(`A property of a literal is not read: ${renderArm(e)}`);
    const key = path.join('.');
    if (root.name === 'tenant' && key === 'tenantId') return ref('tenantId');
    if (root.name === 'deployment' && key === 'location') return ref('deploymentLocation');
    if (root.name === 'managementGroup' && key === 'name' && !scope.managementGroupId) return ref('deploymentManagementGroup');
    if (root.name === 'managementGroup' && key === 'id' && scope.managementGroupId) return scope.managementGroupId;
    if (root.name === 'reference') {
        const target = root.args[0];
        if (target?.t !== 'call') throw new Error(`A reference the comparison does not read: ${renderArm(e)}`);
        if (target.name === 'resourceId') {
            const kind = armKindOf(argString(target.args[0], 'resourceId()'), 'reference()');
            if (kind === 'enrollment' && path.length === 2 && path[0] === 'outputs') return ref(`enrollment.outputs.${path[1]}`);
            const attribute = ARM_ATTRIBUTES[`${kind}:${key}`];
            if (!attribute) throw new Error(`The template reads ${kind} ${key}, which the comparison does not know: ${renderArm(e)}`);
            return ref(attribute);
        }
        if (target.name === 'extensionResourceId' && argString(target.args[1], 'extensionResourceId()') === 'Microsoft.Resources/deployments') {
            const nested = scope.deployments.get(renderArm(target.args[2] as ArmExpr));
            if (!nested || path.length !== 3 || path[0] !== 'outputs' || path[2] !== 'value') {
                throw new Error(`A deployment output the comparison does not read: ${renderArm(e)}`);
            }
            const outputs = nested.template['outputs'] as JsonObject;
            const output = outputs[path[1] as string] as JsonObject | undefined;
            if (!output) throw new Error(`The nested deployment has no output ${path[1]}`);
            return armValue(output['value'] as Json, nested);
        }
    }
    throw new Error(`A property path the comparison does not read: ${renderArm(e)}`);
}

/** A template value: a string is an expression when it is in [brackets]; "[[" escapes a literal "[". */
function armValue(raw: Json, scope: ArmScope): Sym {
    if (typeof raw === 'string') {
        if (raw.startsWith('[[')) return lit(raw.slice(1));
        if (raw.startsWith('[') && raw.endsWith(']')) return armEval(parseArmExpression(raw.slice(1, -1)), scope);
        return lit(raw);
    }
    if (raw === null || typeof raw === 'number' || typeof raw === 'boolean') return lit(raw);
    if (Array.isArray(raw)) return { k: 'list', items: raw.map(item => armValue(item, scope)) };
    return { k: 'obj', entries: Object.entries(raw).map(([key, value]) => [key, armValue(value, scope)]) };
}

function jsonAt(raw: Json | undefined, path: string): Json | undefined {
    let node: Json | undefined = raw;
    for (const segment of path.split('.')) {
        if (node === null || typeof node !== 'object' || Array.isArray(node)) return undefined;
        node = node[segment];
    }
    return node;
}

interface ArmInstall {
    parameters: JsonObject;
    outputs: Map<string, Sym>;
    resources: ArmResource[];
}

function readArm(templateText: string): ArmInstall {
    const template = JSON.parse(templateText) as JsonObject;
    const parameters = template['parameters'] as JsonObject;
    const outer: ArmScope = { template, params: {}, managementGroupId: null, deployments: new Map() };
    for (const name of Object.keys(parameters)) {
        const mapped = PARAMETERS[name];
        if (mapped === undefined) throw new Error(`The template's parameter ${name} has no counterpart in the module`);
        outer.params[name] = typeof mapped === 'string' ? { k: 'input', name: mapped } : mapped;
    }
    const resources: ArmResource[] = [];
    const visit = (scope: ArmScope) => {
        for (const raw of scope.template['resources'] as JsonObject[]) {
            const type = raw['type'] as string;
            if (type !== 'Microsoft.Resources/deployments') {
                const kind = type in ARM_ONLY_TYPES ? null : armKindOf(type, 'resources');
                resources.push({ kind, type, raw, scope });
                continue;
            }
            const properties = raw['properties'] as JsonObject;
            if (jsonAt(properties, 'expressionEvaluationOptions.scope') !== 'inner') throw new Error('A nested deployment must evaluate its expressions in its own scope');
            const inner = properties['template'] as JsonObject;
            const params: Record<string, Sym> = {};
            const passed = (properties['parameters'] ?? {}) as JsonObject;
            for (const [name, declared] of Object.entries((inner['parameters'] ?? {}) as JsonObject)) {
                const value = passed[name] as JsonObject | undefined;
                if (value) params[name] = armValue(value['value'] as Json, scope);
                else if ((declared as JsonObject)['defaultValue'] === undefined) throw new Error(`The nested deployment needs parameter ${name}, which is not passed`);
            }
            // A nested deployment deployed at a management group sees that group as managementGroup().
            const target = raw['scope'];
            const managementGroupId = typeof target === 'string' && target.includes('Microsoft.Management/managementGroups/')
                ? concat([lit('/providers/'), armValue(target, scope)])
                : null;
            const nested: ArmScope = { template: inner, params, managementGroupId, deployments: new Map() };
            // A parameter left at its default is evaluated in the nested template.
            for (const [name, declared] of Object.entries((inner['parameters'] ?? {}) as JsonObject)) {
                if (!(name in passed)) params[name] = armValue((declared as JsonObject)['defaultValue'] as Json, nested);
            }
            scope.deployments.set(renderArm(parseArmExpression((raw['name'] as string).slice(1, -1))), nested);
            visit(nested);
        }
    };
    visit(outer);
    const outputs = new Map<string, Sym>();
    for (const [name, output] of Object.entries((template['outputs'] ?? {}) as JsonObject)) {
        outputs.set(name, armValue((output as JsonObject)['value'] as Json, outer));
    }
    return { parameters, outputs, resources };
}

// ---------------------------------------------------------------- the Terraform module

interface TfResource {
    kind: Kind;
    type: string;
    name: string;
    block: Block;
}

interface TfInstall {
    variables: Map<string, Body>;
    outputs: Map<string, Expr>;
    locals: Map<string, Expr>;
    resources: TfResource[];
    byAddress: Map<string, TfResource>;
    readFile: (path: string) => string;
}

function readTf(files: Record<string, string>, readFile: (path: string) => string): TfInstall {
    const install: TfInstall = { variables: new Map(), outputs: new Map(), locals: new Map(), resources: [], byAddress: new Map(), readFile };
    for (const [file, source] of Object.entries(files)) {
        for (const block of parseHcl(source, file).blocks) {
            const [first, second] = block.labels;
            if (block.type === 'variable') install.variables.set(first as string, block.body);
            else if (block.type === 'output') install.outputs.set(first as string, block.body.attributes.get('value') as Expr);
            else if (block.type === 'locals') for (const [name, value] of block.body.attributes) install.locals.set(name, value);
            else if (block.type === 'resource') {
                const type = first as string;
                let kind = TF_KINDS[type];
                if (type === 'azapi_resource' || type === 'azapi_resource_action') {
                    const azapiType = block.body.attributes.get('type');
                    if (azapiType?.kind !== 'literal' || typeof azapiType.value !== 'string') throw new Error(`${type}.${second} needs a literal type`);
                    kind = azapiKind(azapiType.value);
                }
                if (!kind) throw new Error(`${file}: the module's resource type ${type} has no counterpart this comparison knows`);
                const resource = { kind, type, name: second as string, block };
                install.resources.push(resource);
                install.byAddress.set(`${type}.${second}`, resource);
            } else if (block.type !== 'data' && block.type !== 'terraform') {
                throw new Error(`${file}: a ${block.type} block is not read by the comparison`);
            }
        }
    }
    return install;
}

/** An attribute or index chain from its root, e.g. azurerm_x.y.identity[0].principal_id. */
function chain(e: Expr): { root: Expr; path: Array<string | number> } {
    const path: Array<string | number> = [];
    let node = e;
    while (node.kind === 'attr' || node.kind === 'index') {
        if (node.kind === 'attr') path.unshift(node.name);
        else if (node.key.kind === 'literal' && typeof node.key.value === 'number') path.unshift(node.key.value);
        else throw new Error('An index the comparison does not read');
        node = node.object;
    }
    return { root: node, path };
}

function tfSym(e: Expr, tf: TfInstall): Sym {
    switch (e.kind) {
        case 'literal': return lit(e.value);
        case 'template': return concat(e.parts.map(part => typeof part === 'string' ? lit(part) : tfSym(part, tf)));
        case 'conditional': return fn('if', tfSym(e.condition, tf), tfSym(e.then, tf), tfSym(e.else, tf));
        case 'binary':
            if (e.op === '==') return fn('eq', tfSym(e.left, tf), tfSym(e.right, tf));
            if (e.op === '!=') return fn('not', fn('eq', tfSym(e.left, tf), tfSym(e.right, tf)));
            throw new Error(`The operator ${e.op} is not read by the comparison`);
        case 'unary':
            if (e.op === '!') return fn('not', tfSym(e.operand, tf));
            if (e.op === '-' && e.operand.kind === 'literal' && typeof e.operand.value === 'number') return lit(-e.operand.value);
            throw new Error(`The operator ${e.op} is not read by the comparison`);
        case 'tuple': return { k: 'list', items: e.items.map(item => tfSym(item, tf)) };
        case 'object': return {
            k: 'obj', entries: e.items.map(({ key, value }) => {
                if (key.kind !== 'literal' || typeof key.value !== 'string') throw new Error('Object keys must be literal');
                return [key.value, tfSym(value, tf)];
            })
        };
        case 'call': return tfCall(e, tf);
        case 'variable':
        case 'attr':
        case 'index': return tfReference(e, tf);
        case 'for': throw new Error('A for expression is not read by the comparison');
    }
}

function tfCall(e: Extract<Expr, { kind: 'call' }>, tf: TfInstall): Sym {
    const arg = (n: number) => tfSym(e.args[n] as Expr, tf);
    switch (e.name) {
        case 'join': return fn('join', arg(0), arg(1));
        case 'tostring': return fn('string', arg(0));
        case 'file': {
            const path = e.args[0];
            if (path?.kind !== 'template') throw new Error('file() takes "${path.module}/..."');
            const [first, rest] = path.parts;
            if (typeof first === 'string' || first?.kind !== 'attr' || first.name !== 'module' || typeof rest !== 'string' || path.parts.length !== 2) {
                throw new Error('file() takes "${path.module}/..."');
            }
            return lit(tf.readFile(rest.replace(/^\//, '')));
        }
        default:
            throw new Error(`The function ${e.name}() is not read by the comparison`);
    }
}

function tfReference(e: Expr, tf: TfInstall): Sym {
    const { root, path } = chain(e);
    if (root.kind === 'call' && root.name === 'jsondecode' && path.length === 1) {
        // jsondecode(<deployment script>.outputs).<name>: the script's outputs, as reference(<script>).outputs.<name> reads them.
        const inner = chain(root.args[0] as Expr);
        if (inner.root.kind === 'variable' && inner.root.name === 'azurerm_resource_deployment_script_azure_cli' && inner.path[1] === 'outputs') {
            return ref(`enrollment.outputs.${path[0]}`);
        }
    }
    if (root.kind !== 'variable') throw new Error('A reference the comparison does not read');
    const name = root.name;
    const at = path.join('.').replace(/\.(\d+)/g, '[$1]');
    if (name === 'var' && path.length === 1) return { k: 'input', name: path[0] as string };
    if (name === 'local' && path.length === 1) {
        const local = path[0] as string;
        // The install's id and the token's version are derived differently by design (a hash in
        // the module, uniqueString() and a parameter in the template); what they are used for is compared.
        if (local === 'install_id') return ref('installId');
        if (local === 'token_version') return ref('tokenVersion');
        const value = tf.locals.get(local);
        if (!value) throw new Error(`The module reads local.${local}, which it does not declare`);
        return tfSym(value, tf);
    }
    if (name === 'data' && at === 'azurerm_client_config.current.tenant_id') return ref('tenantId');
    if (name === 'data' && at === 'azurerm_client_config.current.subscription_id') return ref('hostSubscription');
    const resource = tf.byAddress.get(`${name}.${path[0]}`);
    if (!resource) throw new Error(`The module reads ${name}.${path[0]}, which it does not declare`);
    // A counted resource is read as its first (and only) instance.
    const rest = typeof path[1] === 'number' && resource.block.body.attributes.has('count') ? path.slice(2) : path.slice(1);
    const attribute = rest.join('.').replace(/\.(\d+)/g, '[$1]');
    if (attribute === 'id') return ref(`${resource.kind}.id`);
    const own = rest.length === 1 ? resource.block.body.attributes.get(attribute) : undefined;
    if (own) return tfSym(own, tf);
    const known = TF_ATTRIBUTES[`${resource.type}.${attribute}`];
    if (!known) throw new Error(`The module reads ${name}.${path[0]}.${attribute}, which the comparison does not know`);
    return ref(known);
}

/** The value at a path of arguments and nested blocks, e.g. site_config.minimum_tls_version. */
function tfAt(block: Block, path: string): Expr | undefined {
    const segments = path.split('.');
    let body = block.body;
    for (const segment of segments.slice(0, -1)) {
        const nested = body.blocks.find(b => b.type === segment);
        if (nested) {
            body = nested.body;
            continue;
        }
        // An argument holding an object (azapi's body) is read through.
        const value = body.attributes.get(segment);
        if (value?.kind !== 'object') return undefined;
        const object: Body = { attributes: new Map(), blocks: [] };
        for (const item of value.items) {
            if (item.key.kind === 'literal' && typeof item.key.value === 'string') object.attributes.set(item.key.value, item.value);
        }
        body = object;
    }
    return body.attributes.get(segments[segments.length - 1] as string);
}

function tfResourceRefs(e: Expr, tf: TfInstall, into: Set<string>) {
    const walk = (node: Expr): void => {
        switch (node.kind) {
            case 'variable': return;
            case 'attr':
            case 'index': {
                const { root, path } = chain(node);
                if (root.kind === 'variable') {
                    const resource = tf.byAddress.get(`${root.name}.${path[0]}`);
                    if (resource) into.add(tfIdentity(resource, tf));
                    if (root.name === 'local' && typeof path[0] === 'string' && !['install_id', 'token_version'].includes(path[0])) {
                        const local = tf.locals.get(path[0]);
                        if (local) walk(local);
                    }
                    return;
                }
                walk(root);
                return;
            }
            case 'literal': return;
            case 'template': for (const part of node.parts) if (typeof part !== 'string') walk(part); return;
            case 'conditional': walk(node.condition); walk(node.then); walk(node.else); return;
            case 'binary': walk(node.left); walk(node.right); return;
            case 'unary': walk(node.operand); return;
            case 'tuple': for (const item of node.items) walk(item); return;
            case 'object': for (const item of node.items) { walk(item.key); walk(item.value); } return;
            case 'call': for (const a of node.args) walk(a); return;
            case 'for': walk(node.collection); return;
        }
    };
    walk(e);
}

function tfBodyRefs(body: Body, tf: TfInstall, into: Set<string>) {
    for (const [name, value] of body.attributes) {
        if (name === 'depends_on' && value.kind === 'tuple') {
            for (const item of value.items) {
                const { root, path } = chain(item);
                const resource = root.kind === 'variable' ? tf.byAddress.get(`${root.name}.${path[0]}`) : undefined;
                if (!resource) throw new Error('depends_on names a resource the module does not declare');
                into.add(tfIdentity(resource, tf));
            }
        } else {
            tfResourceRefs(value, tf, into);
        }
    }
    for (const nested of body.blocks) tfBodyRefs(nested.body, tf, into);
}

// ---------------------------------------------------------------- identities and facets

/** How a resource is told apart from others of its kind: role assignments by role and scope, the rest by kind. */
function roleAssignmentIdentity(role: Sym, scope: Sym): string {
    return `roleAssignment ${show(role)} at ${show(scope)}`;
}

function armScopeOf(r: ArmResource): Sym {
    const scope = r.raw['scope'];
    if (typeof scope === 'string') return armValue(scope, r.scope);
    if (r.scope.managementGroupId) return r.scope.managementGroupId;
    throw new Error(`The ${r.type} has no scope the comparison can read`);
}

function armIdentity(r: ArmResource): string {
    if (r.kind === 'roleAssignment') return roleAssignmentIdentity(armValue(jsonAt(r.raw, 'properties.roleDefinitionId') as Json, r.scope), armScopeOf(r));
    return r.kind ?? (ARM_ONLY_TYPES[r.type] as string);
}

function tfIdentity(r: TfResource, tf: TfInstall): string {
    if (r.kind === 'roleAssignment') {
        return roleAssignmentIdentity(tfSym(r.block.body.attributes.get('role_definition_id') as Expr, tf), tfSym(r.block.body.attributes.get('scope') as Expr, tf));
    }
    return r.kind;
}

function symKinds(s: Sym, into: Set<string>) {
    if (s.k === 'ref') {
        const kind = s.name.split('.')[0] as string;
        if ((KINDS as readonly string[]).includes(kind)) into.add(kind);
        if (kind === 'policyEvaluationRole') into.add('roleDefinition');
    } else if (s.k === 'fn') {
        for (const a of s.args) symKinds(a, into);
    } else if (s.k === 'list') {
        for (const item of s.items) symKinds(item, into);
    } else if (s.k === 'obj') {
        for (const [, value] of s.entries) symKinds(value, into);
    }
}

/** What an ARM resource needs: what it lists in dependsOn, and what its properties reference. */
function armNeeds(r: ArmResource, all: ArmResource[]): Set<string> {
    const needs = new Set<string>();
    for (const dependency of (r.raw['dependsOn'] ?? []) as string[]) {
        const expr = parseArmExpression(dependency.slice(1, -1));
        if (expr.t === 'call' && expr.name === 'extensionResourceId' && argString(expr.args[1], 'extensionResourceId()') === 'Microsoft.Authorization/roleAssignments') {
            const name = renderArm(expr.args[2] as ArmExpr);
            const assignment = all.find(other => other.scope === r.scope && other.kind === 'roleAssignment'
                && renderArm(parseArmExpression((other.raw['name'] as string).slice(1, -1))) === name);
            if (!assignment) throw new Error(`A dependency on a role assignment the template does not declare: ${dependency}`);
            needs.add(armIdentity(assignment));
        } else if (expr.t === 'call' && (expr.name === 'resourceId' || expr.name === 'extensionResourceId')) {
            const type = argString(expr.args[expr.name === 'resourceId' ? 0 : 1], 'dependsOn');
            needs.add(ARM_ONLY_TYPES[type] ?? armKindOf(type, 'dependsOn'));
        } else {
            throw new Error(`A dependency the comparison does not read: ${dependency}`);
        }
    }
    const { name: _name, dependsOn: _dependsOn, ...rest } = r.raw;
    symKinds(armValue(rest, r.scope), needs);
    if (r.kind === 'roleAssignment' || r.kind === 'roleDefinition') {
        // The scope a role assignment is made at is a resource it needs, as azurerm's scope argument makes it one.
        symKinds(armScopeOf(r), needs);
    }
    return needs;
}

type Getter<R> = (r: R) => Sym | undefined;
interface Facet {
    what: string;
    arm: Getter<ArmResource>;
    tf: (r: TfResource, tf: TfInstall) => Sym | undefined;
}

const at = (path: string): Getter<ArmResource> => r => {
    const raw = jsonAt(r.raw, path);
    return raw === undefined ? undefined : armValue(raw, r.scope);
};
const arg = (path: string) => (r: TfResource, tf: TfInstall): Sym | undefined => {
    const expr = tfAt(r.block, path);
    return expr === undefined ? undefined : tfSym(expr, tf);
};
/** A Terraform value written differently: true for "Enabled", "private" for "None" and so on. */
const mapped = (path: string, values: Array<[string | number | boolean, string | number | boolean]>) => (r: TfResource, tf: TfInstall): Sym | undefined => {
    const value = arg(path)(r, tf);
    if (value?.k !== 'lit') return value;
    const match = values.find(([, terraform]) => terraform === value.v);
    return match ? lit(match[0]) : value;
};
const notArg = (path: string) => (r: TfResource, tf: TfInstall): Sym | undefined => {
    const value = arg(path)(r, tf);
    return value?.k === 'lit' && typeof value.v === 'boolean' ? lit(!value.v) : value;
};
/** A child's full name as the template writes it, "<parent>/<child>". */
const childName = (parentAttribute: string, between: string) => (r: TfResource, tf: TfInstall): Sym | undefined => {
    const parent = tfAt(r.block, parentAttribute);
    const name = arg('name')(r, tf);
    if (!parent || !name) return undefined;
    const { root, path } = chain(parent);
    const parentResource = root.kind === 'variable' ? tf.byAddress.get(`${root.name}.${path[0]}`) : undefined;
    if (!parentResource || path[1] !== 'id') throw new Error(`${r.type}.${r.name}.${parentAttribute} must be a resource's id`);
    return concat([tfSym(parentResource.block.body.attributes.get('name') as Expr, tf), lit(between), name]);
};
/** A setting Resource Manager or azurerm decides without an argument, written down so both sides say it. */
const always = (value: string | boolean): (() => Sym) => () => lit(value);

const LOCATION: Facet = { what: 'location', arm: at('location'), tf: arg('location') };

const FACETS: Record<Kind, Facet[]> = {
    resourceGroup: [
        { what: 'name', arm: at('name'), tf: arg('name') },
        LOCATION
    ],
    workspace: [
        { what: 'name', arm: at('name'), tf: arg('name') },
        LOCATION,
        { what: 'sku', arm: at('properties.sku.name'), tf: arg('sku') },
        { what: 'retention', arm: at('properties.retentionInDays'), tf: arg('retention_in_days') }
    ],
    insights: [
        { what: 'name', arm: at('name'), tf: arg('name') },
        LOCATION,
        { what: 'application type', arm: at('properties.Application_Type'), tf: arg('application_type') },
        { what: 'workspace', arm: at('properties.WorkspaceResourceId'), tf: arg('workspace_id') },
        { what: 'local authentication disabled', arm: at('properties.DisableLocalAuth'), tf: notArg('local_authentication_enabled') }
    ],
    storage: [
        { what: 'name', arm: at('name'), tf: arg('name') },
        LOCATION,
        { what: 'kind', arm: at('kind'), tf: arg('account_kind') },
        {
            what: 'sku', arm: at('sku.name'), tf: (r, tf) => {
                const tier = arg('account_tier')(r, tf);
                const replication = arg('account_replication_type')(r, tf);
                return tier && replication ? concat([tier, lit('_'), replication]) : undefined;
            }
        },
        { what: 'access tier', arm: at('properties.accessTier'), tf: arg('access_tier') },
        { what: 'public blob access', arm: at('properties.allowBlobPublicAccess'), tf: arg('allow_nested_items_to_be_public') },
        { what: 'cross-tenant replication', arm: at('properties.allowCrossTenantReplication'), tf: arg('cross_tenant_replication_enabled') },
        { what: 'shared key access', arm: at('properties.allowSharedKeyAccess'), tf: arg('shared_access_key_enabled') },
        { what: 'OAuth by default', arm: at('properties.defaultToOAuthAuthentication'), tf: arg('default_to_oauth_authentication') },
        { what: 'minimum TLS', arm: at('properties.minimumTlsVersion'), tf: arg('min_tls_version') },
        { what: 'HTTPS only', arm: at('properties.supportsHttpsTrafficOnly'), tf: arg('https_traffic_only_enabled') },
        { what: 'public network access', arm: at('properties.publicNetworkAccess'), tf: arg('public_network_access') },
        { what: 'network default action', arm: at('properties.networkAcls.defaultAction'), tf: arg('network_rules.default_action') },
        {
            what: 'network bypass', arm: at('properties.networkAcls.bypass'), tf: (r, tf) => {
                // A comma-separated string in the template, a list in azurerm.
                const value = arg('network_rules.bypass')(r, tf);
                return value?.k === 'list' && value.items.every(item => item.k === 'lit') ? lit(value.items.map(item => (item as { v: unknown }).v).join(',')) : value;
            }
        }
    ],
    container: [
        { what: 'name', arm: at('name'), tf: childName('storage_account_id', '/default/') },
        { what: 'public access', arm: at('properties.publicAccess'), tf: mapped('container_access_type', [['None', 'private']]) }
    ],
    table: [{ what: 'name', arm: at('name'), tf: childName('storage_account_id', '/default/') }],
    queue: [{ what: 'name', arm: at('name'), tf: childName('storage_account_id', '/default/') }],
    vault: [
        { what: 'name', arm: at('name'), tf: arg('name') },
        LOCATION,
        { what: 'tenant', arm: at('properties.tenantId'), tf: arg('tenant_id') },
        { what: 'sku', arm: at('properties.sku.name'), tf: arg('sku_name') },
        { what: 'RBAC authorization', arm: at('properties.enableRbacAuthorization'), tf: arg('rbac_authorization_enabled') },
        // Soft delete cannot be switched off on a new vault, so azurerm has no argument for it.
        { what: 'soft delete', arm: at('properties.enableSoftDelete'), tf: always(true) },
        { what: 'soft delete retention', arm: at('properties.softDeleteRetentionInDays'), tf: arg('soft_delete_retention_days') },
        // Resource Manager refuses enablePurgeProtection: false, so the template leaves it out.
        { what: 'purge protection', arm: r => at('properties.enablePurgeProtection')(r) ?? lit(false), tf: arg('purge_protection_enabled') },
        { what: 'public network access', arm: at('properties.publicNetworkAccess'), tf: mapped('public_network_access_enabled', [['Enabled', true], ['Disabled', false]]) },
        { what: 'network default action', arm: at('properties.networkAcls.defaultAction'), tf: arg('network_acls.default_action') },
        { what: 'network bypass', arm: at('properties.networkAcls.bypass'), tf: arg('network_acls.bypass') }
    ],
    secret: [
        { what: 'name', arm: at('name'), tf: childName('parent_id', '/') },
        { what: 'API version', arm: at('apiVersion'), tf: (r, tf) => lit(String((tfSym(tfAt(r.block, 'type') as Expr, tf) as { v: string }).v).split('@')[1] ?? '') },
        { what: 'content type', arm: at('properties.contentType'), tf: arg('body.properties.contentType') },
        { what: 'value', arm: at('properties.value'), tf: arg('sensitive_body.properties.value') }
    ],
    vaultAudit: [
        { what: 'name', arm: at('name'), tf: arg('name') },
        { what: 'target', arm: r => armScopeOf(r), tf: arg('target_resource_id') },
        { what: 'workspace', arm: at('properties.workspaceId'), tf: arg('log_analytics_workspace_id') },
        {
            what: 'logs', arm: at('properties.logs'), tf: (r, tf) => ({
                k: 'list', items: r.block.body.blocks.filter(b => b.type === 'enabled_log').map(b => ({
                    k: 'obj', entries: [['categoryGroup', tfSym(b.body.attributes.get('category_group') as Expr, tf)], ['enabled', lit(true)]]
                }) as Sym)
            })
        }
    ],
    plan: [
        { what: 'name', arm: at('name'), tf: arg('name') },
        LOCATION,
        { what: 'sku', arm: at('sku.name'), tf: arg('sku_name') },
        { what: 'Linux', arm: at('properties.reserved'), tf: mapped('os_type', [[true, 'Linux'], [false, 'Windows']]) }
    ],
    site: [
        { what: 'name', arm: at('name'), tf: arg('name') },
        LOCATION,
        { what: 'plan', arm: at('properties.serverFarmId'), tf: arg('service_plan_id') },
        { what: 'identity', arm: at('identity.type'), tf: arg('identity.type') },
        { what: 'HTTPS only', arm: at('properties.httpsOnly'), tf: arg('https_only') },
        { what: 'public network access', arm: at('properties.publicNetworkAccess'), tf: mapped('public_network_access_enabled', [['Enabled', true], ['Disabled', false]]) },
        { what: 'minimum TLS', arm: at('properties.siteConfig.minTlsVersion'), tf: arg('site_config.minimum_tls_version') },
        { what: 'HTTP/2', arm: at('properties.siteConfig.http20Enabled'), tf: arg('site_config.http2_enabled') },
        { what: 'FTP', arm: at('properties.siteConfig.ftpsState'), tf: () => undefined },
        {
            what: 'basic publishing authentication', arm: r => {
                const policy = r.scope.template['resources'] as JsonObject[];
                const scm = policy.find(p => p['type'] === 'Microsoft.Web/sites/basicPublishingCredentialsPolicies');
                return scm ? armValue(jsonAt(scm, 'properties.allow') as Json, r.scope) : undefined;
            }, tf: arg('webdeploy_publish_basic_authentication_enabled')
        },
        { what: 'deployment storage type', arm: at('properties.functionAppConfig.deployment.storage.type'), tf: arg('storage_container_type') },
        { what: 'deployment storage', arm: at('properties.functionAppConfig.deployment.storage.value'), tf: arg('storage_container_endpoint') },
        { what: 'deployment storage authentication', arm: at('properties.functionAppConfig.deployment.storage.authentication.type'), tf: arg('storage_authentication_type') },
        { what: 'maximum instances', arm: at('properties.functionAppConfig.scaleAndConcurrency.maximumInstanceCount'), tf: arg('maximum_instance_count') },
        { what: 'instance memory', arm: at('properties.functionAppConfig.scaleAndConcurrency.instanceMemoryMB'), tf: arg('instance_memory_in_mb') },
        { what: 'runtime', arm: at('properties.functionAppConfig.runtime.name'), tf: arg('runtime_name') },
        { what: 'runtime version', arm: at('properties.functionAppConfig.runtime.version'), tf: arg('runtime_version') }
    ],
    roleAssignment: [],
    roleDefinition: [],
    codeDeployment: [
        {
            what: 'extension', arm: r => {
                const name = armValue(r.raw['name'] as Json, r.scope);
                const last = name.k === 'fn' ? name.args[name.args.length - 1] : name;
                if (last?.k !== 'lit' || typeof last.v !== 'string') throw new Error('The extension\'s name must end in a literal');
                return concat([ref('site.id'), lit(`/extensions/${last.v.split('/').pop()}`)]);
            }, tf: arg('resource_id')
        },
        { what: 'API version', arm: at('apiVersion'), tf: (r, tf) => lit(String((tfSym(tfAt(r.block, 'type') as Expr, tf) as { v: string }).v).split('@')[1] ?? '') },
        // Resource Manager creates and updates a resource with PUT.
        { what: 'method', arm: always('PUT'), tf: arg('method') },
        { what: 'package', arm: at('properties.packageUri'), tf: arg('body.properties.packageUri') },
        { what: 'remote build', arm: at('properties.remoteBuild'), tf: arg('body.properties.remoteBuild') }
    ],
    enrollment: [
        { what: 'name', arm: at('name'), tf: arg('name') },
        LOCATION,
        { what: 'Azure CLI version', arm: at('properties.azCliVersion'), tf: arg('version') },
        { what: 'timeout', arm: at('properties.timeout'), tf: arg('timeout') },
        { what: 'retention', arm: at('properties.retentionInterval'), tf: arg('retention_interval') },
        { what: 'cleanup', arm: at('properties.cleanupPreference'), tf: arg('cleanup_preference') },
        // The module's tag is a hash of the enrollment inputs, which the test checks on its own.
        { what: 'when it runs again', arm: at('properties.forceUpdateTag'), tf: r => tfAt(r.block, 'force_update_tag') ? ref('hash of the enrollment inputs') : undefined },
        {
            what: 'environment', arm: at('properties.environmentVariables'), tf: (r, tf) => ({
                k: 'list', items: r.block.body.blocks.filter(b => b.type === 'environment_variable').map(b => ({
                    k: 'obj', entries: [['name', tfSym(b.body.attributes.get('name') as Expr, tf)], ['value', tfSym(b.body.attributes.get('value') as Expr, tf)]]
                }) as Sym)
            })
        },
        { what: 'script', arm: at('properties.scriptContent'), tf: arg('script_content') }
    ]
};

/**
 * Where the installs differ on purpose. Each entry must still occur, so the list cannot outlive
 * the difference it explains.
 */
export const ACCEPTED: Record<string, string> = {
    // A Bicep template deployed at a management group knows that group and its location; a
    // Terraform module knows neither, so the module asks for both.
    'input managementGroupId: default is <deploymentManagementGroup> in the template, (none) in the module': 'The module cannot know the management group it is applied for.',
    'input location: default is <deploymentLocation> in the template, (none) in the module': 'The module cannot know a deployment location.',
    // Messages name the install's setting (a template parameter or a module input).
    'site app setting INSTALLED_WITH: "bicep" in the template, "terraform" in the module': 'The connector names the setting to change in the install the customer used.',
    // ftpsState is the template's way of saying no FTP; Flex Consumption apps offer no FTP at all,
    // and azurerm's Flex Consumption resource has no such argument.
    'site FTP: "Disabled" in the template, (none) in the module': 'Flex Consumption has no FTP; only the template can write the setting.',
    // A deployment script runs when forceUpdateTag changes: the template passes utcNow() so every
    // deployment enrolls (the connector does nothing for a token it already used); Terraform plans
    // must be stable, so the module changes it only when an enrollment input changes.
    'enrollment when it runs again: <utcNow> in the template, <hash of the enrollment inputs> in the module': 'A Terraform plan must not change on every run.'
};

// ---------------------------------------------------------------- the comparison

function variableFacts(body: Body, tf: TfInstall): Record<string, string> {
    const facts: Record<string, string> = {};
    const type = body.attributes.get('type');
    const typeName = type?.kind === 'variable' ? type.name : type?.kind === 'call' ? `${type.name}(${(type.args[0] as { name?: string }).name})` : 'string';
    facts['type'] = ({ string: 'string', number: 'int', bool: 'bool', 'list(string)': 'array' } as Record<string, string>)[typeName] ?? typeName;
    if (body.attributes.get('sensitive')?.kind === 'literal' && (body.attributes.get('sensitive') as { value: unknown }).value === true) facts['type'] = `secure${facts['type']}`;
    const defaultValue = body.attributes.get('default');
    facts['default'] = defaultValue ? show(tfSym(defaultValue, tf)) : '(none)';
    for (const validation of body.blocks.filter(b => b.type === 'validation')) {
        const condition = validation.body.attributes.get('condition') as Expr;
        // contains([...], var.x): the allowed values.
        if (condition.kind === 'call' && condition.name === 'contains') {
            facts['allowed'] = show(tfSym(condition.args[0] as Expr, tf));
            continue;
        }
        // Ranges: var.x >= a && var.x <= b, or length(var.x) for strings; a whole-number check alongside is the int type.
        const bounds: Expr[] = [];
        const split = (e: Expr) => {
            if (e.kind === 'binary' && e.op === '&&') {
                split(e.left);
                split(e.right);
            } else {
                bounds.push(e);
            }
        };
        split(condition);
        let read = false;
        for (const bound of bounds) {
            if (bound.kind !== 'binary' || bound.right.kind !== 'literal') continue;
            const isLength = bound.left.kind === 'call' && bound.left.name === 'length';
            if (bound.op === '>=') facts[isLength ? 'minLength' : 'minValue'] = String(bound.right.value);
            if (bound.op === '<=') facts[isLength ? 'maxLength' : 'maxValue'] = String(bound.right.value);
            read = read || bound.op === '>=' || bound.op === '<=';
        }
        // A pattern (can(regex(...))) has no counterpart in a template parameter: Bicep has no
        // pattern constraint, and the connector checks each value when it starts.
        if (!read && !(condition.kind === 'call' && condition.name === 'can') && !(condition.kind === 'call' && condition.name === 'alltrue')) {
            throw new Error('A validation the comparison does not read');
        }
    }
    return facts;
}

function parameterFacts(declared: JsonObject, scope: ArmScope): Record<string, string> {
    const facts: Record<string, string> = {};
    facts['type'] = String(declared['type']).toLowerCase();
    facts['default'] = 'defaultValue' in declared ? show(armValue(declared['defaultValue'] as Json, scope)) : '(none)';
    if (declared['allowedValues']) facts['allowed'] = show(armValue(declared['allowedValues'] as Json, scope));
    for (const key of ['minValue', 'maxValue', 'minLength', 'maxLength']) if (key in declared) facts[key] = String(declared[key]);
    return facts;
}

export interface DriftInput {
    /** template/connector.json */
    template: string;
    /** terraform/*.tf by file name */
    module: Record<string, string>;
    /** Reads a file by its path relative to terraform/, for file(). */
    readFile: (path: string) => string;
}

/** Every difference between the two installs that is not in ACCEPTED, and every entry of ACCEPTED that no longer occurs. */
export function installDrift(input: DriftInput): string[] {
    const arm = readArm(input.template);
    const tf = readTf(input.module, input.readFile);
    const differences: string[] = [];
    const outerScope: ArmScope = { template: JSON.parse(input.template) as JsonObject, params: {}, managementGroupId: null, deployments: new Map() };

    // Inputs.
    const terraformInputs = new Set(tf.variables.keys());
    for (const [name, declared] of Object.entries(arm.parameters)) {
        const mapped = PARAMETERS[name];
        if (typeof mapped !== 'string') continue;
        terraformInputs.delete(mapped);
        const variable = tf.variables.get(mapped);
        if (!variable) {
            differences.push(`input ${name}: the module has no input ${mapped}`);
            continue;
        }
        const left = parameterFacts(declared as JsonObject, outerScope);
        const right = variableFacts(variable, tf);
        for (const fact of new Set([...Object.keys(left), ...Object.keys(right)])) {
            if (left[fact] !== right[fact]) differences.push(`input ${name}: ${fact} is ${left[fact] ?? '(none)'} in the template, ${right[fact] ?? '(none)'} in the module`);
        }
    }
    for (const name of terraformInputs) differences.push(`input ${name}: only the module has it`);

    // Outputs.
    const terraformOutputs = new Set(tf.outputs.keys());
    for (const [name, value] of arm.outputs) {
        const mapped = OUTPUTS[name];
        const output = mapped ? tf.outputs.get(mapped) : undefined;
        if (!mapped || !output) {
            differences.push(`output ${name}: the module has no counterpart`);
            continue;
        }
        terraformOutputs.delete(mapped);
        const left = show(value);
        const right = show(tfSym(output, tf));
        if (left !== right) differences.push(`output ${name}: ${left} in the template, ${right} in the module`);
    }
    for (const name of terraformOutputs) differences.push(`output ${name}: only the module has it`);

    // Which resources exist, and under which condition.
    const armResources = arm.resources.filter((r): r is ArmResource & { kind: Kind } => r.kind !== null);
    const armById = new Map<string, ArmResource & { kind: Kind }>();
    for (const r of armResources) {
        const id = armIdentity(r);
        if (armById.has(id)) throw new Error(`The template has two resources the comparison cannot tell apart: ${id}`);
        armById.set(id, r);
    }
    const tfById = new Map<string, TfResource>();
    for (const r of tf.resources) {
        const id = tfIdentity(r, tf);
        if (tfById.has(id)) throw new Error(`The module has two resources the comparison cannot tell apart: ${id}`);
        tfById.set(id, r);
    }
    for (const id of armById.keys()) if (!tfById.has(id)) differences.push(`${id}: only the template creates it`);
    for (const id of tfById.keys()) if (!armById.has(id)) differences.push(`${id}: only the module creates it`);

    for (const [id, a] of armById) {
        const t = tfById.get(id);
        if (!t) continue;
        const armCondition = a.raw['condition'] === undefined ? 'always' : show(armValue(a.raw['condition'] as Json, a.scope));
        const count = t.block.body.attributes.get('count');
        let tfCondition = 'always';
        if (count) {
            const c = tfSym(count, tf);
            if (c.k !== 'fn' || c.name !== 'if' || show(c.args[1] as Sym) !== '1' || show(c.args[2] as Sym) !== '0') throw new Error(`${t.type}.${t.name}: count must be <condition> ? 1 : 0`);
            tfCondition = show(c.args[0] as Sym);
        }
        if (armCondition !== tfCondition) differences.push(`${id} condition: ${armCondition} in the template, ${tfCondition} in the module`);

        for (const facet of FACETS[a.kind]) {
            const left = facet.arm(a);
            const right = facet.tf(t, tf);
            const leftText = left ? show(left) : '(none)';
            const rightText = right ? show(right) : '(none)';
            if (leftText !== rightText) differences.push(`${id} ${facet.what}: ${leftText} in the template, ${rightText} in the module`);
        }

        // What each resource needs (what it waits for).
        const armSide = armNeeds(a, arm.resources);
        const tfSide = new Set<string>();
        tfBodyRefs(t.block.body, tf, tfSide);
        for (const side of [armSide, tfSide]) {
            side.delete(id);
            side.delete(a.kind);
            // The resource group: a nested deployment's in the template, an argument in the module.
            side.delete('resourceGroup');
        }
        const left = [...armSide].sort().join(', ');
        const right = [...tfSide].sort().join(', ');
        if (left !== right) differences.push(`${id} needs: ${left || '(nothing)'} in the template, ${right || '(nothing)'} in the module`);
    }

    // Role assignments and definitions, field by field.
    for (const [id, a] of armById) {
        const t = tfById.get(id);
        if (!t) continue;
        const fields: Array<[string, Sym | undefined, Sym | undefined]> = [];
        if (a.kind === 'roleAssignment') {
            fields.push(
                ['principal', at('properties.principalId')(a), arg('principal_id')(t, tf)],
                ['principal type', at('properties.principalType')(a), arg('principal_type')(t, tf)],
                ['description', at('properties.description')(a), arg('description')(t, tf)]
            );
        } else if (a.kind === 'roleDefinition') {
            const permissions = t.block.body.blocks.filter(b => b.type === 'permissions').map(b => ({
                k: 'obj', entries: [['actions', tfSym(b.body.attributes.get('actions') as Expr, tf)], ['notActions', tfSym(b.body.attributes.get('not_actions') as Expr, tf)]]
            }) as Sym);
            fields.push(
                ['role name', at('properties.roleName')(a), arg('name')(t, tf)],
                ['description', at('properties.description')(a), arg('description')(t, tf)],
                ['type', at('properties.type')(a), lit('CustomRole')],
                ['permissions', at('properties.permissions')(a), { k: 'list', items: permissions }],
                ['assignable scopes', at('properties.assignableScopes')(a), arg('assignable_scopes')(t, tf)],
                ['scope', armScopeOf(a), arg('scope')(t, tf)]
            );
        }
        for (const [what, left, right] of fields) {
            const leftText = left ? show(left) : '(none)';
            const rightText = right ? show(right) : '(none)';
            if (leftText !== rightText) differences.push(`${id} ${what}: ${leftText} in the template, ${rightText} in the module`);
        }
    }

    // App settings.
    const site = arm.resources.find(r => r.kind === 'site');
    const tfSite = tf.resources.find(r => r.kind === 'site');
    if (site && tfSite) {
        const left = new Map<string, string>();
        for (const setting of jsonAt(site.raw, 'properties.siteConfig.appSettings') as JsonObject[]) {
            left.set(setting['name'] as string, show(armValue(setting['value'] as Json, site.scope)));
        }
        const right = new Map<string, string>();
        const settings = tfSym(tfSite.block.body.attributes.get('app_settings') as Expr, tf);
        if (settings.k !== 'obj') throw new Error('app_settings must be an object');
        for (const [name, value] of settings.entries) right.set(name, show(value));
        // azurerm writes the Application Insights connection string into the app settings from site_config.
        const insights = tfAt(tfSite.block, 'site_config.application_insights_connection_string');
        if (insights) right.set('APPLICATIONINSIGHTS_CONNECTION_STRING', show(tfSym(insights, tf)));
        for (const name of new Set([...left.keys(), ...right.keys()])) {
            if (left.get(name) !== right.get(name)) differences.push(`site app setting ${name}: ${left.get(name) ?? '(none)'} in the template, ${right.get(name) ?? '(none)'} in the module`);
        }
    }

    const unexplained = differences.filter(d => !(d in ACCEPTED));
    const gone = Object.keys(ACCEPTED).filter(d => !differences.includes(d)).map(d => `no longer differs, so remove it from ACCEPTED: ${d}`);
    return [...unexplained, ...gone];
}

/** The app settings the template gives the Function App, by name. */
export function templateAppSettingNames(template: string): string[] {
    const arm = readArm(template);
    const site = arm.resources.find(r => r.kind === 'site');
    if (!site) throw new Error('The template has no Function App');
    return (jsonAt(site.raw, 'properties.siteConfig.appSettings') as JsonObject[]).map(s => s['name'] as string);
}
