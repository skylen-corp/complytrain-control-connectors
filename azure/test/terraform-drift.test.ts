/**
 * The Terraform module (terraform/) installs exactly what the Bicep template does, as compiled to
 * template/connector.json: the same resources under the same conditions, the same properties and
 * app settings, the same role assignments and role definition, the same inputs and the outputs the
 * install contract names. Both are read as written, without Terraform, Azure or credentials
 * (test/support/install-drift.ts).
 *
 * That connector.json is what connector.bicep compiles to, and the Terraform and Bicep linters,
 * are checked by scripts/static-checks.sh.
 */

import { strict as assert } from 'node:assert';
import { readFileSync, readdirSync } from 'node:fs';
import { describe, it } from 'node:test';
import { HclError, parseHcl, type Expr } from './support/hcl.ts';
import { installDrift, templateAppSettingNames, type DriftInput } from './support/install-drift.ts';

const TEMPLATE = readFileSync(new URL('../template/connector.json', import.meta.url), 'utf8');
const MODULE_DIR = new URL('../terraform/', import.meta.url);
const MODULE: Record<string, string> = Object.fromEntries(readdirSync(MODULE_DIR).filter(f => f.endsWith('.tf')).sort()
    .map(f => [f, readFileSync(new URL(f, MODULE_DIR), 'utf8')]));
const readFile = (path: string) => readFileSync(new URL(path, MODULE_DIR), 'utf8');
const INSTALLS: DriftInput = { template: TEMPLATE, module: MODULE, readFile };

/** The source with `from` replaced by `to`; `from` must occur exactly once, so a mutation never silently misses. */
function mutate(source: string, from: string, to: string): string {
    assert.equal(source.split(from).length - 1, 1, `"${from}" must occur exactly once`);
    return source.replace(from, to);
}

describe('the Terraform module and the Bicep template', () => {
    it('install the same resources, properties, app settings, roles, inputs and outputs', () => {
        assert.ok(Object.keys(MODULE).length >= 6, 'the module\'s files were found');
        assert.deepEqual(installDrift(INSTALLS), []);
    });

    it('give the Function App every setting the connector reads, and nothing it does not', () => {
        const settings = templateAppSettingNames(TEMPLATE).sort();
        const environment = readFileSync(new URL('../src/environment.ts', import.meta.url), 'utf8');
        const entry = readFileSync(new URL('../src/index.ts', import.meta.url), 'utf8');
        const read = new Set([
            ...[...environment.matchAll(/env(?:, |\[)'([A-Z][A-Z0-9_]+)'/g)].map(m => m[1] as string),
            // Bindings resolved by the Functions host from app settings, e.g. '%TICK_SCHEDULE%'.
            ...[...entry.matchAll(/'%([A-Z][A-Z0-9_]+)%'/g)].map(m => m[1] as string)
        ]);
        // Azure sets WEBSITE_HOSTNAME on every Function App.
        read.delete('WEBSITE_HOSTNAME');
        // Read by the Functions host itself: the storage it runs on, and Application Insights with the app's identity.
        const host = ['AzureWebJobsStorage__accountName', 'APPLICATIONINSIGHTS_CONNECTION_STRING', 'APPLICATIONINSIGHTS_AUTHENTICATION_STRING'];
        assert.ok(read.size >= 15, `the settings the connector reads were found (${[...read].join(', ')})`);
        assert.deepEqual(settings, [...read, ...host].sort());
    });

    it('enroll again from Terraform exactly when the token, API address, producer code or trigger mode changes', () => {
        const script = parseHcl(MODULE['enrollment.tf'] as string, 'enrollment.tf').blocks
            .find(b => b.type === 'resource' && b.labels[0] === 'azurerm_resource_deployment_script_azure_cli');
        const tag = script?.body.attributes.get('force_update_tag');
        const names: string[] = [];
        const walk = (e: Expr): void => {
            if (e.kind === 'attr' && e.object.kind === 'variable') names.push(`${e.object.name}.${e.name}`);
            else if (e.kind === 'call') e.args.forEach(walk);
            else if (e.kind === 'tuple') e.items.forEach(walk);
            else assert.fail(`force_update_tag holds a ${e.kind} the test does not read`);
        };
        assert.ok(tag, 'the deployment script has a force_update_tag');
        walk(tag);
        assert.deepEqual(names.sort(), ['local.token_version', 'var.api_url', 'var.producer_code', 'var.trigger_mode']);
    });

    it('point the template\'s default package at this release', () => {
        const version = (JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')) as { version: string }).version;
        const template = JSON.parse(TEMPLATE) as { parameters: { packageUri: { defaultValue: string } } };
        assert.equal(template.parameters.packageUri.defaultValue, `https://complytrainconnectors.blob.core.windows.net/azure/${version}/released-package.zip`);
        assert.match(MODULE['variables.tf'] as string, new RegExp(`default {5}= "https://complytrainconnectors\\.blob\\.core\\.windows\\.net/azure/${version.replace(/\./g, '\\.')}/released-package\\.zip"`));
    });
});

describe('the drift test notices a difference', () => {
    const cases: Array<{ what: string; template?: [string, string]; module?: [string, string, string]; expect: RegExp }> = [
        {
            what: 'an app setting value that differs',
            module: ['function.tf', '"0 */1 * * * *" : "0 */15 * * * *"', '"0 */5 * * * *" : "0 */15 * * * *"'],
            expect: /^site app setting TICK_SCHEDULE: if\(eq\(var\.trigger_mode, "poll"\), "0 \*\/1 \* \* \* \*", .* in the template, if\(eq\(var\.trigger_mode, "poll"\), "0 \*\/5/
        },
        {
            what: 'an app setting the module leaves out',
            module: ['function.tf', '    WORK_QUEUE                  = azurerm_storage_queue.work.name\n', ''],
            expect: /^site app setting WORK_QUEUE: "connector-work" in the template, \(none\) in the module$/
        },
        {
            what: 'a role assignment at a wider scope',
            module: ['read-access.tf', 'resource "azurerm_role_assignment" "reader" {\n  scope              = local.management_group_scope', 'resource "azurerm_role_assignment" "reader" {\n  scope              = "/providers/Microsoft.Management/managementGroups/${local.tenant_id}"'],
            expect: /^roleAssignment "\/providers\/Microsoft\.Authorization\/roleDefinitions\/acdd72a7-3385-48ef-bd42-f606fba81ae7" at concat\("\/providers\/Microsoft\.Management\/managementGroups\/", var\.management_group_id\): only the template creates it$/
        },
        {
            what: 'a different built-in role',
            module: ['function.tf', 'roleDefinitions/974c5e8b-45b9-4653-ba55-5f855dd0fb88', 'roleDefinitions/8a0f0c08-91a1-4084-bc3d-661d67233fed'],
            expect: /only the module creates it/
        },
        {
            what: 'another action in the custom role',
            module: ['read-access.tf', 'actions     = ["Microsoft.PolicyInsights/policyStates/triggerEvaluation/action"]', 'actions     = ["Microsoft.PolicyInsights/policyStates/triggerEvaluation/action", "Microsoft.PolicyInsights/remediations/write"]'],
            expect: /^roleDefinition permissions: \[\{actions: \["Microsoft\.PolicyInsights\/policyStates\/triggerEvaluation\/action"\], notActions: \[\]\}\] in the template, \[\{actions: \[.*remediations\/write"\]/
        },
        {
            what: 'a custom role created under another condition',
            module: ['read-access.tf', 'resource "azurerm_role_definition" "policy_evaluation" {\n  count = var.allow_policy_evaluation ? 1 : 0\n', 'resource "azurerm_role_definition" "policy_evaluation" {\n  count = var.trigger_mode == "poll" ? 1 : 0\n'],
            expect: /^roleDefinition condition: var\.allow_policy_evaluation in the template, eq\(var\.trigger_mode, "poll"\) in the module$/
        },
        {
            what: 'an input default that differs',
            module: ['variables.tf', 'default     = 900', 'default     = 600'],
            expect: /^input recheckWaitSeconds: default is 900 in the template, 600 in the module$/
        },
        {
            what: 'an input range that differs',
            module: ['variables.tf', 'var.recheck_wait_seconds >= 60 &&', 'var.recheck_wait_seconds >= 30 &&'],
            expect: /^input recheckWaitSeconds: minValue is 60 in the template, 30 in the module$/
        },
        {
            what: 'allowed values that differ',
            module: ['variables.tf', 'contains(["poll", "webhook"], var.trigger_mode)', 'contains(["poll", "webhook", "push"], var.trigger_mode)'],
            expect: /^input triggerMode: allowed is \["poll", "webhook"\] in the template, \["poll", "webhook", "push"\] in the module$/
        },
        {
            what: 'a token that is not secret in the module',
            module: ['variables.tf', '  sensitive   = true\n', ''],
            expect: /^input enrollmentToken: type is securestring in the template, string in the module$/
        },
        {
            what: 'an input only the module has',
            module: ['variables.tf', 'variable "package_uri" {', 'variable "extra" {\n  type = string\n}\n\nvariable "package_uri" {'],
            expect: /^input extra: only the module has it$/
        },
        {
            what: 'an output that reads something else',
            module: ['outputs.tf', 'value       = azurerm_function_app_flex_consumption.connector.name', 'value       = azurerm_service_plan.connector.id'],
            expect: /^output functionAppName: concat\("ct-connector-", <installId>\) in the template, <plan\.id> in the module$/
        },
        {
            what: 'a resource only the module creates',
            module: ['main.tf', 'resource "azurerm_storage_queue" "work" {', 'resource "azurerm_storage_queue" "extra" {\n  name               = "extra"\n  storage_account_id = azurerm_storage_account.connector.id\n}\n\nresource "azurerm_storage_queue" "work" {'],
            expect: /cannot tell apart: queue/
        },
        {
            what: 'shared keys switched on',
            module: ['main.tf', 'shared_access_key_enabled        = false', 'shared_access_key_enabled        = true'],
            expect: /^storage shared key access: false in the template, true in the module$/
        },
        {
            what: 'purge protection switched on',
            module: ['main.tf', 'purge_protection_enabled      = false', 'purge_protection_enabled      = true'],
            expect: /^vault purge protection: false in the template, true in the module$/
        },
        {
            what: 'local authentication left on',
            module: ['main.tf', 'local_authentication_enabled = false', 'local_authentication_enabled = true'],
            expect: /^insights local authentication disabled: true in the template, false in the module$/
        },
        {
            what: 'a dependency the module drops',
            module: ['function.tf', '  depends_on = [azurerm_role_assignment.blob_data_owner]\n', ''],
            expect: /^codeDeployment needs: roleAssignment concat\("\/subscriptions\/", <hostSubscription>, "\/providers\/Microsoft\.Authorization\/roleDefinitions\/b7e6dc6d-f1e8-4753-8033-0f276bb0955b"\) at <storage\.id>, site in the template, site in the module$/
        },
        {
            what: 'an enrollment that no longer waits for the vault role',
            module: ['enrollment.tf', '    azurerm_role_assignment.secrets_officer,\n', ''],
            expect: /^enrollment needs: .*b86a8fe4-44ce-4948-aee5-eccb2c155cd7.* in the template, (?!.*b86a8fe4).* in the module$/
        },
        {
            what: 'a template with more instances',
            template: ['"maximumInstanceCount": 10', '"maximumInstanceCount": 20'],
            expect: /^site maximum instances: 20 in the template, 10 in the module$/
        },
        {
            what: 'a template whose enrollment script is not template/enroll.sh',
            template: ['--max-time 240', '--max-time 60'],
            expect: /^enrollment script: ".*--max-time 60 .*" in the template, ".*--max-time 240 .*" in the module$/
        },
        {
            what: 'a template app setting with another name',
            template: ['"name": "RECHECK_WAIT_SECONDS"', '"name": "RECHECK_SECONDS"'],
            expect: /^site app setting RECHECK_SECONDS: string\(var\.recheck_wait_seconds\) in the template, \(none\) in the module$/
        },
        {
            what: 'an accepted difference that is gone',
            module: ['function.tf', 'INSTALLED_WITH              = "terraform"', 'INSTALLED_WITH              = "bicep"'],
            expect: /^no longer differs, so remove it from ACCEPTED: site app setting INSTALLED_WITH/
        }
    ];

    for (const c of cases) {
        it(c.what, () => {
            const template = c.template ? mutate(TEMPLATE, c.template[0], c.template[1]) : TEMPLATE;
            const module = c.module ? { ...MODULE, [c.module[0]]: mutate(MODULE[c.module[0]] as string, c.module[1], c.module[2]) } : MODULE;
            let differences: string[];
            try {
                differences = installDrift({ template, module, readFile });
            } catch (error) {
                differences = [(error as Error).message];
            }
            assert.ok(differences.some(d => c.expect.test(d)), `expected a difference matching ${c.expect}, got:\n${differences.join('\n')}`);
        });
    }

    it('refuses a construct it would misread rather than passing it', () => {
        const module = { ...MODULE, 'function.tf': mutate(MODULE['function.tf'] as string, 'COMPLYTRAIN_API_URL                       = var.api_url', 'COMPLYTRAIN_API_URL                       = lower(var.api_url)') };
        assert.throws(() => installDrift({ template: TEMPLATE, module, readFile }), /The function lower\(\) is not read by the comparison/);
        const template = mutate(TEMPLATE, '"[string(parameters(\'recheckWaitSeconds\'))]"', '"[toLower(string(parameters(\'recheckWaitSeconds\')))]"');
        assert.throws(() => installDrift({ template, module: MODULE, readFile }), /The template function toLower\(\) is not read by the comparison/);
        const heredoc = { ...MODULE, 'outputs.tf': `${MODULE['outputs.tf']}\noutput "x" {\n  value = <<EOT\nx\nEOT\n}\n` };
        assert.throws(() => installDrift({ template: TEMPLATE, module: heredoc, readFile }), HclError);
    });
});
