/**
 * The Terraform module (terraform/) installs exactly what the CloudFormation
 * template (template/connector.yaml) does: the same resources under the same
 * conditions, the same properties, the same IAM policy statements, the same
 * inputs and the outputs the install contract names. Both are read as written,
 * without Terraform, AWS or credentials (test/support/install-drift.ts).
 *
 * Its terraform validate, tflint and checkov checks run in CI.
 */

import { strict as assert } from 'node:assert';
import { readFileSync, readdirSync } from 'node:fs';
import { describe, it } from 'node:test';
import * as entryPoints from '../src/index.ts';
import { isEnrollInvocation } from '../src/terraform-enrollment.ts';
import { parseWorkerAction } from '../src/worker.ts';
import { CfnYamlError, parseCfnYaml } from './support/cfn-yaml.ts';
import { HclError, parseHcl } from './support/hcl.ts';
import { installDrift, type DriftHooks } from './support/install-drift.ts';

const TEMPLATE = readFileSync(new URL('../template/connector.yaml', import.meta.url), 'utf8');
const MODULE_DIR = new URL('../terraform/', import.meta.url);
const MODULE: Record<string, string> = Object.fromEntries(readdirSync(MODULE_DIR).filter(f => f.endsWith('.tf')).sort()
    .map(f => [f, readFileSync(new URL(f, MODULE_DIR), 'utf8')]));
const HOOKS: DriftHooks = { isEnrollInvocation, workerAction: parseWorkerAction, entryPoints: entryPoints as Record<string, unknown> };

/** The source with `from` replaced by `to`; `from` must occur exactly once, so a mutation never silently misses. */
function mutate(source: string, from: string, to: string): string {
    assert.equal(source.split(from).length - 1, 1, `"${from}" must occur exactly once`);
    return source.replace(from, to);
}

function moduleWith(file: string, from: string, to: string): Record<string, string> {
    return { ...MODULE, [file]: mutate(MODULE[file] as string, from, to) };
}

describe('the Terraform module and the CloudFormation template', () => {
    it('install the same resources, properties, conditions, IAM policy statements, inputs and outputs', () => {
        assert.ok(Object.keys(MODULE).length >= 5, 'the module\'s files were found');
        assert.deepEqual(installDrift(TEMPLATE, MODULE, HOOKS), []);
    });
});

describe('the drift test notices a difference', () => {
    const cases: Array<{ what: string; template?: [string, string]; module?: [string, string, string]; expect: RegExp }> = [
        {
            what: 'an action the module no longer grants',
            module: ['worker.tf', '"dynamodb:UpdateItem", "dynamodb:DeleteItem"', '"dynamodb:UpdateItem"'],
            expect: /WorkerRole \/ aws_iam_role\.worker policy own-resources: Sid State is .*DeleteItem.* in the template, .* in the module/
        },
        {
            what: 'an action only the module grants',
            module: ['receiver.tf', 'Action   = "dynamodb:PutItem"', 'Action   = ["dynamodb:PutItem", "dynamodb:Scan"]'],
            expect: /ReceiverRole \/ aws_iam_role\.receiver policy receive-triggers: Sid Nonces is/
        },
        {
            what: 'a resource the module widens',
            module: ['worker.tf', 'Resource = "arn:${local.partition}:config:*:${local.account_id}:config-rule/*"', 'Resource = "*"'],
            expect: /policy read-security-hub: Sid ReEvaluateOwnConfigRules is/
        },
        {
            what: 'log permissions on the log group rather than its streams',
            module: ['worker.tf', 'Resource = "${aws_cloudwatch_log_group.worker.arn}:*"', 'Resource = aws_cloudwatch_log_group.worker.arn'],
            expect: /policy own-resources: Sid Logs is .*<WorkerLogGroup\.arn>:\*.* in the template, .*"<WorkerLogGroup\.arn>"\].* in the module/
        },
        {
            what: 'a condition the module drops',
            module: ['worker.tf', `        Condition = {
          StringEquals = { "iam:PassedToService" = "scheduler.amazonaws.com" }
        }
      },
      {
        Sid    = "Logs"`, `      },
      {
        Sid    = "Logs"`],
            expect: /Sid PassSchedulerRole is/
        },
        {
            what: 'a trust policy that differs',
            module: ['worker.tf', 'StringEquals = { "aws:SourceAccount" = local.account_id }', 'StringEquals = { "aws:SourceAccount" = "123456789012" }'],
            expect: /SchedulerRole \/ aws_iam_role\.scheduler trust policy: the statement/
        },
        {
            what: 'a statement only the template has',
            template: [`              - Sid: ResolveOrganizationalUnits`, `              - Sid: DescribeOrganization
                Effect: Allow
                Action: organizations:DescribeOrganization
                Resource: '*'
              - Sid: ResolveOrganizationalUnits`],
            expect: /policy read-security-hub: Sid DescribeOrganization is missing from the module/
        },
        {
            what: 'a policy only the module has',
            module: ['worker.tf', 'resource "aws_iam_role" "scheduler" {', `resource "aws_iam_role_policy" "worker_extra" {
  name   = "extra"
  role   = aws_iam_role.worker.id
  policy = jsonencode({ Version = "2012-10-17", Statement = [] })
}

resource "aws_iam_role" "scheduler" {`],
            expect: /aws_iam_role_policy\.worker_extra: the module gives WorkerRole a policy "extra" the template does not/
        },
        {
            what: 'a webhook-only resource the module always creates',
            module: ['receiver.tf', `resource "aws_lambda_permission" "receiver_url" {
  #checkov:skip=CKV_AWS_301:The Function URL is public by design (see aws_lambda_function_url.receiver); the receiver verifies every request's signature.
  count = local.webhook ? 1 : 0
`, `resource "aws_lambda_permission" "receiver_url" {
`],
            expect: /ReceiverUrlPermission \/ aws_lambda_permission\.receiver_url: created when .* in the template, 1 in the module/
        },
        {
            what: 'a property that differs',
            module: ['worker.tf', 'memory_size   = 512', 'memory_size   = 1024'],
            expect: /WorkerFunction \/ aws_lambda_function\.worker: MemorySize is 512 in the template, memory_size is 1024 in the module/
        },
        {
            what: 'a schedule whose mode is reversed',
            module: ['worker.tf', 'schedule_expression = local.poll ? "rate(1 minute)" : "rate(15 minutes)"', 'schedule_expression = local.webhook ? "rate(1 minute)" : "rate(15 minutes)"'],
            expect: /TickSchedule \/ aws_scheduler_schedule\.tick: ScheduleExpression is/
        },
        {
            what: 'an environment variable the module does not set',
            module: ['worker.tf', '      SCOPE_REGIONS                 = join(",", var.regions)\n', ''],
            expect: /the environment variable SCOPE_REGIONS is .* in the template, not set in the module/
        },
        {
            what: 'a different release bundle',
            module: ['main.tf', 'release_version = "0.10.0"', 'release_version = "0.10.1"'],
            expect: /Code\.S3Key is "aws\/0\.10\.0\/connector-lambda\.zip" in the template, s3_key is "aws\/0\.10\.1\/connector-lambda\.zip" in the module/
        },
        {
            what: 'a module argument the template has no counterpart for',
            module: ['worker.tf', '  logging_config {\n    log_group  = aws_cloudwatch_log_group.worker.name', '  tracing_config {\n    mode = "Active"\n  }\n\n  logging_config {\n    log_group  = aws_cloudwatch_log_group.worker.name'],
            expect: /aws_lambda_function\.worker: the module sets tracing_config\.mode, which the template has no counterpart for/
        },
        {
            what: 'a template property the drift test does not compare',
            template: ['      Runtime: nodejs24.x\n      Architectures: [arm64]\n      Handler: index.worker', '      Runtime: nodejs24.x\n      Architectures: [arm64]\n      TracingConfig: { Mode: Active }\n      Handler: index.worker'],
            expect: /WorkerFunction \/ aws_lambda_function\.worker: the template sets TracingConfig\.Mode, which the drift test does not compare/
        },
        {
            what: 'a resource only the module has',
            module: ['main.tf', 'resource "aws_scheduler_schedule_group" "connector" {', 'resource "aws_sqs_queue" "extra" {}\n\nresource "aws_scheduler_schedule_group" "connector" {'],
            expect: /The module's aws_sqs_queue\.extra has no counterpart in the template/
        },
        {
            what: 'a resource only the template has',
            template: ['  ScheduleGroup:\n    Type: AWS::Scheduler::ScheduleGroup\n', '  ScheduleGroup:\n    Type: AWS::Scheduler::ScheduleGroup\n\n  Queue:\n    Type: AWS::SQS::Queue\n'],
            expect: /The template's resource Queue \(AWS::SQS::Queue\) has no counterpart in the module/
        },
        {
            what: 'a tick that does not wait for the enrollment',
            module: ['worker.tf', 'depends_on = [aws_lambda_invocation.enrollment, aws_iam_role_policy.scheduler_invoke_worker]', 'depends_on = [aws_iam_role_policy.scheduler_invoke_worker]'],
            expect: /TickSchedule \/ aws_scheduler_schedule\.tick: the template creates it after Enrollment/
        },
        {
            what: 'a new token that would not enroll again',
            module: ['enrollment.tf', '    enrollment_token = local.token_version\n', ''],
            expect: /Enrollment \/ aws_lambda_invocation\.enrollment: the template enrolls again when .*EnrollmentToken.* change, the module when/
        },
        {
            what: 'an enrollment input the worker does not know',
            module: ['enrollment.tf', 'input         = jsonencode({ action = "enroll" })', 'input         = jsonencode({ action = "enrol" })'],
            expect: /the worker does not take the invocation's input .*enrol.* for an enrollment/
        },
        {
            what: 'an enrollment that is updated rather than replaced',
            module: ['enrollment.tf', 'replace_triggered_by = [terraform_data.enrollment]', 'replace_triggered_by = []'],
            expect: /the invocation is not replaced when terraform_data\.enrollment changes/
        },
        {
            what: 'a token written without a new version',
            module: ['main.tf', 'secret_string_wo_version = local.token_version', 'secret_string_wo_version = 1'],
            expect: /the secret version does not change with the token/
        },
        {
            what: 'a variable default that differs',
            module: ['variables.tf', '  default     = "poll"', '  default     = "webhook"'],
            expect: /TriggerMode \/ var\.trigger_mode: the default is "poll" in the template, "webhook" in the module/
        },
        {
            what: 'a variable pattern that differs',
            module: ['variables.tf', '"^[0-9]{12}$"', '"^[0-9]{10,12}$"'],
            expect: /AccountIds \/ var\.account_ids: the module's validation does not check the template's pattern \^\[0-9\]\{12\}\$/
        },
        {
            what: 'a token that is not sensitive',
            module: ['variables.tf', '  sensitive   = true\n', ''],
            expect: /EnrollmentToken \/ var\.enrollment_token: NoEcho is true in the template, sensitive is not set in the module/
        },
        {
            what: 'a parameter without a variable',
            template: ['  LogRetentionInDays:\n    Type: Number', '  Concurrency:\n    Type: Number\n    Default: 1\n  LogRetentionInDays:\n    Type: Number'],
            expect: /The template's parameter Concurrency has no variable in the module/
        },
        {
            what: 'an output that differs',
            module: ['outputs.tf', 'value       = aws_cloudwatch_log_group.worker.name', 'value       = aws_cloudwatch_log_group.worker.arn'],
            expect: /WorkerLogGroup \/ output\.worker_log_group: "<WorkerLogGroup\.name>" in the template, "<WorkerLogGroup\.arn>" in the module/
        }
    ];

    for (const { what, template, module, expect } of cases) {
        it(what, () => {
            // Arrange
            const templateSource = template ? mutate(TEMPLATE, template[0], template[1]) : TEMPLATE;
            const moduleFiles = module ? moduleWith(module[0], module[1], module[2]) : MODULE;

            // Act
            const differences = installDrift(templateSource, moduleFiles, HOOKS);

            // Assert
            assert.ok(differences.some(d => expect.test(d)), `expected a difference matching ${expect}, got:\n${differences.join('\n')}`);
        });
    }
});

describe('the drift test\'s readers', () => {
    it('read the template\'s YAML: tags, flow collections, quoted, folded and plain scalars', () => {
        const parsed = parseCfnYaml([
            'A: >-',
            '  folded',
            '  text',
            'B: !Sub',
            "  - 'x-${Y}'",
            '  - Y: !Select [2, !Split [\'/\', !Ref AWS::StackId]]',
            'C: { Service: lambda.amazonaws.com, N: 5 }  # a comment',
            'D:',
            '  - Effect: Allow',
            '    Action: sts:AssumeRole',
            "E: 'it''s # not a comment'",
            'AWS::X::Y: true'
        ].join('\n')) as Record<string, unknown>;
        assert.equal(parsed['A'], 'folded text');
        assert.deepEqual(parsed['C'], { Service: 'lambda.amazonaws.com', N: 5 });
        assert.deepEqual(parsed['D'], [{ Effect: 'Allow', Action: 'sts:AssumeRole' }]);
        assert.equal(parsed['E'], 'it\'s # not a comment');
        assert.equal(parsed['AWS::X::Y'], true);
        assert.equal(JSON.stringify(parsed['B']), JSON.stringify({ tag: 'Sub', value: ['x-${Y}', { Y: { tag: 'Select', value: [2, { tag: 'Split', value: ['/', { tag: 'Ref', value: 'AWS::StackId' }] }] } }] }));
    });

    it('refuse YAML they would misread', () => {
        assert.throws(() => parseCfnYaml('A: &anchor 1\nB: *anchor'), CfnYamlError);
        assert.throws(() => parseCfnYaml('A: a plain scalar\n  continued'), /continued on the next line/);
        assert.throws(() => parseCfnYaml('A: 1\nA: 2'), /appears twice/);
        assert.throws(() => parseCfnYaml('A: [1, 2'), CfnYamlError);
    });

    it('read the module\'s HCL: blocks, templates, objects across lines, conditionals and for expressions', () => {
        const body = parseHcl([
            'resource "aws_x" "y" {',
            '  count = local.webhook ? 1 : 0',
            '  name  = "a-${var.b}-c"',
            '  tags = {',
            '    One = "1"',
            '    "Two" = 2,',
            '  }',
            '  ok = alltrue([for id in var.ids : can(regex("^[0-9]{12}$", id))])',
            '  nested { inner = true }',
            '}'
        ].join('\n'), 'probe.tf');
        const block = body.blocks[0];
        assert.deepEqual([block?.type, ...(block?.labels ?? [])], ['resource', 'aws_x', 'y']);
        assert.deepEqual([...(block?.body.attributes.keys() ?? [])], ['count', 'name', 'tags', 'ok']);
        assert.equal(block?.body.attributes.get('count')?.kind, 'conditional');
        assert.equal(block?.body.attributes.get('tags')?.kind, 'object');
        assert.equal(block?.body.blocks[0]?.type, 'nested');
    });

    it('refuse HCL they would misread', () => {
        assert.throws(() => parseHcl('a = <<EOT\nx\nEOT\n', 'probe.tf'), /Heredocs are not read/);
        assert.throws(() => parseHcl('a = "%{ if true }x%{ endif }"\n', 'probe.tf'), /Template directives are not read/);
        assert.throws(() => parseHcl('a = aws_x.y[*].id\n', 'probe.tf'), /Splat expressions are not read/);
        assert.throws(() => parseHcl('a = 1\na = 2\n', 'probe.tf'), HclError);
    });
});
