/**
 * The template's contract with ComplyTrain and with this package. Its
 * CloudFormation validity is checked by cfn-lint in CI (npm run lint:template).
 */

import { strict as assert } from 'node:assert';
import { readFileSync } from 'node:fs';
import { describe, it } from 'node:test';
import manifest from '../package.json' with { type: 'json' };
import * as entryPoints from '../src/index.ts';

const template = readFileSync(new URL('../template/connector.yaml', import.meta.url), 'utf8');

/** A top-level section's entries: name → the lines indented under it. */
function section(name: string): Map<string, string[]> {
    const lines = template.split('\n');
    const start = lines.indexOf(`${name}:`);
    assert.ok(start >= 0, `the template has no ${name} section`);
    const entries = new Map<string, string[]>();
    let current: string | null = null;
    for (const line of lines.slice(start + 1)) {
        if (/^\S/.test(line)) break;
        const entry = /^ {2}([A-Za-z0-9]+):\s*$/.exec(line);
        if (entry) {
            current = entry[1] as string;
            entries.set(current, []);
        } else if (current && line.startsWith('    ')) {
            entries.get(current)?.push(line.trim());
        }
    }
    return entries;
}

function property(lines: string[] | undefined, name: string): string | undefined {
    return lines?.find(l => l.startsWith(`${name}:`))?.slice(name.length + 1).trim();
}

describe('the CloudFormation template', () => {
    it('declares exactly the parameters ComplyTrain\'s install link sends, with their types', () => {
        // Arrange
        const parameters = section('Parameters');

        // Assert: the contract of #5378 (the link is built by #5374).
        const contract: Array<[string, string]> = [
            ['ApiUrl', 'String'], ['ProducerCode', 'String'], ['EnrollmentToken', 'String'], ['TriggerMode', 'String'],
            ['OrganizationalUnitIds', 'CommaDelimitedList'], ['AccountIds', 'CommaDelimitedList'], ['Regions', 'CommaDelimitedList']
        ];
        for (const [name, type] of contract) assert.equal(property(parameters.get(name), 'Type'), type, name);
        assert.equal(property(parameters.get('EnrollmentToken'), 'NoEcho'), 'true');
        assert.equal(property(parameters.get('TriggerMode'), 'Default'), 'poll');
        assert.equal(property(parameters.get('TriggerMode'), 'AllowedValues'), '[poll, webhook]');
        for (const name of ['OrganizationalUnitIds', 'AccountIds', 'Regions']) assert.equal(property(parameters.get(name), 'Default'), "''", name);
        // Every other parameter has a default, so the link need not send it.
        for (const [name, lines] of parameters) {
            if (contract.some(([c]) => c === name)) continue;
            assert.ok(property(lines, 'Default') !== undefined, `${name} has no default`);
        }
    });

    it('runs this release\'s Lambda bundle', () => {
        assert.match(template, new RegExp(`Key: aws/${manifest.version.replace(/\./g, '\\.')}/connector-lambda\\.zip`));
        assert.match(template, /S3Bucket: !Sub 'complytrain-connectors-\$\{AWS::Region\}'/);
    });

    it('names handlers the bundle exports', () => {
        const handlers = [...template.matchAll(/Handler: index\.(\w+)/g)].map(m => m[1] as string);
        assert.deepEqual(handlers.sort(), ['receiver', 'worker']);
        for (const handler of handlers) assert.equal(typeof (entryPoints as Record<string, unknown>)[handler], 'function', handler);
    });

    it('sets every environment variable the functions read', () => {
        for (const name of [
            'COMPLYTRAIN_API_URL', 'COMPLYTRAIN_PRODUCER_CODE', 'TRIGGER_MODE', 'TRIGGER_URL', 'SCOPE_ORGANIZATIONAL_UNIT_IDS',
            'SCOPE_ACCOUNT_IDS', 'SCOPE_REGIONS', 'SECRET_ARN', 'STATE_TABLE', 'SCHEDULE_GROUP', 'SCHEDULER_ROLE_ARN',
            'RECHECK_WAIT_SECONDS', 'INSTALLED_WITH', 'WORKER_FUNCTION_ARN'
        ]) {
            assert.match(template, new RegExp(`^ {10}${name}: `, 'm'), name);
        }
    });

    it('polls every minute in poll mode and sweeps every 15 minutes in webhook mode', () => {
        assert.match(template, /ScheduleExpression: !If \[IsPoll, 'rate\(1 minute\)', 'rate\(15 minutes\)'\]/);
        assert.match(template, /Input: '\{"action":"tick"\}'/);
    });

    it('grants no action beyond reading Security Hub, AWS Assurance and Organizations, its own resources, and asking Config and Assurance to evaluate', () => {
        // Every action the template grants or permits, reads left out.
        const actions = [...template.matchAll(/(?:Action: |^\s+- )([a-z0-9-]+:[A-Za-z]+)$/gm)].map(m => m[1] as string);
        const reads = /^(securityhub:(GetFindings|BatchGetSecurityControls|DescribeStandardsControls)|assurance:(GetControlStatus|GetEnvironment)|organizations:List\w+|secretsmanager:GetSecretValue|dynamodb:GetItem|sts:AssumeRole)$/;
        assert.deepEqual(actions.filter(a => !reads.test(a)).sort(), [
            'assurance:StartAssessment',
            'config:StartConfigRulesEvaluation',
            'dynamodb:DeleteItem', 'dynamodb:PutItem', 'dynamodb:PutItem', 'dynamodb:UpdateItem',
            'iam:PassRole',
            'lambda:InvokeFunction', 'lambda:InvokeFunction', 'lambda:InvokeFunction', 'lambda:InvokeFunctionUrl',
            'logs:CreateLogStream', 'logs:CreateLogStream', 'logs:PutLogEvents', 'logs:PutLogEvents',
            'scheduler:CreateSchedule',
            'secretsmanager:PutSecretValue'
        ]);
        assert.match(template, /Action: scheduler:CreateSchedule\n\s+Resource: !Sub 'arn:\$\{AWS::Partition\}:scheduler:\$\{AWS::Region\}:\$\{AWS::AccountId\}:schedule\/\$\{ScheduleGroup\}\/\*'/);
        assert.match(template, /Action: securityhub:GetFindings\n\s+Resource: !Sub 'arn:\$\{AWS::Partition\}:securityhub:\$\{AWS::Region\}:\$\{AWS::AccountId\}:hub\/default'/);
        // BatchGetSecurityControls has no resource type, so IAM refuses it on any narrower resource.
        assert.match(template, /Action: securityhub:BatchGetSecurityControls\n\s+Resource: '\*'/);
        // Security Hub authorises BatchGetSecurityControls as DescribeStandardsControls on the hub as well.
        assert.match(template, /Action: securityhub:DescribeStandardsControls\n\s+Resource: !Sub 'arn:\$\{AWS::Partition\}:securityhub:\$\{AWS::Region\}:\$\{AWS::AccountId\}:hub\/default'/);
        assert.match(template, /Action: config:StartConfigRulesEvaluation\n\s+Resource: !Sub 'arn:\$\{AWS::Partition\}:config:\*:\$\{AWS::AccountId\}:config-rule\/\*'/);
        assert.match(template, /- assurance:GetControlStatus\n\s+- assurance:GetEnvironment\n\s+- assurance:StartAssessment\n\s+Resource: !Sub 'arn:\$\{AWS::Partition\}:assurance:\*:\$\{AWS::AccountId\}:environment\/\*'/);
        assert.match(template, /Action: iam:PassRole\n\s+Resource: !GetAtt SchedulerRole\.Arn\n\s+Condition:\n\s+StringEquals:\n\s+iam:PassedToService: scheduler\.amazonaws\.com/);
    });
});
