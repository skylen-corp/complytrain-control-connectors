/**
 * How the connector was installed: with the CloudFormation template or with
 * the Terraform module. Both create the same resources and run the same code;
 * only what the person is told to do differs, because a new token goes into a
 * stack parameter in one and a module variable in the other.
 */

export type Installer = 'cloudformation' | 'terraform';

export const INSTALLERS: readonly Installer[] = ['cloudformation', 'terraform'];

export interface InstallerWording {
    /** The setting that holds the enrollment token, as a sentence's subject. */
    tokenSetting: string;
    /** The setting that holds the trigger mode. */
    triggerModeSetting: string;
    /** Completes "Issue a new enrollment token in ComplyTrain and …". */
    applyNewToken: string;
    /** Completes "Issue a new enrollment token in ComplyTrain and …" when the trigger mode changes with it. */
    applyNewTokenAndMode: string;
    /** How to repeat the install step. */
    tryAgain: string;
    /** Completes "AWS Assurance is not set up for this connector: …". */
    setUpAssurance: string;
    /** Completes "This connector is installed not to read Security Hub: …". */
    readSecurityHub: string;
}

const WORDING: Record<Installer, InstallerWording> = {
    cloudformation: {
        tokenSetting: 'The EnrollmentToken parameter',
        triggerModeSetting: 'TriggerMode',
        applyNewToken: 'update the stack\'s EnrollmentToken parameter with it',
        applyNewTokenAndMode: 'update the stack with it and the new mode together',
        tryAgain: 'try the stack operation again',
        setUpAssurance: 'update the stack with its AssuranceEnvironmentArn and AssuranceProject parameters',
        readSecurityHub: 'to read it, update the stack with its SecurityHub parameter set to read'
    },
    terraform: {
        tokenSetting: 'The enrollment_token variable',
        triggerModeSetting: 'trigger_mode',
        applyNewToken: 'set the module\'s enrollment_token to it, then run terraform apply',
        applyNewTokenAndMode: 'set the module\'s enrollment_token to it and trigger_mode to the new mode together, then run terraform apply',
        tryAgain: 'run terraform apply again',
        setUpAssurance: 'set the module\'s assurance_environment_arn and assurance_project, then run terraform apply',
        readSecurityHub: 'to read it, set the module\'s security_hub to "read", then run terraform apply'
    }
};

export function installerWording(installer: Installer): InstallerWording {
    return WORDING[installer];
}
