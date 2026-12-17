/**
 * How the connector was installed: with the Bicep template (Deploy to Azure)
 * or with the Terraform module. Both create the same resources and run the
 * same code; only what the person is told to do differs, because a new token
 * goes into a template parameter in one and a module variable in the other.
 */

export type Installer = 'bicep' | 'terraform';

export const INSTALLERS: readonly Installer[] = ['bicep', 'terraform'];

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
}

const WORDING: Record<Installer, InstallerWording> = {
    bicep: {
        tokenSetting: 'The enrollmentToken parameter',
        triggerModeSetting: 'triggerMode',
        applyNewToken: 'deploy the template again with it as enrollmentToken',
        applyNewTokenAndMode: 'deploy the template again with it as enrollmentToken and the new triggerMode together',
        tryAgain: 'deploy the template again'
    },
    terraform: {
        tokenSetting: 'The enrollment_token variable',
        triggerModeSetting: 'trigger_mode',
        applyNewToken: 'set the module\'s enrollment_token to it, then run terraform apply',
        applyNewTokenAndMode: 'set the module\'s enrollment_token to it and trigger_mode to the new mode together, then run terraform apply',
        tryAgain: 'run terraform apply again'
    }
};

export function installerWording(installer: Installer): InstallerWording {
    return WORDING[installer];
}
