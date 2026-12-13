import manifest from '../package.json' with { type: 'json' };

/** The AWS connector release, sent at enrollment and in every request's User-Agent. */
export const CONNECTOR_VERSION: string = manifest.version;

export const USER_AGENT = `complytrain-aws-connector/${CONNECTOR_VERSION}`;
