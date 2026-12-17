import manifest from '../package.json' with { type: 'json' };

/** The Google Cloud connector release, sent at enrollment and in every request's User-Agent. */
export const CONNECTOR_VERSION: string = manifest.version;

export const USER_AGENT = `complytrain-gcp-connector/${CONNECTOR_VERSION}`;
