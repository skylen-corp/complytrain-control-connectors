/**
 * One JSON line per event, the shape Cloud Logging reads from a Cloud Run
 * container's output: `severity` sets the entry's severity and `message` its
 * summary, and every other field is kept in the entry's JSON payload.
 * (The core's jsonLogger names the level `level`, which Cloud Logging keeps as
 * a plain field and does not treat as the severity.)
 */

import type { Logger } from '@complytrain/control-connector-core';

export const cloudLoggingLogger: Logger = {
    info: (message, fields) => console.log(JSON.stringify({ severity: 'INFO', message, ...fields })),
    warn: (message, fields) => console.warn(JSON.stringify({ severity: 'WARNING', message, ...fields })),
    error: (message, fields) => console.error(JSON.stringify({ severity: 'ERROR', message, ...fields }))
};
