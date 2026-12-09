import { createTraceWriter } from '../../src/bootstrap/trace.mjs';

let writer;

/**
 * @returns {string}
 */
function requiredEnv(name) {
  const value = process.env[name];
  if (typeof value !== 'string' || value.length === 0) {
    throw new Error(`Missing bootstrap trace environment variable: ${name}`);
  }
  return value;
}

function getWriter() {
  if (writer) {
    return writer;
  }

  const host = requiredEnv('TONO_HOST');
  if (host !== 'pi' && host !== 'dsh') {
    throw new Error('TONO_HOST must be pi or dsh');
  }

  const launchMode = requiredEnv('TONO_LAUNCH_MODE');
  if (launchMode !== 'direct' && launchMode !== 'managed') {
    throw new Error('TONO_LAUNCH_MODE must be direct or managed');
  }

  writer = createTraceWriter(requiredEnv('TONO_TRACE_FILE'), {
    runId: requiredEnv('TONO_RUN_ID'),
    host,
    launchMode,
  });
  process.once('exit', () => writer.close());
  return writer;
}

/**
 * Append one bootstrap fixture event to the harness-provided trace file.
 *
 * @param {{
 *   eventType: import('../../src/bootstrap/trace.mjs').TraceEventType,
 *   identity: string,
 *   sourcePath: string,
 *   artifactDigest?: string | null
 * }} input
 */
export function recordTrace(input) {
  return getWriter().write(input);
}
