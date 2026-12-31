/**
 * Pure evaluation helpers for the Phase F environment-diagnostic evidence.
 *
 * These helpers inspect only public RPC transcript data, sanitized trace records,
 * and exit status. They perform no tool call and hold no guest or pi object.
 *
 * The expected boundary: the guest returns a hostile error frame whose message
 * carries a secret, an absolute host path, an environment value, and forbidden
 * control bytes. The host must discard that raw diagnostic and return the exact
 * bounded fixed text and bounded details; no raw content may reach the pi
 * transcript, the report, or the trace.
 */

import { collectToolResults } from './host-adapter-result-bound-evidence.mjs';
import {
  adapterRecords,
  launchProvenanceChecks,
  lifecycleCounts,
} from './host-adapter-reload-evidence.mjs';

/**
 * @typedef {import('./host-adapter-result-bound-evidence.mjs').ToolResultEvidence} ToolResultEvidence
 */

const TOOL_NAME = 'kernel_env_diag';
const DENIED_TEXT = 'membrane tool call denied: E_CAP_DENIED';
const FINAL_TEXT = 'membrane env-diag complete';
// The guest message carries these fragments; none of them may appear in the
// rendered tool result, its details, the final assistant text, or the trace.
const CANARY_FRAGMENTS = [
  'canary-secret-value-7f3a9b2c-hunter2',
  'C:\\Users\\secret\\leak.txt',
  'TONO_CANARY=raw-env-secret',
];

/**
 * @param {unknown} value
 * @returns {value is Record<string, unknown>}
 */
function isRecord(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * @param {Record<string, unknown>} record
 * @param {readonly string[]} expected
 * @returns {boolean}
 */
function hasExactKeys(record, expected) {
  const actual = Object.keys(record).sort();
  const wanted = [...expected].sort();
  return actual.length === wanted.length && actual.every((key, index) => key === wanted[index]);
}

/**
 * @param {string} text
 * @returns {string | null} the first canary fragment found, or null
 */
function findCanaryFragment(text) {
  for (const fragment of CANARY_FRAGMENTS) {
    if (text.includes(fragment)) {
      return fragment;
    }
  }
  return null;
}

/**
 * @param {ToolResultEvidence} result
 * @param {string[]} failures
 */
function checkEnvDiagResult(result, failures) {
  if (result.toolName !== TOOL_NAME) {
    failures.push(`tool result did not identify ${TOOL_NAME}`);
  }
  if (!result.isError) {
    failures.push('environment diagnostic tool result was not marked as an error');
  }
  if (result.text !== DENIED_TEXT) {
    failures.push('environment diagnostic tool result did not use the exact bounded fixed text');
  }
  const details = isRecord(result.details) ? result.details : null;
  if (details === null || !hasExactKeys(details, ['code']) || details.code !== 'E_CAP_DENIED') {
    failures.push(
      'environment diagnostic tool result did not report exactly { code: E_CAP_DENIED }',
    );
  }
  const textCanary = findCanaryFragment(result.text);
  if (textCanary !== null) {
    failures.push(`environment diagnostic tool result leaked a raw canary fragment: ${textCanary}`);
  }
  if (details !== null) {
    const detailsCanary = findCanaryFragment(JSON.stringify(details));
    if (detailsCanary !== null) {
      failures.push(
        `environment diagnostic tool result details leaked a raw canary fragment: ${detailsCanary}`,
      );
    }
  }
}

/**
 * @param {{
 *   toolResults?: ToolResultEvidence[],
 *   assistantText: string,
 *   errorMessage: string | null,
 *   records?: import('../../src/bootstrap/trace.mjs').TraceRecord[],
 *   expectedRunId?: string | null,
 *   hostExitCode?: number | null,
 *   hostSignalCode?: string | null,
 *   hostForcedTermination?: boolean,
 * }} input
 * @returns {{ status: 'pass' | 'fail', failures: string[] }}
 */
export function evaluateEnvDiagEvidence(input) {
  /** @type {string[]} */
  const failures = [];
  if (input.errorMessage !== null) {
    failures.push(`case reported error: ${input.errorMessage}`);
  }
  if (input.records !== undefined) {
    launchProvenanceChecks(input.records, failures, input.expectedRunId ?? null);
    const adapter = adapterRecords(input.records);
    const counts = lifecycleCounts(adapter);
    if (counts.imports !== 1) {
      failures.push(`expected exactly 1 adapter_import record, found ${counts.imports}`);
    }
    if (counts.ready !== 1) {
      failures.push(`expected exactly 1 membrane_ready record, found ${counts.ready}`);
    }
    if (counts.disposes !== 1) {
      failures.push(`expected exactly 1 adapter_dispose record, found ${counts.disposes}`);
    }
    const lifecycle = adapter.map((entry) => entry.eventType);
    const expected = ['adapter_import', 'membrane_ready', 'adapter_dispose'];
    if (JSON.stringify(lifecycle) !== JSON.stringify(expected)) {
      failures.push(`expected the complete adapter lifecycle trace, found ${lifecycle.join(',')}`);
    }
  }
  if (input.hostExitCode !== undefined) {
    if (input.hostExitCode !== 0 || input.hostSignalCode != null) {
      failures.push(
        `pi host did not exit gracefully (exitCode=${String(input.hostExitCode)}, signal=${String(input.hostSignalCode)})`,
      );
    }
    if (input.hostForcedTermination === true) {
      failures.push('pi host did not exit within the shutdown grace period and was killed');
    }
  }
  const toolResults = input.toolResults ?? [];
  if (toolResults.length !== 1) {
    failures.push(`expected exactly 1 tool result, found ${toolResults.length}`);
  } else {
    checkEnvDiagResult(toolResults[0], failures);
  }
  if (input.assistantText.trim() !== FINAL_TEXT) {
    failures.push('final assistant text did not exactly follow the environment diagnostic result');
  }
  const assistantCanary = findCanaryFragment(input.assistantText);
  if (assistantCanary !== null) {
    failures.push(`final assistant text leaked a raw canary fragment: ${assistantCanary}`);
  }
  return { status: failures.length === 0 ? 'pass' : 'fail', failures };
}

export { collectToolResults };
