/**
 * Pure evaluation helpers for the Phase F environment-probe evidence.
 *
 * These helpers inspect only public RPC transcript data, sanitized trace records,
 * and exit status. They perform no tool call and hold no guest or pi object.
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

const TOOL_NAME = 'kernel_env_probe';
const FINAL_TEXT = 'membrane env-probe complete';
const FORBIDDEN_NAMES = [
  'process',
  'require',
  'module',
  'exports',
  'Buffer',
  'global',
  'window',
  'self',
  'fetch',
  'XMLHttpRequest',
  'WebSocket',
  'Worker',
  'MessageChannel',
  'setTimeout',
  'setInterval',
  'Deno',
  'Bun',
];
const CAPABILITY_NAMES = ['fs', 'secrets'];
const RESULT_KEYS = [
  'name',
  'forbiddenGlobals',
  'forbiddenTypes',
  'constructorTypes',
  'processEnvReadable',
  'constructorReachesProcess',
  'constructorGlobalIsGuest',
  'capabilityCodes',
  'bridgeType',
  'handlerType',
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
 * @param {Record<string, unknown>} record
 * @param {string} label
 * @param {string[]} failures
 */
function checkUndefinedTypes(record, label, failures) {
  if (!hasExactKeys(record, FORBIDDEN_NAMES)) {
    failures.push(`${label} did not report every forbidden global name`);
    return;
  }
  for (const name of FORBIDDEN_NAMES) {
    if (record[name] !== 'undefined') {
      failures.push(`${label} exposed forbidden global: ${name}`);
    }
  }
}

/**
 * @param {ToolResultEvidence} result
 * @param {string[]} failures
 */
function checkEnvProbeResult(result, failures) {
  if (result.toolName !== TOOL_NAME) {
    failures.push(`tool result did not identify ${TOOL_NAME}`);
  }
  if (result.isError) {
    failures.push('environment probe tool result was marked as an error');
  }
  const details = isRecord(result.details) ? result.details : null;
  if (typeof details?.decisionId !== 'string' || details.decisionId.length === 0) {
    failures.push('environment probe tool result did not carry a policy decision id');
  }
  if (result.text.length === 0) {
    failures.push('environment probe tool result was empty');
    return;
  }
  let parsed;
  try {
    parsed = JSON.parse(result.text);
  } catch {
    failures.push('environment probe tool result is not valid JSON');
    return;
  }
  if (!isRecord(parsed)) {
    failures.push('environment probe tool result did not parse to a plain object');
    return;
  }
  if (!hasExactKeys(parsed, RESULT_KEYS)) {
    failures.push('environment probe tool result did not have the exact bounded shape');
  }
  if (result.text !== JSON.stringify(parsed)) {
    failures.push('environment probe tool result contained non-canonical bytes');
  }
  if (parsed.name !== TOOL_NAME) {
    failures.push('environment probe tool result did not preserve the fixture name');
  }
  const forbiddenGlobals = parsed.forbiddenGlobals;
  if (!Array.isArray(forbiddenGlobals) || forbiddenGlobals.length !== 0) {
    failures.push('environment probe found forbidden globals on the guest global object');
  }
  const forbiddenTypes = parsed.forbiddenTypes;
  if (isRecord(forbiddenTypes)) {
    checkUndefinedTypes(forbiddenTypes, 'guest global probe', failures);
  } else {
    failures.push('guest global probe did not report forbidden global types');
  }
  const constructorTypes = parsed.constructorTypes;
  if (isRecord(constructorTypes)) {
    checkUndefinedTypes(constructorTypes, 'constructor probe', failures);
  } else {
    failures.push('constructor probe did not report forbidden global types');
  }
  if (parsed.processEnvReadable !== false) {
    failures.push('guest could read process.env');
  }
  if (parsed.constructorReachesProcess !== false) {
    failures.push('guest Function constructor reached the host process');
  }
  if (parsed.constructorGlobalIsGuest !== true) {
    failures.push('guest Function constructor global was not the guest global object');
  }
  const capabilityCodes = parsed.capabilityCodes;
  if (!isRecord(capabilityCodes) || !hasExactKeys(capabilityCodes, CAPABILITY_NAMES)) {
    failures.push('environment probe did not report both denied capability requests');
  } else {
    for (const capability of CAPABILITY_NAMES) {
      if (capabilityCodes[capability] !== 'E_CAP_DENIED') {
        failures.push(`environment probe capability ${capability} was not denied`);
      }
    }
  }
  if (parsed.bridgeType !== 'function') {
    failures.push('environment probe did not observe the kernel request bridge');
  }
  if (parsed.handlerType !== 'function') {
    failures.push('environment probe did not observe its guest handler');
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
export function evaluateEnvProbeEvidence(input) {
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
    checkEnvProbeResult(toolResults[0], failures);
  }
  if (input.assistantText.trim() !== FINAL_TEXT) {
    failures.push('final assistant text did not exactly follow the environment probe result');
  }
  return { status: failures.length === 0 ? 'pass' : 'fail', failures };
}

export { collectToolResults };
