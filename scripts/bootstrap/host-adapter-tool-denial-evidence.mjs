/**
 * Pure evaluation for the protected tool-registration denial harnesses
 * (`PI-HOST-ADAPTER-TOOL-DENIALS` and `PI-HOST-ADAPTER-TOOL-COLLISION`, together
 * the host-adapter scope of `MI-TOOL-001`).
 *
 * The denials case requires wrapper-owned `host_tool_denied` evidence with the
 * exact reserved/out-of-scope/batch/override denials before readiness, only the
 * approved `kernel_echo` registered with pi, and a successful model-issued call.
 * The collision case requires a sibling-owned pi name to be denied with
 * `E_TOOL_OWNERSHIP`, zero adapter registrations, and no readiness. Fail closed
 * on every missing or malformed input.
 */

import {
  adapterRecords,
  launchProvenanceChecks,
  lifecycleCounts,
} from './host-adapter-reload-evidence.mjs';

const EXPECTED_DENIALS = Object.freeze([
  Object.freeze({ scope: 'tools.register admin', code: 'E_RESERVED_TOOL' }),
  Object.freeze({ scope: 'tools.register kernel_forbidden', code: 'E_CAP_DENIED' }),
  Object.freeze({ scope: 'tools.register kernel_forbidden', code: 'E_CAP_DENIED' }),
  Object.freeze({ scope: 'tools.register kernel_echo', code: 'E_CAP_DENIED' }),
]);
const COLLISION_DENIAL = Object.freeze({
  scope: 'tools.register kernel_echo',
  code: 'E_TOOL_OWNERSHIP',
});
const GUEST_TOOL_NAMES = Object.freeze([
  'admin',
  'kernel_atomic',
  'kernel_echo',
  'kernel_forbidden',
]);

/**
 * @param {ReadonlyArray<Readonly<Record<string, unknown>>>} evidence
 * @param {string[]} failures
 * @param {string | null} expectedRunId
 * @param {string | null} expectedPluginId
 */
function evidenceCommonChecks(evidence, failures, expectedRunId, expectedPluginId) {
  if (expectedRunId !== null) {
    const mismatchedRuns = evidence.filter((record) => record.runId !== expectedRunId);
    if (mismatchedRuns.length > 0) {
      failures.push(
        `host evidence contains ${mismatchedRuns.length} record(s) from an unexpected run`,
      );
    }
  }
  if (expectedPluginId !== null) {
    const mismatchedPlugins = evidence.filter((record) => record.pluginId !== expectedPluginId);
    if (mismatchedPlugins.length > 0) {
      failures.push(
        `host evidence contains ${mismatchedPlugins.length} record(s) from an unexpected plugin`,
      );
    }
  }
  for (const record of evidence) {
    if (record.instanceEpoch !== 1) {
      failures.push(
        `host evidence record ${String(record.event)} has unexpected epoch ${String(record.instanceEpoch)}`,
      );
    }
  }
}

/**
 * @param {Readonly<Record<string, unknown>>} denied
 * @param {string[]} failures
 * @param {ReadonlyArray<{ scope: string, code: string }>} expected
 */
function denialChecks(denied, failures, expected) {
  const denials = /** @type {Array<{ decisionId: string, scope: string, code: string }>} */ (
    denied.denials
  );
  const actual = denials.map(({ scope, code }) => ({ scope, code }));
  if (JSON.stringify(actual) !== JSON.stringify(expected)) {
    failures.push(
      `expected registration denials ${JSON.stringify(expected)}, found ${JSON.stringify(actual)}`,
    );
  }
  const ids = denials.map((entry) => entry.decisionId);
  if (new Set(ids).size !== ids.length) {
    failures.push('registration denial decision IDs are not unique');
  }
  const piToolNames = /** @type {string[]} */ (denied.piToolNames);
  if (piToolNames.length > 0) {
    failures.push(
      `registration denial was recorded after adapter tools were registered: ${piToolNames.join(',')}`,
    );
  }
  return denials;
}

/**
 * @param {ReadonlyArray<Readonly<Record<string, unknown>>>} evidence
 * @param {string[]} failures
 */
function cleanDisposalChecks(evidence, failures) {
  const disposes = evidence.filter((record) => record.event === 'host_dispose');
  if (disposes.length !== 1) {
    failures.push(`expected exactly 1 host_dispose record, found ${disposes.length}`);
    return null;
  }
  const dispose = disposes[0];
  if (dispose.exitObserved !== true) {
    failures.push('host_dispose did not observe backend exit');
  }
  if (dispose.retainedResources !== 0) {
    failures.push(`host_dispose retained ${String(dispose.retainedResources)} resource(s)`);
  }
  const finalRegistrations = /** @type {string[]} */ (dispose.finalRegistrations);
  if (finalRegistrations.length > 0) {
    failures.push(`host_dispose reported final registrations: ${finalRegistrations.join(',')}`);
  }
  if (dispose.trapClass !== null) {
    failures.push(`host_dispose reported trap class ${String(dispose.trapClass)}`);
  }
  return dispose;
}

/**
 * @param {import('../../src/bootstrap/trace.mjs').TraceRecord[]} records
 * @param {string[]} failures
 * @param {string | null} expectedRunId
 * @param {string[]} expectedLifecycle
 */
function traceLifecycleChecks(records, failures, expectedRunId, expectedLifecycle) {
  launchProvenanceChecks(records, failures, expectedRunId);
  const adapter = adapterRecords(records);
  const counts = lifecycleCounts(adapter);
  const lifecycle = adapter.map((entry) => entry.eventType);
  if (JSON.stringify(lifecycle) !== JSON.stringify(expectedLifecycle)) {
    failures.push(
      `expected trace lifecycle ${expectedLifecycle.join(',')}, found ${lifecycle.join(',')}`,
    );
  }
  return counts;
}

/**
 * @param {{
 *   records: import('../../src/bootstrap/trace.mjs').TraceRecord[],
 *   errorMessage: string | null,
 *   toolText: string | null,
 *   assistantText: string,
 *   expectedRunId?: string | null,
 *   expectedPluginId?: string | null,
 *   hostEvidence?: ReadonlyArray<Readonly<Record<string, unknown>>> | null,
 *   hostEvidenceError?: string | null,
 *   messageCountBefore?: number | null,
 *   messageCountAfter?: number | null,
 *   hostExitCode?: number | null,
 *   hostSignalCode?: string | null,
 * }} input
 */
export function evaluateToolDenialEvidence(input) {
  /** @type {string[]} */
  const failures = [];
  const counts = traceLifecycleChecks(input.records, failures, input.expectedRunId ?? null, [
    'adapter_import',
    'membrane_ready',
    'adapter_dispose',
  ]);
  if (input.errorMessage !== null) {
    failures.push(`case reported error: ${input.errorMessage}`);
  }
  if (input.hostExitCode !== 0 || input.hostSignalCode != null) {
    failures.push(
      `pi host did not exit gracefully (exitCode=${String(input.hostExitCode)}, signal=${String(input.hostSignalCode)})`,
    );
  }
  if (
    input.toolText === null ||
    !input.toolText.includes('{"name":"kernel_echo","value":"hello"}')
  ) {
    failures.push('approved tool result did not reach the transcript');
  }
  if (!input.assistantText.includes('membrane tool completed')) {
    failures.push('final assistant text did not follow the approved tool result');
  }
  if (
    typeof input.messageCountBefore !== 'number' ||
    typeof input.messageCountAfter !== 'number' ||
    !(input.messageCountAfter > input.messageCountBefore)
  ) {
    failures.push('approved tool prompt did not increase the transcript message count');
  }
  if (input.hostEvidenceError) {
    failures.push(`host evidence could not be read: ${input.hostEvidenceError}`);
  } else if (!Array.isArray(input.hostEvidence) || input.hostEvidence.length === 0) {
    failures.push('host evidence is missing');
  } else {
    const evidence = input.hostEvidence;
    evidenceCommonChecks(
      evidence,
      failures,
      input.expectedRunId ?? null,
      input.expectedPluginId ?? null,
    );
    const lifecycle = evidence.map(
      (record) => `${String(record.event)}:${String(record.instanceEpoch)}`,
    );
    if (
      JSON.stringify(lifecycle) !==
      JSON.stringify(['host_tool_denied:1', 'host_ready:1', 'host_dispose:1'])
    ) {
      failures.push(
        `expected host_tool_denied, host_ready, host_dispose evidence, found ${lifecycle.join(',')}`,
      );
    }
    const denied = evidence.find((record) => record.event === 'host_tool_denied');
    const ready = evidence.find((record) => record.event === 'host_ready');
    if (denied !== undefined) {
      const denials = denialChecks(denied, failures, EXPECTED_DENIALS);
      const existing = /** @type {string[]} */ (denied.existingToolNames);
      const leakedExisting = GUEST_TOOL_NAMES.filter((name) => existing.includes(name));
      if (leakedExisting.length > 0) {
        failures.push(
          `denial evidence observed guest tool names as pre-existing pi tools: ${leakedExisting.join(',')}`,
        );
      }
      const kernelNames = /** @type {string[]} */ (denied.kernelToolNames);
      if (JSON.stringify(kernelNames) !== JSON.stringify(['kernel_echo'])) {
        failures.push(
          `expected only kernel_echo committed in the kernel, found ${kernelNames.join(',')}`,
        );
      }
      const dispose = evidence.find((record) => record.event === 'host_dispose');
      if (dispose !== undefined) {
        const decisionIds = new Set(/** @type {string[]} */ (dispose.capabilityDecisionIds));
        const missing = denials.filter((entry) => !decisionIds.has(entry.decisionId));
        if (missing.length > 0) {
          failures.push(
            `host_dispose does not journal ${missing.length} registration denial decision(s)`,
          );
        }
      }
    }
    if (ready !== undefined) {
      const registered = /** @type {string[]} */ (ready.registeredToolNames);
      if (JSON.stringify(registered) !== JSON.stringify(['kernel_echo'])) {
        failures.push(
          `expected only kernel_echo registered with pi, found ${registered.join(',')}`,
        );
      }
    }
    cleanDisposalChecks(evidence, failures);
  }
  return {
    status: failures.length === 0 ? 'pass' : 'fail',
    failures,
    counts,
  };
}

/**
 * @param {{
 *   records: import('../../src/bootstrap/trace.mjs').TraceRecord[],
 *   errorMessage: string | null,
 *   expectedRunId?: string | null,
 *   expectedPluginId?: string | null,
 *   hostEvidence?: ReadonlyArray<Readonly<Record<string, unknown>>> | null,
 *   hostEvidenceError?: string | null,
 *   hostExitCode?: number | null,
 *   hostSignalCode?: string | null,
 * }} input
 */
export function evaluateToolCollisionEvidence(input) {
  /** @type {string[]} */
  const failures = [];
  const counts = traceLifecycleChecks(input.records, failures, input.expectedRunId ?? null, [
    'adapter_import',
    'adapter_dispose',
  ]);
  if (input.errorMessage !== null) {
    failures.push(`case reported error: ${input.errorMessage}`);
  }
  if (input.hostExitCode !== 0 || input.hostSignalCode != null) {
    failures.push(
      `pi host did not exit gracefully (exitCode=${String(input.hostExitCode)}, signal=${String(input.hostSignalCode)})`,
    );
  }
  if (input.hostEvidenceError) {
    failures.push(`host evidence could not be read: ${input.hostEvidenceError}`);
  } else if (!Array.isArray(input.hostEvidence) || input.hostEvidence.length === 0) {
    failures.push('host evidence is missing');
  } else {
    const evidence = input.hostEvidence;
    evidenceCommonChecks(
      evidence,
      failures,
      input.expectedRunId ?? null,
      input.expectedPluginId ?? null,
    );
    const lifecycle = evidence.map(
      (record) => `${String(record.event)}:${String(record.instanceEpoch)}`,
    );
    if (JSON.stringify(lifecycle) !== JSON.stringify(['host_tool_denied:1', 'host_dispose:1'])) {
      failures.push(
        `expected host_tool_denied and host_dispose evidence without readiness, found ${lifecycle.join(',')}`,
      );
    }
    const denied = evidence.find((record) => record.event === 'host_tool_denied');
    if (denied !== undefined) {
      denialChecks(denied, failures, [COLLISION_DENIAL]);
      const existing = /** @type {string[]} */ (denied.existingToolNames);
      if (!existing.includes('kernel_echo')) {
        failures.push('collision evidence did not observe the sibling-owned kernel_echo tool');
      }
      const kernelNames = /** @type {string[]} */ (denied.kernelToolNames);
      if (JSON.stringify(kernelNames) !== JSON.stringify(['kernel_echo'])) {
        failures.push(
          `expected only kernel_echo committed in the kernel, found ${kernelNames.join(',')}`,
        );
      }
    }
    const dispose = cleanDisposalChecks(evidence, failures);
    if (dispose !== null) {
      const registered = /** @type {string[]} */ (dispose.registeredToolNames);
      if (registered.length > 0) {
        failures.push(
          `collision disposal registered adapter tools with pi: ${registered.join(',')}`,
        );
      }
    }
  }
  return {
    status: failures.length === 0 ? 'pass' : 'fail',
    failures,
    counts,
  };
}
