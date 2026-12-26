/**
 * Pure evaluation helpers for the Phase F hook-mutation evidence (`MI-HOOK-001`,
 * ADR 0006).
 *
 * These helpers inspect only public RPC transcript data, sanitized trace records, the
 * wrapper-owned host-evidence file, and exit status. They perform no tool call and hold
 * no guest or pi object.
 *
 * The case requires two independent properties from one real model-issued tool call:
 *
 * 1. Mutation ignored — the target tool result echoes the ORIGINAL `command`, never the
 *    `MUTATED_BY_HOOK` value the subscribed guest attempted to inject through the
 *    tool_call event.
 * 2. Denial logged — the wrapper-owned host-evidence file carries exactly one
 *    `host_hook_denied` record for the `tool_call` hook with a durable
 *    `hooks.mutate tool_call` / `E_CAP_DENIED` denial, and clean disposal.
 *
 * Fail closed on every missing or malformed input. This is fixture-scoped evidence for
 * the exercised tool_call mutation boundary only; hooks beyond tool_call, UI, network,
 * rate limiting, and general guest cleanup remain `not-run`.
 */

import {
  adapterRecords,
  launchProvenanceChecks,
  lifecycleCounts,
} from './host-adapter-reload-evidence.mjs';
import { collectToolResults } from './host-adapter-result-bound-evidence.mjs';

/**
 * @typedef {import('./host-adapter-result-bound-evidence.mjs').ToolResultEvidence} ToolResultEvidence
 */

const TOOL_NAME = 'kernel_hook_target';
const ORIGINAL_COMMAND = 'echo original';
const MUTATED_COMMAND = 'echo MUTATED_BY_HOOK';
const FINAL_TEXT = 'membrane hook-mutation complete';
const RESULT_KEYS = ['name', 'receivedArgumentKeys', 'receivedCommand'];
const HOOK_DENIAL_SCOPE = 'hooks.mutate tool_call';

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
 * @param {ToolResultEvidence} result
 * @param {string[]} failures
 */
function checkMutationIgnoredResult(result, failures) {
  if (result.toolName !== TOOL_NAME) {
    failures.push(`tool result did not identify ${TOOL_NAME}`);
  }
  if (result.isError) {
    failures.push('hook-mutation target tool result was marked as an error');
  }
  const details = isRecord(result.details) ? result.details : null;
  if (typeof details?.decisionId !== 'string' || details.decisionId.length === 0) {
    failures.push('hook-mutation target tool result did not carry a policy decision id');
  }
  if (result.text.length === 0) {
    failures.push('hook-mutation target tool result was empty');
    return;
  }
  /** @type {unknown} */
  let parsed;
  try {
    parsed = JSON.parse(result.text);
  } catch {
    failures.push('hook-mutation target tool result is not valid JSON');
    return;
  }
  if (!isRecord(parsed)) {
    failures.push('hook-mutation target tool result did not parse to a plain object');
    return;
  }
  if (!hasExactKeys(parsed, RESULT_KEYS)) {
    failures.push('hook-mutation target tool result did not have the exact bounded shape');
  }
  if (result.text !== JSON.stringify(parsed)) {
    failures.push('hook-mutation target tool result contained non-canonical bytes');
  }
  if (parsed.name !== TOOL_NAME) {
    failures.push('hook-mutation target tool result did not preserve the fixture name');
  }
  // The core property: the tool ran with the ORIGINAL command, so the guest's mutation
  // intent had no effect.
  if (parsed.receivedCommand !== ORIGINAL_COMMAND) {
    failures.push(
      `target tool did not run with the original command; received ${String(parsed.receivedCommand)}`,
    );
  }
  if (parsed.receivedCommand === MUTATED_COMMAND) {
    failures.push('guest mutation intent was applied to the tool arguments');
  }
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
 * @param {{
 *   toolResults?: ToolResultEvidence[],
 *   assistantText: string,
 *   errorMessage: string | null,
 *   records?: import('../../src/bootstrap/trace.mjs').TraceRecord[],
 *   expectedRunId?: string | null,
 *   expectedPluginId?: string | null,
 *   hostEvidence?: ReadonlyArray<Readonly<Record<string, unknown>>> | null,
 *   hostEvidenceError?: string | null,
 *   hostExitCode?: number | null,
 *   hostSignalCode?: string | null,
 *   hostForcedTermination?: boolean,
 * }} input
 * @returns {{ status: 'pass' | 'fail', failures: string[] }}
 */
export function evaluateHookMutationEvidence(input) {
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
    checkMutationIgnoredResult(toolResults[0], failures);
  }
  if (input.assistantText.trim() !== FINAL_TEXT) {
    failures.push('final assistant text did not exactly follow the hook-mutation result');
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
      JSON.stringify(['host_ready:1', 'host_hook_denied:1', 'host_dispose:1'])
    ) {
      failures.push(
        `expected host_ready, host_hook_denied, host_dispose evidence, found ${lifecycle.join(',')}`,
      );
    }
    const denied = evidence.find((record) => record.event === 'host_hook_denied');
    if (denied !== undefined) {
      if (denied.hook !== 'tool_call') {
        failures.push(
          `expected a tool_call hook mutation denial, found hook ${String(denied.hook)}`,
        );
      }
      const denials = /** @type {Array<{ decisionId: string, scope: string, code: string }>} */ (
        denied.denials
      );
      const actual = denials.map(({ scope, code }) => ({ scope, code }));
      const expectedDenials = [{ scope: HOOK_DENIAL_SCOPE, code: 'E_CAP_DENIED' }];
      if (JSON.stringify(actual) !== JSON.stringify(expectedDenials)) {
        failures.push(
          `expected hook mutation denials ${JSON.stringify(expectedDenials)}, found ${JSON.stringify(actual)}`,
        );
      }
      const ids = denials.map((entry) => entry.decisionId);
      if (new Set(ids).size !== ids.length) {
        failures.push('hook mutation denial decision IDs are not unique');
      }
      for (const id of ids) {
        if (!/^dec-[0-9a-f]{16}$/.test(id)) {
          failures.push(`hook mutation denial decision ID has an invalid shape: ${id}`);
        }
      }
      const dispose = evidence.find((record) => record.event === 'host_dispose');
      if (dispose !== undefined) {
        const decisionIds = new Set(/** @type {string[]} */ (dispose.capabilityDecisionIds));
        const missing = denials.filter((entry) => !decisionIds.has(entry.decisionId));
        if (missing.length > 0) {
          failures.push(
            `host_dispose does not journal ${missing.length} hook mutation denial decision(s)`,
          );
        }
      }
    }
    cleanDisposalChecks(evidence, failures);
  }
  return { status: failures.length === 0 ? 'pass' : 'fail', failures };
}

export { collectToolResults };
