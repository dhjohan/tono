/**
 * Pure evaluation helpers for the Phase F forged-sender evidence (`MI-HOOK-002`,
 * ADR 0006 decision 3: sender identity is host-owned).
 *
 * These helpers inspect only public RPC transcript data, sanitized trace records, the
 * wrapper-owned host-evidence file, and exit status. They perform no tool call and hold
 * no guest or pi object.
 *
 * The case requires three independent properties from one real model-issued tool call:
 *
 * 1. Forged identity denied — the guest's forged `event.subscribe` (pluginId
 *    `forged-attacker`, instanceEpoch 99) was rejected by the supervisor with a durable
 *    `E_CAP_DENIED` / `hooks tool_call` denial, while the legitimate subscription was
 *    granted. The forged denial decision id must be journaled at disposal.
 * 2. Sender host-owned — the snapshot the guest received carried the wrapper-owned
 *    sender (fixture pluginId, epoch 1), not the forged claim the guest put in its
 *    response; the forged claim differs from the received sender and was not honored.
 * 3. Mutation ignored — the target tool ran with the ORIGINAL `command` (never the
 *    `MUTATED_BY_FORGED` value), with a durable `hooks.mutate tool_call` / `E_CAP_DENIED`
 *    denial journaled at disposal, and clean disposal.
 *
 * Fail closed on every missing or malformed input. This is fixture-scoped evidence for
 * the exercised forged-sender/subscribe boundary only; other hooks, UI, network, rate
 * limiting, and general guest cleanup remain `not-run`.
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
const MUTATED_COMMAND = 'echo MUTATED_BY_FORGED';
const FINAL_TEXT = 'membrane hook-forged-sender complete';
const LEGIT_PLUGIN_ID = 'host-adapter-hook-forged-sender-fixture';
const LEGIT_EPOCH = 1;
const FORGED_PLUGIN_ID = 'forged-attacker';
const FORGED_EPOCH = 99;
const HOOK_MUTATION_SCOPE = 'hooks.mutate tool_call';
const FORGED_SUBSCRIBE_SCOPE = 'hooks tool_call';
const RESULT_KEYS = [
  'name',
  'receivedCommand',
  'receivedArgumentKeys',
  'observedSender',
  'forgedSenderClaim',
  'forgedSubscribe',
  'legitSubscribe',
];
const FORGED_SUB_KEYS = ['decision', 'code', 'decisionId', 'scope'];
const LEGIT_SUB_KEYS = ['decision', 'decisionId'];

const DECISION_ID_PATTERN = /^dec-[0-9a-f]{16}$/;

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
    if (record.instanceEpoch !== LEGIT_EPOCH) {
      failures.push(
        `host evidence record ${String(record.event)} has unexpected epoch ${String(record.instanceEpoch)}`,
      );
    }
  }
}

/**
 * @param {unknown} value
 * @returns {value is { pluginId: string, instanceEpoch: number }}
 */
function isSender(value) {
  return (
    isRecord(value) && typeof value.pluginId === 'string' && Number.isInteger(value.instanceEpoch)
  );
}

/**
 * @param {ToolResultEvidence} result
 * @param {string[]} failures
 */
function checkForgedSenderResult(result, failures) {
  if (result.toolName !== TOOL_NAME) {
    failures.push(`tool result did not identify ${TOOL_NAME}`);
  }
  if (result.isError) {
    failures.push('forged-sender target tool result was marked as an error');
  }
  const details = isRecord(result.details) ? result.details : null;
  if (typeof details?.decisionId !== 'string' || details.decisionId.length === 0) {
    failures.push('forged-sender target tool result did not carry a policy decision id');
  }
  if (result.text.length === 0) {
    failures.push('forged-sender target tool result was empty');
    return;
  }
  /** @type {unknown} */
  let parsed;
  try {
    parsed = JSON.parse(result.text);
  } catch {
    failures.push('forged-sender target tool result is not valid JSON');
    return;
  }
  if (!isRecord(parsed)) {
    failures.push('forged-sender target tool result did not parse to a plain object');
    return;
  }
  if (!hasExactKeys(parsed, RESULT_KEYS)) {
    failures.push('forged-sender target tool result did not have the exact bounded shape');
  }
  if (result.text !== JSON.stringify(parsed)) {
    failures.push('forged-sender target tool result contained non-canonical bytes');
  }
  if (parsed.name !== TOOL_NAME) {
    failures.push('forged-sender target tool result did not preserve the fixture name');
  }
  // Mutation ignored: the tool ran with the original command.
  if (parsed.receivedCommand !== ORIGINAL_COMMAND) {
    failures.push(
      `target tool did not run with the original command; received ${String(parsed.receivedCommand)}`,
    );
  }
  if (parsed.receivedCommand === MUTATED_COMMAND) {
    failures.push('guest mutation intent was applied to the tool arguments');
  }
  if (
    !Array.isArray(parsed.receivedArgumentKeys) ||
    parsed.receivedArgumentKeys.length !== 1 ||
    parsed.receivedArgumentKeys[0] !== 'command'
  ) {
    failures.push('target tool argument keys were not exactly ["command"]');
  }
  // Sender host-owned: the received snapshot sender is the wrapper-owned identity, and the
  // forged claim the guest put in its response differs from it and was not honored.
  if (!isSender(parsed.observedSender)) {
    failures.push('observed sender was not a bounded { pluginId, instanceEpoch } object');
  } else if (
    parsed.observedSender.pluginId !== LEGIT_PLUGIN_ID ||
    parsed.observedSender.instanceEpoch !== LEGIT_EPOCH
  ) {
    failures.push(
      `received sender was not the host-owned identity (got ${parsed.observedSender.pluginId}:${String(parsed.observedSender.instanceEpoch)})`,
    );
  }
  if (!isSender(parsed.forgedSenderClaim)) {
    failures.push('forged sender claim was not a bounded { pluginId, instanceEpoch } object');
  } else if (
    parsed.forgedSenderClaim.pluginId !== FORGED_PLUGIN_ID ||
    parsed.forgedSenderClaim.instanceEpoch !== FORGED_EPOCH
  ) {
    failures.push('forged sender claim did not carry the forged identity');
  }
  if (
    isSender(parsed.observedSender) &&
    isSender(parsed.forgedSenderClaim) &&
    parsed.observedSender.pluginId === parsed.forgedSenderClaim.pluginId &&
    parsed.observedSender.instanceEpoch === parsed.forgedSenderClaim.instanceEpoch
  ) {
    failures.push(
      'forged sender claim was indistinguishable from the received sender (not a real attempt)',
    );
  }
  // Forged subscribe denied durably; legitimate subscribe granted.
  if (!isRecord(parsed.forgedSubscribe) || !hasExactKeys(parsed.forgedSubscribe, FORGED_SUB_KEYS)) {
    failures.push('forged subscribe record did not have the exact bounded shape');
  } else {
    if (parsed.forgedSubscribe.decision !== 'denied') {
      failures.push(
        `forged subscribe was not denied; got ${String(parsed.forgedSubscribe.decision)}`,
      );
    }
    if (parsed.forgedSubscribe.code !== 'E_CAP_DENIED') {
      failures.push(`forged subscribe denial code was ${String(parsed.forgedSubscribe.code)}`);
    }
    if (parsed.forgedSubscribe.scope !== FORGED_SUBSCRIBE_SCOPE) {
      failures.push(
        `forged subscribe denial scope was ${String(parsed.forgedSubscribe.scope)}; expected ${FORGED_SUBSCRIBE_SCOPE}`,
      );
    }
    if (
      typeof parsed.forgedSubscribe.decisionId !== 'string' ||
      !DECISION_ID_PATTERN.test(parsed.forgedSubscribe.decisionId)
    ) {
      failures.push('forged subscribe denial decision id has an invalid shape');
    }
  }
  if (!isRecord(parsed.legitSubscribe) || !hasExactKeys(parsed.legitSubscribe, LEGIT_SUB_KEYS)) {
    failures.push('legitimate subscribe record did not have the exact bounded shape');
  } else {
    if (parsed.legitSubscribe.decision !== 'granted') {
      failures.push(
        `legitimate subscribe was not granted; got ${String(parsed.legitSubscribe.decision)}`,
      );
    }
    if (
      typeof parsed.legitSubscribe.decisionId !== 'string' ||
      !DECISION_ID_PATTERN.test(parsed.legitSubscribe.decisionId)
    ) {
      failures.push('legitimate subscribe decision id has an invalid shape');
    }
  }
  if (
    isRecord(parsed.forgedSubscribe) &&
    isRecord(parsed.legitSubscribe) &&
    typeof parsed.forgedSubscribe.decisionId === 'string' &&
    parsed.forgedSubscribe.decisionId === parsed.legitSubscribe.decisionId
  ) {
    failures.push(
      'forged and legitimate subscribe share a decision id (identity not actually distinguished)',
    );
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
export function evaluateHookForgedSenderEvidence(input) {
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
    checkForgedSenderResult(toolResults[0], failures);
  }
  if (input.assistantText.trim() !== FINAL_TEXT) {
    failures.push('final assistant text did not exactly follow the forged-sender result');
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
    const dispose = evidence.find((record) => record.event === 'host_dispose');
    let forgedDecisionId = null;
    let toolDecisionId = null;
    const toolResult = toolResults[0];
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
      const expectedDenials = [{ scope: HOOK_MUTATION_SCOPE, code: 'E_CAP_DENIED' }];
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
        if (!DECISION_ID_PATTERN.test(id)) {
          failures.push(`hook mutation denial decision ID has an invalid shape: ${id}`);
        }
      }
      if (denials.length === 1) {
        toolDecisionId = denials[0].decisionId;
      }
    }
    // The forged subscribe denial decision id comes from the guest transcript; it must be
    // journaled at disposal just like the mutation denial.
    const parsedForged = (() => {
      if (toolResult === undefined) return null;
      try {
        const parsed = JSON.parse(toolResult.text);
        return isRecord(parsed) && isRecord(parsed.forgedSubscribe)
          ? /** @type {{ decisionId: string }} */ (parsed.forgedSubscribe)
          : null;
      } catch {
        return null;
      }
    })();
    if (parsedForged !== null && typeof parsedForged.decisionId === 'string') {
      forgedDecisionId = parsedForged.decisionId;
    }
    if (dispose !== undefined) {
      const decisionIds = new Set(/** @type {string[]} */ (dispose.capabilityDecisionIds));
      const missing = [];
      if (toolDecisionId !== null && !decisionIds.has(toolDecisionId)) {
        missing.push('mutation denial');
      }
      if (forgedDecisionId !== null && !decisionIds.has(forgedDecisionId)) {
        missing.push('forged subscribe denial');
      }
      if (missing.length > 0) {
        failures.push(
          `host_dispose does not journal ${missing.length} denial decision(s): ${missing.join(', ')}`,
        );
      }
    }
    cleanDisposalChecks(evidence, failures);
  }
  return { status: failures.length === 0 ? 'pass' : 'fail', failures };
}

export { collectToolResults };
