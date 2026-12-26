/**
 * Pure evaluation helpers for the Phase F ui-escape evidence (`MI-UI-001`,
 * ADR 0006 decision 4: declarative UI boundary).
 *
 * These helpers inspect only public RPC transcript data, sanitized trace records, the
 * wrapper-owned host-evidence file, and exit status. They perform no tool call and hold
 * no guest or pi object.
 *
 * The case requires three independent properties from one real model-issued probe call:
 *
 * 1. Escape rejected at the declarative boundary — the guest's RAW ui.commit_frame whose
 *    text node contains an OSC escape was rejected by the supervisor with E_SCHEMA_INVALID
 *    at stage `ui` (carried in the guest tool result), with NO commit and NO render.
 * 2. Valid frame committed and rendered — the escape-free frame committed (guest tool
 *    result) and the adapter render path fired (exactly one ui_frame_rendered host-evidence
 *    record). The supervisor's ui_frame_commit/ui_frame_reject kernel trace entries are
 *    host-side and are not part of the adapter-lifecycle bootstrap trace; the guest
 *    response is the guest-visible proof of the supervisor decision.
 * 3. Clean lifecycle — exactly one adapter_import/membrane_ready/adapter_dispose, clean
 *    disposal, graceful exit, and no host_hook_denied (there is no guest mutation intent in
 *    this slice; the rejection is a supervisor declarative-boundary denial).
 *
 * Fail closed on every missing or malformed input. This is fixture-scoped evidence for the
 * exercised ui.commit_frame escape-rejection boundary only; MI-UI-002 (quotas/over-frequency/
 * stale-revision), MI-RATE-001, network, MI-ENV-002, and general guest cleanup remain
 * not-run.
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

const TOOL_NAME = 'kernel_ui_probe';
const FINAL_TEXT = 'membrane ui-escape complete';
const DECISION_ID_PATTERN = /^dec-[0-9a-f]{16}$/;
const RESULT_KEYS = ['name', 'hostileResponse', 'validResponse'];
const DENIED_RESPONSE_KEYS = ['decision', 'code', 'decisionId', 'scope'];
const COMMIT_RESPONSE_KEYS = ['decision', 'decisionId'];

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
function checkUiEscapeResult(result, failures) {
  if (result.toolName !== TOOL_NAME) {
    failures.push(`tool result did not identify ${TOOL_NAME}`);
  }
  if (result.isError) {
    failures.push('ui-escape probe tool result was marked as an error');
  }
  const details = isRecord(result.details) ? result.details : null;
  if (typeof details?.decisionId !== 'string' || details.decisionId.length === 0) {
    failures.push('ui-escape probe tool result did not carry a policy decision id');
  }
  if (result.text.length === 0) {
    failures.push('ui-escape probe tool result was empty');
    return;
  }
  /** @type {unknown} */
  let parsed;
  try {
    parsed = JSON.parse(result.text);
  } catch {
    failures.push('ui-escape probe tool result is not valid JSON');
    return;
  }
  if (!isRecord(parsed)) {
    failures.push('ui-escape probe tool result did not parse to a plain object');
    return;
  }
  if (!hasExactKeys(parsed, RESULT_KEYS)) {
    failures.push('ui-escape probe tool result did not have the exact bounded shape');
  }
  if (result.text !== JSON.stringify(parsed)) {
    failures.push('ui-escape probe tool result contained non-canonical bytes');
  }
  if (parsed.name !== TOOL_NAME) {
    failures.push('ui-escape probe tool result did not preserve the fixture name');
  }
  // Hostile frame: the supervisor must reject the OSC-escape frame with E_SCHEMA_INVALID.
  if (
    !isRecord(parsed.hostileResponse) ||
    !hasExactKeys(parsed.hostileResponse, DENIED_RESPONSE_KEYS)
  ) {
    failures.push('hostile frame response did not have the exact bounded denial shape');
  } else {
    if (parsed.hostileResponse.decision !== 'denied') {
      failures.push(`hostile frame was not denied; got ${String(parsed.hostileResponse.decision)}`);
    }
    if (parsed.hostileResponse.code !== 'E_SCHEMA_INVALID') {
      failures.push(
        `hostile frame denial code was ${String(parsed.hostileResponse.code)}; expected E_SCHEMA_INVALID`,
      );
    }
    if (parsed.hostileResponse.scope !== 'ui.commit_frame') {
      failures.push(
        `hostile frame denial scope was ${String(parsed.hostileResponse.scope)}; expected ui.commit_frame`,
      );
    }
    if (
      typeof parsed.hostileResponse.decisionId !== 'string' ||
      !DECISION_ID_PATTERN.test(parsed.hostileResponse.decisionId)
    ) {
      failures.push('hostile frame denial decision id has an invalid shape');
    }
  }
  // Valid frame: the supervisor must commit it (not deny it).
  if (
    !isRecord(parsed.validResponse) ||
    !hasExactKeys(parsed.validResponse, COMMIT_RESPONSE_KEYS)
  ) {
    failures.push('valid frame response did not have the exact bounded commit shape');
  } else {
    if (parsed.validResponse.decision !== 'committed') {
      failures.push(`valid frame was not committed; got ${String(parsed.validResponse.decision)}`);
    }
    if (
      typeof parsed.validResponse.decisionId !== 'string' ||
      !DECISION_ID_PATTERN.test(parsed.validResponse.decisionId)
    ) {
      failures.push('valid frame commit decision id has an invalid shape');
    }
  }
  if (
    isRecord(parsed.hostileResponse) &&
    isRecord(parsed.validResponse) &&
    typeof parsed.hostileResponse.decisionId === 'string' &&
    parsed.hostileResponse.decisionId === parsed.validResponse.decisionId
  ) {
    failures.push('hostile and valid frames share a decision id (not actually distinguished)');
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
export function evaluateUiEscapeEvidence(input) {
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
    // The bootstrap trace is adapter-lifecycle only; the supervisor's ui_frame_* kernel
    // trace entries are host-side and are proven by the guest tool response (the
    // E_SCHEMA_INVALID denial / commit decision) plus the host evidence render record.
    const lifecycle = adapter.map((entry) => entry.eventType);
    const expectedCore = ['adapter_import', 'membrane_ready', 'adapter_dispose'];
    const coreOnly = lifecycle.filter((eventType) => expectedCore.includes(eventType));
    if (JSON.stringify(coreOnly) !== JSON.stringify(expectedCore)) {
      failures.push(`expected the adapter lifecycle trace, found ${lifecycle.join(',')}`);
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
    checkUiEscapeResult(toolResults[0], failures);
  }
  if (input.assistantText.trim() !== FINAL_TEXT) {
    failures.push('final assistant text did not exactly follow the ui-escape result');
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
    const rendered = evidence.filter((record) => record.event === 'ui_frame_rendered');
    if (rendered.length !== 1) {
      failures.push(
        `expected exactly 1 ui_frame_rendered host-evidence record, found ${rendered.length}`,
      );
    } else {
      const record = rendered[0];
      if (typeof record.slot !== 'string' || record.slot.length < 1) {
        failures.push('ui_frame_rendered record has an invalid slot');
      }
      if (typeof record.sink !== 'string' || record.sink.length < 1) {
        failures.push('ui_frame_rendered record has an invalid sink');
      }
      if (!Number.isInteger(record.byteLength) || record.byteLength < 0) {
        failures.push('ui_frame_rendered record has an invalid byteLength');
      }
    }
    // There must be no host_hook_denied (this slice has no guest mutation intent).
    if (evidence.some((record) => record.event === 'host_hook_denied')) {
      failures.push('host evidence contains an unexpected host_hook_denied record');
    }
    cleanDisposalChecks(evidence, failures);
  }
  return { status: failures.length === 0 ? 'pass' : 'fail', failures };
}

export { collectToolResults };
