/**
 * Pure evaluation helpers for the Phase F rate-quarantine evidence (`MI-RATE-001`,
 * ADR 0006 decision 6: flood -> breaker quarantine).
 *
 * These helpers inspect only public RPC transcript data, sanitized trace records, the
 * wrapper-owned host-evidence file, and exit status. They perform no tool call and hold
 * no guest or pi object.
 *
 * The case requires one model-issued probe with six ordered supervisor responses:
 *
 * 1. The guest's first five oversized ui.commit_frame frames are all dropped on the byte
 *    quota (E_RATE_LIMITED / maxFrameBytes); each drop records one breaker strike and the
 *    fifth strike trips the per-instance breaker (guest_quarantine_enter).
 * 2. The sixth small frame is denied by quarantined admission with E_GUEST_QUARANTINED /
 *    ui.quarantine (not executed, not rendered).
 * 3. The adapter render path fired for zero frames (no drop or denial renders), and disposal
 *    is clean (exactly one host_dispose with observed backend exit, zero retained resources,
 *    empty final registrations, and no trap class), with a graceful pi exit and no
 *    host_hook_denied.
 *
 * The adapter failure threshold is 5, so the merged three-drop UI-quota fixture does not trip
 * the breaker; every ui_frame_drop reason class records a breaker strike.
 *
 * Fail closed on every missing or malformed input. This is fixture-scoped evidence for the
 * exercised flood-quarantine boundary only; MI-NET-001/002, MI-ENV-002, and general guest
 * cleanup remain not-run.
 */

import {
  adapterRecords,
  launchProvenanceChecks,
  lifecycleCounts,
} from './host-adapter-reload-evidence.mjs';

const TOOL_NAME = 'kernel_rate_probe';
const FINAL_TEXT = 'membrane rate quarantine complete';
const DECISION_ID_PATTERN = /^dec-[0-9a-f]{16}$/;
const RESULT_KEYS = ['name', 'frames'];
const FRAME_COUNT = 6;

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
 * @param {unknown} frame
 * @param {number} index
 * @param {string[]} failures
 */
function checkRateFrame(frame, index, failures) {
  const label = `frames[${index}]`;
  if (!isRecord(frame)) {
    failures.push(`${label} did not parse to a plain object`);
    return;
  }
  if (typeof frame.decisionId !== 'string' || !DECISION_ID_PATTERN.test(frame.decisionId)) {
    failures.push(`${label} has an invalid decision id`);
  }
  if (index < 5) {
    if (frame.decision !== 'dropped') {
      failures.push(`${label} should be dropped, got ${String(frame.decision)}`);
    }
    if (typeof frame.reason !== 'string' || !/maxFrameBytes/.test(frame.reason)) {
      failures.push(`${label} reason ${String(frame.reason)} did not match maxFrameBytes`);
    }
    if (!hasExactKeys(frame, ['decision', 'decisionId', 'reason'])) {
      failures.push(`${label} dropped frame did not have the exact bounded shape`);
    }
  } else {
    if (frame.decision !== 'denied' || frame.code !== 'E_GUEST_QUARANTINED') {
      failures.push(
        `${label} should be denied E_GUEST_QUARANTINED, got ${String(frame.decision)}/${String(frame.code)}`,
      );
    }
    if (frame.scope !== 'ui.quarantine') {
      failures.push(`${label} scope was ${String(frame.scope)}; expected ui.quarantine`);
    }
    if (!hasExactKeys(frame, ['decision', 'code', 'decisionId', 'scope'])) {
      failures.push(`${label} denial frame did not have the exact bounded shape`);
    }
  }
}

/**
 * @param {{
 *   toolResults?: unknown[],
 *   assistantText: string,
 *   errorMessage: string | null,
 *   records?: unknown[],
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
export function evaluateRateQuarantineEvidence(input) {
  /** @type {string[]} */
  const failures = [];
  if (input.errorMessage !== null) {
    failures.push(`case reported error: ${input.errorMessage}`);
  }
  if (input.records !== undefined) {
    launchProvenanceChecks(
      /** @type {any} */ (input.records),
      failures,
      input.expectedRunId ?? null,
    );
    const adapter = adapterRecords(/** @type {any} */ (input.records));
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
    const result = /** @type {any} */ (toolResults[0]);
    if (result.toolName !== TOOL_NAME) {
      failures.push(`tool result did not identify ${TOOL_NAME}`);
    }
    if (result.isError) {
      failures.push('rate-quarantine probe tool result was marked as an error');
    }
    if (typeof result.text !== 'string' || result.text.length === 0) {
      failures.push('rate-quarantine probe tool result was empty');
    } else {
      /** @type {unknown} */
      let parsed;
      try {
        parsed = JSON.parse(result.text);
      } catch {
        failures.push('rate-quarantine probe tool result is not valid JSON');
        parsed = null;
      }
      if (isRecord(parsed)) {
        if (!hasExactKeys(parsed, RESULT_KEYS)) {
          failures.push('rate-quarantine probe tool result did not have the exact bounded shape');
        }
        if (result.text !== JSON.stringify(parsed)) {
          failures.push('rate-quarantine probe tool result contained non-canonical bytes');
        }
        if (parsed.name !== TOOL_NAME) {
          failures.push('rate-quarantine probe tool result did not preserve the fixture name');
        }
        const frames = Array.isArray(parsed.frames) ? parsed.frames : [];
        if (frames.length !== FRAME_COUNT) {
          failures.push(`expected exactly ${FRAME_COUNT} frame responses, found ${frames.length}`);
        } else {
          frames.forEach((frame, index) => checkRateFrame(frame, index, failures));
        }
      }
    }
  }
  if (input.assistantText.trim() !== FINAL_TEXT) {
    failures.push('final assistant text did not exactly follow the rate-quarantine result');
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
    if (rendered.length !== 0) {
      failures.push(
        `expected 0 ui_frame_rendered records (all frames dropped/denied), found ${rendered.length}`,
      );
    }
    if (evidence.some((record) => record.event === 'host_hook_denied')) {
      failures.push('host evidence contains an unexpected host_hook_denied record');
    }
    cleanDisposalChecks(evidence, failures);
  }
  return { status: failures.length === 0 ? 'pass' : 'fail', failures };
}
