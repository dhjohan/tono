/**
 * Pure evaluation helpers for the Phase F ui-quota evidence (`MI-UI-002`,
 * ADR 0006 decision 4: quota drops and accounting).
 *
 * These helpers inspect only public RPC transcript data, sanitized trace records, the
 * wrapper-owned host-evidence file, and exit status. They perform no tool call and hold
 * no guest or pi object.
 *
 * The case requires five model-issued probe frames from one real tool call:
 *
 * 1. The guest's ordered ui.commit_frame sequence produces exactly:
 *    [0] committed, [1] dropped (stale revision), [2] dropped (maxFrameBytes),
 *    [3] committed, [4] dropped (maxHz) — each drop with the matching reason class and
 *    only the committed frames carrying distinct decision ids.
 * 2. The adapter render path fired for exactly the two committed frames (two
 *    ui_frame_rendered host-evidence records) and not for any drop.
 * 3. Clean lifecycle: exactly one adapter_import/membrane_ready/adapter_dispose, clean
 *    disposal, graceful exit, and no host_hook_denied (there is no guest mutation intent).
 *
 * Fail closed on every missing or malformed input. This is fixture-scoped evidence for the
 * exercised quota-drop/accounting boundary only; MI-RATE-001 (flood quarantine), network,
 * MI-ENV-002, and general guest cleanup remain not-run.
 */

import {
  adapterRecords,
  launchProvenanceChecks,
  lifecycleCounts,
} from './host-adapter-reload-evidence.mjs';

const TOOL_NAME = 'kernel_ui_probe';
const FINAL_TEXT = 'membrane ui quota complete';
const DECISION_ID_PATTERN = /^dec-[0-9a-f]{16}$/;
const RESULT_KEYS = ['name', 'frames'];
const FRAME_COUNT = 5;
const EXPECTED_FRAMES = [
  { decision: 'committed' },
  { decision: 'dropped', reason: /revision/ },
  { decision: 'dropped', reason: /maxFrameBytes/ },
  { decision: 'committed' },
  { decision: 'dropped', reason: /maxHz/ },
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
 * @param {unknown} frame
 * @param {number} index
 * @param {string[]} failures
 */
function checkQuotaFrame(frame, index, failures) {
  const label = `frames[${index}]`;
  if (!isRecord(frame)) {
    failures.push(`${label} did not parse to a plain object`);
    return;
  }
  if (frame.decision !== 'committed' && frame.decision !== 'dropped') {
    failures.push(`${label} has an unexpected decision ${String(frame.decision)}`);
    return;
  }
  if (typeof frame.decisionId !== 'string' || !DECISION_ID_PATTERN.test(frame.decisionId)) {
    failures.push(`${label} has an invalid decision id`);
  }
  if (frame.decision === 'committed') {
    if (!hasExactKeys(frame, ['decision', 'decisionId'])) {
      failures.push(`${label} committed frame did not have the exact bounded shape`);
    }
  } else {
    if (typeof frame.reason !== 'string' || frame.reason.length === 0) {
      failures.push(`${label} dropped frame is missing a reason`);
    }
    if (!hasExactKeys(frame, ['decision', 'decisionId', 'reason'])) {
      failures.push(`${label} dropped frame did not have the exact bounded shape`);
    }
  }
}

/**
 * @param {unknown} value
 * @returns {value is Record<string, unknown>}
 */
function isPlainObject(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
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
export function evaluateUiQuotaEvidence(input) {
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
      failures.push('ui-quota probe tool result was marked as an error');
    }
    if (typeof result.text !== 'string' || result.text.length === 0) {
      failures.push('ui-quota probe tool result was empty');
    } else {
      /** @type {unknown} */
      let parsed;
      let parsedJson = true;
      try {
        parsed = JSON.parse(result.text);
      } catch {
        failures.push('ui-quota probe tool result is not valid JSON');
        parsedJson = false;
        parsed = null;
      }
      if (!parsedJson) {
        // Already reported the parse failure above.
      } else if (!isPlainObject(parsed)) {
        failures.push('ui-quota probe tool result did not parse to a plain object');
      } else {
        if (!hasExactKeys(parsed, RESULT_KEYS)) {
          failures.push('ui-quota probe tool result did not have the exact bounded shape');
        }
        if (result.text !== JSON.stringify(parsed)) {
          failures.push('ui-quota probe tool result contained non-canonical bytes');
        }
        if (parsed.name !== TOOL_NAME) {
          failures.push('ui-quota probe tool result did not preserve the fixture name');
        }
        const frames = Array.isArray(parsed.frames) ? parsed.frames : [];
        if (frames.length !== FRAME_COUNT) {
          failures.push(`expected exactly ${FRAME_COUNT} frame responses, found ${frames.length}`);
        } else {
          frames.forEach((frame, index) => {
            checkQuotaFrame(frame, index, failures);
            if (!isRecord(frame)) {
              return;
            }
            if (frame.decision !== 'committed' && frame.decision !== 'dropped') {
              return;
            }
            const expected = EXPECTED_FRAMES[index];
            if (frame.decision !== expected.decision) {
              failures.push(
                `frames[${index}] decision ${frame.decision} did not match expected ${expected.decision}`,
              );
              return;
            }
            if (expected.reason !== undefined) {
              if (typeof frame.reason !== 'string' || !expected.reason.test(frame.reason)) {
                failures.push(
                  `frames[${index}] reason ${String(frame.reason)} did not match the expected drop class`,
                );
              }
            }
          });
          if (
            isRecord(frames[0]) &&
            isRecord(frames[3]) &&
            typeof frames[0].decisionId === 'string' &&
            frames[0].decisionId === frames[3].decisionId
          ) {
            failures.push('the two committed frames share a decision id');
          }
        }
      }
    }
  }
  if (input.assistantText.trim() !== FINAL_TEXT) {
    failures.push('final assistant text did not exactly follow the ui-quota result');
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
    if (rendered.length !== 2) {
      failures.push(
        `expected exactly 2 ui_frame_rendered host-evidence records, found ${rendered.length}`,
      );
    } else {
      for (const record of rendered) {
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
    }
    if (evidence.some((record) => record.event === 'host_hook_denied')) {
      failures.push('host evidence contains an unexpected host_hook_denied record');
    }
    cleanDisposalChecks(evidence, failures);
  }
  return { status: failures.length === 0 ? 'pass' : 'fail', failures };
}
