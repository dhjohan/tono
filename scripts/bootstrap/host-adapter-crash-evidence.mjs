/**
 * Pure evaluation for the protected host-adapter crash harness
 * (`PI-HOST-ADAPTER-CRASH`, host-adapter scope of `MI-CRASH-001`).
 *
 * The approved crash guest registers `kernel_echo` successfully, then traps during
 * a real model-issued invocation after adapter readiness. The harness requires the
 * terminal denial on the crashing turn, an immediate post-crash turn, and a
 * post-reload turn; epoched host evidence with the backend invocation trap, observed
 * backend exit, zero retained supervisor resources, and empty final registrations
 * for both epochs; no stale `kernel_echo` visible to the reloaded epoch; and
 * graceful pi exit. Fail closed on every missing or malformed input.
 *
 * Zero retained resources here are supervisor-scoped: they are not general guest
 * cleanup evidence for hooks, UI, KV, timers, or any other resource class.
 */

import { hostEvidenceChecks, traceChecks } from './host-adapter-reload-evidence.mjs';

const DENIED_TEXT = 'membrane tool call denied: E_TRAP_DESTROYED';
const SUCCESS_TEXT = '"value":"hello"';
const TURN_LABELS = ['initial crash', 'immediate post-crash', 'post-reload crash'];

/**
 * @param {{
 *   records: import('../../src/bootstrap/trace.mjs').TraceRecord[],
 *   errorMessage: string | null,
 *   toolTexts: Array<string | null>,
 *   assistantTexts: string[],
 *   reloadCommandObserved?: boolean,
 *   modelReselected?: boolean,
 *   expectedPluginId?: string | null,
 *   hostEvidence?: ReadonlyArray<Readonly<Record<string, unknown>>> | null,
 *   hostEvidenceError?: string | null,
 *   expectedRunId?: string | null,
 *   messageCountBeforeTurns?: Array<number | null>,
 *   messageCountAfterTurns?: Array<number | null>,
 *   hostExitCode?: number | null,
 *   hostSignalCode?: string | null,
 * }} input
 */
export function evaluateCrashEvidence(input) {
  /** @type {string[]} */
  const failures = [];
  // One crash, one public reload, one post-reload crash: two adapter epochs with the
  // same import/ready/dispose trace lifecycle as the one-reload smoke case.
  const counts = traceChecks(input.records, failures, input.expectedRunId ?? null, 1);
  if (input.errorMessage !== null) {
    failures.push(`case reported error: ${input.errorMessage}`);
  }
  if (input.hostExitCode !== 0 || input.hostSignalCode != null) {
    failures.push(
      `pi host did not exit gracefully (exitCode=${String(input.hostExitCode)}, signal=${String(input.hostSignalCode)})`,
    );
  }
  if (input.reloadCommandObserved !== true) {
    failures.push('pi did not expose the membrane-test-reload extension command');
  }
  if (input.modelReselected !== true) {
    failures.push('the faux model was not reselected after reload');
  }
  if (input.toolTexts.length !== TURN_LABELS.length) {
    failures.push(
      `expected ${TURN_LABELS.length} crash tool results, found ${input.toolTexts.length}`,
    );
  } else {
    for (let index = 0; index < TURN_LABELS.length; index += 1) {
      const text = input.toolTexts[index];
      const label = TURN_LABELS[index];
      if (text === null || !text.includes(DENIED_TEXT)) {
        failures.push(`${label} tool result was not the terminal E_TRAP_DESTROYED denial`);
      }
      if (text !== null && text.includes(SUCCESS_TEXT)) {
        failures.push(`${label} tool result unexpectedly succeeded after the crash`);
      }
    }
  }
  if (
    input.assistantTexts.length !== TURN_LABELS.length ||
    input.assistantTexts.some((text) => text.trim().length === 0)
  ) {
    failures.push('every crash turn did not complete with a final assistant text');
  }
  const beforeTurns = input.messageCountBeforeTurns;
  const afterTurns = input.messageCountAfterTurns;
  const countsGrew =
    Array.isArray(beforeTurns) &&
    Array.isArray(afterTurns) &&
    beforeTurns.length === TURN_LABELS.length &&
    afterTurns.length === TURN_LABELS.length &&
    beforeTurns.every(
      (baseline, index) =>
        typeof baseline === 'number' &&
        typeof afterTurns[index] === 'number' &&
        /** @type {number} */ (afterTurns[index]) > baseline,
    );
  if (!countsGrew) {
    failures.push('every crash prompt did not increase the transcript message count');
  }
  if (input.hostEvidenceError) {
    failures.push(`host evidence could not be read: ${input.hostEvidenceError}`);
  } else if (!Array.isArray(input.hostEvidence) || input.hostEvidence.length === 0) {
    failures.push('host evidence is missing');
  } else {
    hostEvidenceChecks(input.hostEvidence, failures, input.expectedRunId ?? null, 1, true);
    if (input.expectedPluginId) {
      const mismatched = input.hostEvidence.filter(
        (record) => record.pluginId !== input.expectedPluginId,
      );
      if (mismatched.length > 0) {
        failures.push(
          `host evidence contains ${mismatched.length} record(s) from an unexpected plugin`,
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
