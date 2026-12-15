/**
 * Pure evaluation helpers for the protected reload smoke harness.
 *
 * These helpers inspect only public RPC transcript shapes, sanitized trace records,
 * and the wrapper-owned host evidence records (`membrane.host.evidence.v1`). They
 * fail closed: a missing or malformed input is a failure, never a pass.
 */

import { HOST_ADAPTER_IDENTITY } from '../../src/membrane/host/adapter.mjs';
import { parseHostEvidence } from '../../src/membrane/host/host-evidence.mjs';

export { parseHostEvidence };

/**
 * @param {number} reloadCount
 */
function expectedTraceLifecycle(reloadCount) {
  return Array.from({ length: reloadCount + 1 }, () => [
    'adapter_import',
    'membrane_ready',
    'adapter_dispose',
  ]).flat();
}

/**
 * @param {number} reloadCount
 */
function expectedEvidenceLifecycle(reloadCount) {
  return Array.from({ length: reloadCount + 1 }, (_value, index) => [
    `host_ready:${index + 1}`,
    `host_dispose:${index + 1}`,
  ]).flat();
}
const HOST_SPAWN_IDENTITY = 'membrane-pi';
const FORBIDDEN_LAUNCH_EVENTS = new Set(['canary_import', 'canary_factory', 'plugin_mount']);

/**
 * @param {unknown} value
 * @returns {string | null}
 */
export function findToolResultText(value) {
  const messages = collectToolResultMessages(value);
  const first = messages[0];
  return first === undefined ? null : first;
}

/**
 * @param {unknown} value
 * @returns {string | null}
 */
export function findLastToolResultText(value) {
  const messages = collectToolResultMessages(value);
  const last = messages[messages.length - 1];
  return last === undefined ? null : last;
}

/**
 * @param {unknown} value
 * @returns {string[]}
 */
function collectToolResultMessages(value) {
  const entries = Array.isArray(value)
    ? value
    : typeof value === 'object' &&
        value !== null &&
        Array.isArray(/** @type {{ messages?: unknown }} */ (value).messages)
      ? /** @type {{ messages: unknown[] }} */ (value).messages
      : null;
  if (entries === null) {
    return [];
  }
  /** @type {string[]} */
  const texts = [];
  for (const entry of entries) {
    if (typeof entry !== 'object' || entry === null) {
      continue;
    }
    const record = /** @type {Record<string, unknown>} */ (entry);
    const message =
      typeof record.message === 'object' && record.message !== null
        ? /** @type {Record<string, unknown>} */ (record.message)
        : record;
    if (message.role !== 'toolResult') {
      continue;
    }
    const content = message.content;
    if (!Array.isArray(content)) {
      continue;
    }
    const text = content
      .map((part) =>
        typeof part === 'object' &&
        part !== null &&
        /** @type {{ type?: unknown, text?: unknown }} */ (part).type === 'text'
          ? String(/** @type {{ text: unknown }} */ (part).text)
          : '',
      )
      .join('\n');
    if (text.length > 0) {
      texts.push(text);
    }
  }
  return texts;
}

/**
 * @param {import('../../src/bootstrap/trace.mjs').TraceRecord[]} records
 */
export function adapterRecords(records) {
  return records.filter((entry) => entry.identity === HOST_ADAPTER_IDENTITY);
}

/**
 * @param {import('../../src/bootstrap/trace.mjs').TraceRecord[]} adapter
 */
export function lifecycleCounts(adapter) {
  return {
    imports: adapter.filter((entry) => entry.eventType === 'adapter_import').length,
    disposes: adapter.filter((entry) => entry.eventType === 'adapter_dispose').length,
    ready: adapter.filter((entry) => entry.eventType === 'membrane_ready').length,
  };
}

/**
 * @param {import('../../src/bootstrap/trace.mjs').TraceRecord[]} adapter
 */
function hasDisposeBeforeReady(adapter) {
  return adapter.some((dispose, disposeIndex) => {
    if (dispose.eventType !== 'adapter_dispose') {
      return false;
    }
    return adapter.slice(disposeIndex + 1).some((entry) => entry.eventType === 'membrane_ready');
  });
}

/**
 * @param {import('../../src/bootstrap/trace.mjs').TraceRecord[]} records
 * @param {string[]} failures
 * @param {string | null} expectedRunId
 */
export function launchProvenanceChecks(records, failures, expectedRunId) {
  const hostSpawns = records.filter((entry) => entry.eventType === 'host_spawn');
  if (hostSpawns.length !== 1 || hostSpawns[0]?.identity !== HOST_SPAWN_IDENTITY) {
    failures.push(`expected exactly 1 membrane-pi host_spawn record, found ${hostSpawns.length}`);
  }
  const forbidden = records.filter((entry) => FORBIDDEN_LAUNCH_EVENTS.has(entry.eventType));
  if (forbidden.length > 0) {
    failures.push(
      `expected zero canary/plugin launch records, found ${forbidden.map((entry) => entry.eventType).join(',')}`,
    );
  }
  if (expectedRunId !== null) {
    const mismatched = records.filter((entry) => entry.runId !== expectedRunId);
    if (mismatched.length > 0) {
      failures.push(`trace contains ${mismatched.length} record(s) from an unexpected run`);
    }
  }
}

/**
 * The point at which a post-reload prompt may start. This deliberately requires the
 * reloaded adapter's readiness record, not merely an idle model stream.
 *
 * @param {import('../../src/bootstrap/trace.mjs').TraceRecord[]} records
 * @param {number} [completedReloads]
 */
export function isReloadLifecycleReady(records, completedReloads = 1) {
  const adapter = adapterRecords(records);
  const counts = lifecycleCounts(adapter);
  const hostSpawns = records.filter((entry) => entry.eventType === 'host_spawn');
  const forbidden = records.filter((entry) => FORBIDDEN_LAUNCH_EVENTS.has(entry.eventType));
  const expectedEpochs = completedReloads + 1;
  return (
    hostSpawns.length === 1 &&
    hostSpawns[0]?.identity === HOST_SPAWN_IDENTITY &&
    forbidden.length === 0 &&
    counts.imports >= expectedEpochs &&
    counts.disposes >= completedReloads &&
    counts.ready >= expectedEpochs &&
    hasDisposeBeforeReady(adapter)
  );
}

/**
 * @param {import('../../src/bootstrap/trace.mjs').TraceRecord[]} records
 * @param {string[]} failures
 * @param {string | null} expectedRunId
 * @param {number} reloadCount
 */
export function traceChecks(records, failures, expectedRunId, reloadCount) {
  launchProvenanceChecks(records, failures, expectedRunId);
  const adapter = adapterRecords(records);
  const counts = lifecycleCounts(adapter);
  const expectedEpochs = reloadCount + 1;
  if (counts.imports !== expectedEpochs) {
    failures.push(
      `expected exactly ${expectedEpochs} adapter_import records, found ${counts.imports}`,
    );
  }
  if (counts.disposes !== expectedEpochs) {
    failures.push(
      `expected exactly ${expectedEpochs} adapter_dispose records, found ${counts.disposes}`,
    );
  }
  if (counts.ready !== expectedEpochs) {
    failures.push(
      `expected exactly ${expectedEpochs} membrane_ready records, found ${counts.ready}`,
    );
  }
  if (!hasDisposeBeforeReady(adapter)) {
    failures.push('expected adapter_dispose followed by a later membrane_ready');
  }
  const lifecycle = adapter.map((entry) => entry.eventType);
  if (JSON.stringify(lifecycle) !== JSON.stringify(expectedTraceLifecycle(reloadCount))) {
    failures.push(
      `expected the complete reload/shutdown trace lifecycle, found ${lifecycle.join(',')}`,
    );
  }
  return counts;
}

/**
 * @param {ReadonlyArray<Readonly<Record<string, unknown>>>} evidence
 * @param {string[]} failures
 * @param {string | null} expectedRunId
 * @param {number} reloadCount
 * @param {boolean} [crashMode] when true, require the invocation-crash trap shape
 *   (`trapClass: 'backend'`, `kernel_echo` committed before the trap, capability
 *   decisions recorded) instead of the graceful `trapClass: null` shape
 */
export function hostEvidenceChecks(
  evidence,
  failures,
  expectedRunId,
  reloadCount,
  crashMode = false,
) {
  if (expectedRunId !== null) {
    const mismatched = evidence.filter((record) => record.runId !== expectedRunId);
    if (mismatched.length > 0) {
      failures.push(`host evidence contains ${mismatched.length} record(s) from an unexpected run`);
    }
  }
  const ready = evidence.filter((record) => record.event === 'host_ready');
  const disposes = evidence.filter((record) => record.event === 'host_dispose');
  const expectedEpochs = reloadCount + 1;
  if (ready.length !== expectedEpochs) {
    failures.push(`expected exactly ${expectedEpochs} host_ready records, found ${ready.length}`);
  }
  if (disposes.length !== expectedEpochs) {
    failures.push(
      `expected exactly ${expectedEpochs} host_dispose records, found ${disposes.length}`,
    );
  }
  const lifecycle = evidence.map(
    (record) => `${String(record.event)}:${String(record.instanceEpoch)}`,
  );
  if (JSON.stringify(lifecycle) !== JSON.stringify(expectedEvidenceLifecycle(reloadCount))) {
    failures.push(`expected the complete host evidence lifecycle, found ${lifecycle.join(',')}`);
  }
  for (let index = 1; index < ready.length; index += 1) {
    const previousEpoch = /** @type {number} */ (ready[index - 1].instanceEpoch);
    const currentEpoch = /** @type {number} */ (ready[index].instanceEpoch);
    if (!(currentEpoch > previousEpoch)) {
      failures.push(
        `host_ready instanceEpoch values are not strictly increasing (${previousEpoch} then ${currentEpoch})`,
      );
    }
    const previous = /** @type {string[]} */ (ready[index - 1].registeredToolNames);
    const existing = /** @type {string[]} */ (ready[index].existingToolNames);
    const stale = previous.filter((name) => existing.includes(name));
    if (stale.length > 0) {
      failures.push(
        `epoch ${String(currentEpoch)} observed stale tool registrations from an earlier epoch: ${stale.join(',')}`,
      );
    }
  }
  for (const readyRecord of ready) {
    if (crashMode) {
      const registered = /** @type {string[]} */ (readyRecord.registeredToolNames);
      if (!registered.includes('kernel_echo')) {
        failures.push(
          `host_ready (epoch ${String(readyRecord.instanceEpoch)}) did not register kernel_echo before the crash`,
        );
      }
    }
    const matches = disposes.filter(
      (record) =>
        record.instanceEpoch === readyRecord.instanceEpoch &&
        record.pluginId === readyRecord.pluginId,
    );
    if (matches.length !== 1) {
      failures.push(
        `expected exactly 1 host_dispose for host_ready epoch ${String(readyRecord.instanceEpoch)}, found ${matches.length}`,
      );
    }
  }
  for (const record of disposes) {
    const epoch = String(record.instanceEpoch);
    if (record.exitObserved !== true) {
      failures.push(`host_dispose (epoch ${epoch}) did not observe backend exit`);
    }
    if (record.retainedResources !== 0) {
      failures.push(
        `host_dispose (epoch ${epoch}) retained ${String(record.retainedResources)} resource(s)`,
      );
    }
    const finalRegistrations = /** @type {string[]} */ (record.finalRegistrations);
    if (finalRegistrations.length > 0) {
      failures.push(
        `host_dispose (epoch ${epoch}) reported final registrations: ${finalRegistrations.join(',')}`,
      );
    }
    if (crashMode) {
      if (record.trapClass !== 'backend') {
        failures.push(
          `host_dispose (epoch ${epoch}) reported trap class ${String(record.trapClass)}, expected the backend invocation trap`,
        );
      }
      const committed = /** @type {string[]} */ (record.committedBeforeTrap);
      if (!committed.includes('kernel_echo')) {
        failures.push(`host_dispose (epoch ${epoch}) did not commit kernel_echo before the trap`);
      }
      const decisionIds = /** @type {unknown[]} */ (record.capabilityDecisionIds);
      if (decisionIds.length === 0) {
        failures.push(
          `host_dispose (epoch ${epoch}) recorded no capability decisions before the crash`,
        );
      }
    } else if (record.trapClass !== null) {
      failures.push(
        `host_dispose (epoch ${epoch}) reported trap class ${String(record.trapClass)}`,
      );
    }
  }
}

/**
 * @param {{
 *   records: import('../../src/bootstrap/trace.mjs').TraceRecord[],
 *   errorMessage: string | null,
 *   preReloadToolText: string | null,
 *   postReloadToolText: string | null,
 *   postReloadAssistantText: string,
 *   reloadCommandObserved?: boolean,
 *   modelReselected?: boolean,
 *   hostEvidence?: ReadonlyArray<Readonly<Record<string, unknown>>> | null,
 *   hostEvidenceError?: string | null,
 *   expectedRunId?: string | null,
 *   messageCountAfterReload?: number | null,
 *   messageCountAfterPostPrompt?: number | null,
 *   hostExitCode?: number | null,
 *   hostSignalCode?: string | null,
 * }} input
 */
export function evaluateReloadEvidence(input) {
  /** @type {string[]} */
  const failures = [];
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
  if (input.preReloadToolText === null || !input.preReloadToolText.includes('hello')) {
    failures.push('pre-reload tool result did not reach the transcript');
  }
  if (input.postReloadToolText === null || !input.postReloadToolText.includes('hello')) {
    failures.push('post-reload tool result did not reach the transcript');
  }
  if (!input.postReloadAssistantText.includes('post-reload membrane tool completed')) {
    failures.push('post-reload final assistant text did not follow the tool result');
  }
  if (
    typeof input.messageCountAfterReload !== 'number' ||
    typeof input.messageCountAfterPostPrompt !== 'number' ||
    !(input.messageCountAfterPostPrompt > input.messageCountAfterReload)
  ) {
    failures.push('post-reload prompt did not increase the transcript message count');
  }
  if (input.hostEvidenceError) {
    failures.push(`host evidence could not be read: ${input.hostEvidenceError}`);
  } else if (!Array.isArray(input.hostEvidence) || input.hostEvidence.length === 0) {
    failures.push('host evidence is missing');
  } else {
    hostEvidenceChecks(input.hostEvidence, failures, input.expectedRunId ?? null, 1);
  }
  return {
    status: failures.length === 0 ? 'pass' : 'fail',
    failures,
    counts,
  };
}

/**
 * Evaluate the two-reload lifecycle case. The input arrays contain the initial turn
 * followed by one entry per reload for tool results and message counts, and one
 * post-reload assistant text per reload.
 *
 * @param {{
 *   records: import('../../src/bootstrap/trace.mjs').TraceRecord[],
 *   errorMessage: string | null,
 *   toolTexts: Array<string | null>,
 *   postReloadAssistantTexts: string[],
 *   reloadCommandObserved?: boolean,
 *   modelReselected?: boolean,
 *   hostEvidence?: ReadonlyArray<Readonly<Record<string, unknown>>> | null,
 *   hostEvidenceError?: string | null,
 *   expectedRunId?: string | null,
 *   messageCountsAfterReload?: Array<number | null>,
 *   messageCountsAfterTurn?: Array<number | null>,
 *   hostExitCode?: number | null,
 *   hostSignalCode?: string | null,
 * }} input
 */
export function evaluateLifecycleEvidence(input) {
  const reloadCount = 2;
  /** @type {string[]} */
  const failures = [];
  const counts = traceChecks(input.records, failures, input.expectedRunId ?? null, reloadCount);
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
  if (input.toolTexts[0] == null || !input.toolTexts[0].includes('hello')) {
    failures.push('pre-reload tool result did not reach the transcript');
  }
  for (let index = 1; index <= reloadCount; index += 1) {
    const text = input.toolTexts[index];
    if (text == null || !text.includes('hello')) {
      failures.push(
        index === 1
          ? 'post-reload tool result did not reach the transcript'
          : `post-reload ${index} tool result did not reach the transcript`,
      );
    }
  }
  if (input.postReloadAssistantTexts.length !== reloadCount) {
    failures.push(
      `expected ${reloadCount} post-reload assistant turns, found ${input.postReloadAssistantTexts.length}`,
    );
  } else {
    const expectedMarkers = [
      'post-reload membrane tool completed',
      'post-reload 2 membrane tool completed',
    ];
    for (let index = 0; index < reloadCount; index += 1) {
      if (!input.postReloadAssistantTexts[index].includes(expectedMarkers[index])) {
        failures.push(
          index === 0
            ? 'post-reload final assistant text did not follow the tool result'
            : `post-reload ${index + 1} final assistant text did not follow the tool result`,
        );
      }
    }
  }
  const countsAfterReload = input.messageCountsAfterReload;
  const countsAfterTurn = input.messageCountsAfterTurn;
  const countsGrew =
    Array.isArray(countsAfterReload) &&
    Array.isArray(countsAfterTurn) &&
    countsAfterReload.length === reloadCount &&
    countsAfterTurn.length === reloadCount &&
    countsAfterReload.every(
      (baseline, index) =>
        typeof baseline === 'number' &&
        typeof countsAfterTurn[index] === 'number' &&
        /** @type {number} */ (countsAfterTurn[index]) > baseline,
    );
  if (!countsGrew) {
    failures.push('every post-reload prompt did not increase the transcript message count');
  }
  if (input.hostEvidenceError) {
    failures.push(`host evidence could not be read: ${input.hostEvidenceError}`);
  } else if (!Array.isArray(input.hostEvidence) || input.hostEvidence.length === 0) {
    failures.push('host evidence is missing');
  } else {
    hostEvidenceChecks(input.hostEvidence, failures, input.expectedRunId ?? null, reloadCount);
  }
  return {
    status: failures.length === 0 ? 'pass' : 'fail',
    failures,
    counts,
  };
}
