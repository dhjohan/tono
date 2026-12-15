import assert from 'node:assert/strict';
import test from 'node:test';

import {
  evaluateLifecycleEvidence,
  evaluateReloadEvidence,
  findLastToolResultText,
  findToolResultText,
  isReloadLifecycleReady,
} from '../../scripts/bootstrap/host-adapter-reload-evidence.mjs';

const RUN_ID = 'v1:12345678-1234-4123-8123-123456789abc';
const OTHER_RUN_ID = 'v1:abcdef12-1234-4123-8123-123456789abc';
const TIMESTAMP = '2026-12-14T00:00:00.000Z';
const TOOL_RESULT = '{"name":"kernel_echo","value":"hello"}';

/**
 * @typedef {Object} ReloadInput
 * @property {import('../../src/bootstrap/trace.mjs').TraceRecord[]} records
 * @property {string | null} errorMessage
 * @property {string | null} preReloadToolText
 * @property {string | null} postReloadToolText
 * @property {string} postReloadAssistantText
 * @property {boolean} reloadCommandObserved
 * @property {boolean} modelReselected
 * @property {Array<Record<string, unknown>> | null} hostEvidence
 * @property {string | null} hostEvidenceError
 * @property {string} expectedRunId
 * @property {number} messageCountAfterReload
 * @property {number} messageCountAfterPostPrompt
 * @property {number | null} hostExitCode
 * @property {string | null} hostSignalCode
 */

/**
 * @typedef {Object} LifecycleInput
 * @property {import('../../src/bootstrap/trace.mjs').TraceRecord[]} records
 * @property {string | null} errorMessage
 * @property {Array<string | null>} toolTexts
 * @property {string[]} postReloadAssistantTexts
 * @property {boolean} reloadCommandObserved
 * @property {boolean} modelReselected
 * @property {Array<Record<string, unknown>> | null} hostEvidence
 * @property {string | null} hostEvidenceError
 * @property {string} expectedRunId
 * @property {number[]} messageCountsAfterReload
 * @property {number[]} messageCountsAfterTurn
 * @property {number | null} hostExitCode
 * @property {string | null} hostSignalCode
 */

/**
 * @param {import('../../src/bootstrap/trace.mjs').TraceEventType} eventType
 * @param {number} sequence
 * @returns {import('../../src/bootstrap/trace.mjs').TraceRecord}
 */
function traceRecord(eventType, sequence) {
  return {
    runId: RUN_ID,
    host: 'pi',
    launchMode: 'managed',
    eventType,
    identity: 'membrane-pi-host-adapter',
    sourcePath: '<membrane-host-adapter>',
    pid: 123,
    ppid: 100,
    perProcessSequence: sequence,
    wallTimestamp: TIMESTAMP,
    monotonicTimestamp: sequence,
    artifactDigest: 'a'.repeat(64),
  };
}

function hostSpawnRecord() {
  return {
    ...traceRecord('host_spawn', 1),
    identity: 'membrane-pi',
    sourcePath: '<wrapper>',
    pid: 100,
    ppid: 99,
  };
}

/**
 * @param {number} reloadCount
 */
function passingTraceForReloads(reloadCount) {
  const records = [hostSpawnRecord()];
  let sequence = 1;
  for (let epoch = 1; epoch <= reloadCount + 1; epoch += 1) {
    records.push(traceRecord('adapter_import', sequence));
    sequence += 1;
    records.push(traceRecord('membrane_ready', sequence));
    sequence += 1;
    records.push(traceRecord('adapter_dispose', sequence));
    sequence += 1;
  }
  return records;
}

function passingTrace() {
  return passingTraceForReloads(1);
}

/**
 * @param {number} epoch
 * @param {Record<string, unknown>} [overrides]
 * @returns {Record<string, unknown>}
 */
function readyRecord(epoch, overrides = {}) {
  return {
    schema: 'membrane.host.evidence.v1',
    event: 'host_ready',
    runId: RUN_ID,
    pluginId: 'host-adapter-fixture',
    instanceEpoch: epoch,
    existingToolNames: ['read'],
    registeredToolNames: ['kernel_echo'],
    pid: 123,
    wallTimestamp: TIMESTAMP,
    ...overrides,
  };
}

/**
 * @param {number} epoch
 * @param {Record<string, unknown>} [overrides]
 * @returns {Record<string, unknown>}
 */
function disposeRecord(epoch, overrides = {}) {
  return {
    schema: 'membrane.host.evidence.v1',
    event: 'host_dispose',
    runId: RUN_ID,
    pluginId: 'host-adapter-fixture',
    instanceEpoch: epoch,
    registeredToolNames: ['kernel_echo'],
    retainedResources: 0,
    finalRegistrations: [],
    exitObserved: true,
    trapClass: null,
    committedBeforeTrap: ['kernel_echo'],
    capabilityDecisionIds: ['dec-0123456789abcdef'],
    pid: 123,
    wallTimestamp: TIMESTAMP,
    ...overrides,
  };
}

/**
 * @param {number} reloadCount
 */
function passingEvidenceForReloads(reloadCount) {
  return Array.from({ length: reloadCount + 1 }, (_value, index) => {
    const epoch = index + 1;
    return [readyRecord(epoch), disposeRecord(epoch)];
  }).flat();
}

function passingEvidence() {
  return passingEvidenceForReloads(1);
}

/**
 * @returns {ReloadInput}
 */
function passingInput() {
  return {
    records: passingTrace(),
    errorMessage: null,
    preReloadToolText: TOOL_RESULT,
    postReloadToolText: TOOL_RESULT,
    postReloadAssistantText: 'post-reload membrane tool completed',
    reloadCommandObserved: true,
    modelReselected: true,
    hostEvidence: passingEvidence(),
    hostEvidenceError: null,
    expectedRunId: RUN_ID,
    messageCountAfterReload: 4,
    messageCountAfterPostPrompt: 8,
    hostExitCode: 0,
    hostSignalCode: null,
  };
}

/**
 * @returns {LifecycleInput}
 */
function passingLifecycleInput() {
  return {
    records: passingTraceForReloads(2),
    errorMessage: null,
    toolTexts: [TOOL_RESULT, TOOL_RESULT, TOOL_RESULT],
    postReloadAssistantTexts: [
      'post-reload membrane tool completed',
      'post-reload 2 membrane tool completed',
    ],
    reloadCommandObserved: true,
    modelReselected: true,
    hostEvidence: passingEvidenceForReloads(2),
    hostEvidenceError: null,
    expectedRunId: RUN_ID,
    messageCountsAfterReload: [5, 9],
    messageCountsAfterTurn: [9, 13],
    hostExitCode: 0,
    hostSignalCode: null,
  };
}

/**
 * @param {ReloadInput} input
 * @returns {Array<Record<string, unknown>>}
 */
function mutableEvidence(input) {
  assert.ok(input.hostEvidence !== null);
  return input.hostEvidence;
}

test('reload evidence passes only with the complete two-epoch lifecycle and a fresh turn', () => {
  const evaluation = evaluateReloadEvidence(passingInput());
  assert.deepEqual(evaluation, {
    status: 'pass',
    failures: [],
    counts: { imports: 2, disposes: 2, ready: 2 },
  });
  assert.equal(isReloadLifecycleReady(passingTrace()), true);
});

test('reload evidence rejects independent retention, lifecycle, and transcript failures', () => {
  /** @type {Array<{ name: string, expected: string, mutate: (input: ReturnType<typeof passingInput>) => void }>} */
  const cases = [
    {
      name: 'retained resources',
      expected: 'retained 1 resource',
      mutate: (input) => {
        mutableEvidence(input)[1].retainedResources = 1;
      },
    },
    {
      name: 'final registrations',
      expected: 'final registrations',
      mutate: (input) => {
        mutableEvidence(input)[1].finalRegistrations = ['kernel_echo'];
      },
    },
    {
      name: 'unobserved backend exit',
      expected: 'did not observe backend exit',
      mutate: (input) => {
        mutableEvidence(input)[1].exitObserved = false;
      },
    },
    {
      name: 'trap during disposal',
      expected: 'trap class backend',
      mutate: (input) => {
        mutableEvidence(input)[1].trapClass = 'backend';
      },
    },
    {
      name: 'stale old tool registration',
      expected: 'stale tool registrations',
      mutate: (input) => {
        mutableEvidence(input)[2].existingToolNames = ['read', 'kernel_echo'];
      },
    },
    {
      name: 'non-increasing epochs',
      expected: 'not strictly increasing',
      mutate: (input) => {
        mutableEvidence(input)[2].instanceEpoch = 1;
      },
    },
    {
      name: 'missing reloaded readiness',
      expected: 'exactly 2 host_ready',
      mutate: (input) => {
        mutableEvidence(input).splice(2, 1);
      },
    },
    {
      name: 'missing epoch disposal',
      expected: 'exactly 2 host_dispose',
      mutate: (input) => {
        mutableEvidence(input).splice(1, 1);
      },
    },
    {
      name: 'wrong evidence run',
      expected: 'unexpected run',
      mutate: (input) => {
        mutableEvidence(input)[0].runId = OTHER_RUN_ID;
      },
    },
    {
      name: 'missing evidence',
      expected: 'host evidence is missing',
      mutate: (input) => {
        input.hostEvidence = null;
      },
    },
    {
      name: 'unreadable evidence',
      expected: 'host evidence could not be read',
      mutate: (input) => {
        input.hostEvidenceError = 'malformed record';
      },
    },
    {
      name: 'no post-reload message growth',
      expected: 'message count',
      mutate: (input) => {
        input.messageCountAfterPostPrompt = input.messageCountAfterReload;
      },
    },
    {
      name: 'missing dispose-before-ready ordering',
      expected: 'adapter_dispose followed by a later membrane_ready',
      mutate: (input) => {
        input.records.splice(3, 1);
      },
    },
    {
      name: 'missing second adapter import',
      expected: 'exactly 2 adapter_import',
      mutate: (input) => {
        input.records.splice(4, 1);
      },
    },
    {
      name: 'missing final trace disposal',
      expected: 'exactly 2 adapter_dispose',
      mutate: (input) => {
        input.records.pop();
      },
    },
    {
      name: 'stale assistant text',
      expected: 'final assistant text',
      mutate: (input) => {
        input.postReloadAssistantText = 'membrane tool completed';
      },
    },
    {
      name: 'missing reload command',
      expected: 'did not expose',
      mutate: (input) => {
        input.reloadCommandObserved = false;
      },
    },
    {
      name: 'model not reselected',
      expected: 'not reselected',
      mutate: (input) => {
        input.modelReselected = false;
      },
    },
    {
      name: 'missing post-reload tool result',
      expected: 'post-reload tool result',
      mutate: (input) => {
        input.postReloadToolText = null;
      },
    },
    {
      name: 'missing host spawn',
      expected: 'exactly 1 membrane-pi host_spawn',
      mutate: (input) => {
        input.records.splice(0, 1);
      },
    },
    {
      name: 'duplicate host spawn',
      expected: 'exactly 1 membrane-pi host_spawn',
      mutate: (input) => {
        input.records.unshift(hostSpawnRecord());
      },
    },
    {
      name: 'forbidden canary launch record',
      expected: 'zero canary/plugin launch records',
      mutate: (input) => {
        input.records.splice(1, 0, traceRecord('canary_import', 99));
      },
    },
    {
      name: 'trace from unexpected run',
      expected: 'unexpected run',
      mutate: (input) => {
        input.records[1].runId = OTHER_RUN_ID;
      },
    },
    {
      name: 'nonzero host exit',
      expected: 'did not exit gracefully',
      mutate: (input) => {
        input.hostExitCode = 3;
      },
    },
    {
      name: 'signaled host exit',
      expected: 'did not exit gracefully',
      mutate: (input) => {
        input.hostExitCode = null;
        input.hostSignalCode = 'SIGTERM';
      },
    },
    {
      name: 'reported case error',
      expected: 'case reported error',
      mutate: (input) => {
        input.errorMessage = 'boom';
      },
    },
  ];

  for (const broken of cases) {
    const input = passingInput();
    broken.mutate(input);
    const evaluation = evaluateReloadEvidence(input);
    assert.equal(evaluation.status, 'fail', broken.name);
    assert.ok(
      evaluation.failures.some((failure) => failure.includes(broken.expected)),
      `${broken.name}: ${evaluation.failures.join('; ')}`,
    );
  }
});

test('lifecycle evidence passes only with two complete reloads and fresh turns', () => {
  assert.deepEqual(evaluateLifecycleEvidence(passingLifecycleInput()), {
    status: 'pass',
    failures: [],
    counts: { imports: 3, disposes: 3, ready: 3 },
  });
  assert.equal(isReloadLifecycleReady(passingTraceForReloads(2), 2), true);
  assert.equal(isReloadLifecycleReady(passingTraceForReloads(1), 2), false);
});

test('lifecycle evidence rejects third-epoch and second-turn failures', () => {
  /** @type {Array<{ name: string, expected: string, mutate: (input: LifecycleInput) => void }>} */
  const cases = [
    {
      name: 'missing third disposal',
      expected: 'exactly 3 adapter_dispose',
      mutate: (input) => {
        input.records.pop();
      },
    },
    {
      name: 'stale tool at third epoch',
      expected: 'stale tool registrations',
      mutate: (input) => {
        const evidence = /** @type {Array<Record<string, unknown>>} */ (input.hostEvidence);
        evidence[4].existingToolNames = ['read', 'kernel_echo'];
      },
    },
    {
      name: 'second assistant turn reused first marker',
      expected: 'post-reload 2 final assistant text',
      mutate: (input) => {
        input.postReloadAssistantTexts[1] = 'post-reload membrane tool completed';
      },
    },
    {
      name: 'second message count did not grow',
      expected: 'message count',
      mutate: (input) => {
        input.messageCountsAfterTurn[1] = input.messageCountsAfterReload[1];
      },
    },
    {
      name: 'third epoch retained a resource',
      expected: 'host_dispose (epoch 3) retained',
      mutate: (input) => {
        const evidence = /** @type {Array<Record<string, unknown>>} */ (input.hostEvidence);
        evidence[5].retainedResources = 1;
      },
    },
  ];
  for (const broken of cases) {
    const input = passingLifecycleInput();
    broken.mutate(input);
    const evaluation = evaluateLifecycleEvidence(input);
    assert.equal(evaluation.status, 'fail', broken.name);
    assert.ok(
      evaluation.failures.some((failure) => failure.includes(broken.expected)),
      `${broken.name}: ${evaluation.failures.join('; ')}`,
    );
  }
});

test('reload readiness polling never accepts idle-looking or partial lifecycle traces', () => {
  assert.equal(isReloadLifecycleReady([]), false);
  assert.equal(isReloadLifecycleReady(passingTrace().slice(0, 3)), false);
  assert.equal(isReloadLifecycleReady(passingTrace().slice(0, 4)), false);
  assert.equal(isReloadLifecycleReady(passingTrace().slice(1)), false);

  const withoutEarlyDispose = passingTrace();
  withoutEarlyDispose.splice(3, 1);
  assert.equal(isReloadLifecycleReady(withoutEarlyDispose), false);

  const disposeOnlyAfterSecondReady = [
    hostSpawnRecord(),
    traceRecord('adapter_import', 1),
    traceRecord('membrane_ready', 2),
    traceRecord('adapter_import', 3),
    traceRecord('membrane_ready', 4),
    traceRecord('adapter_dispose', 5),
  ];
  assert.equal(isReloadLifecycleReady(disposeOnlyAfterSecondReady), false);
});

test('tool result helpers distinguish the first and last public transcript results', () => {
  const envelope = {
    messages: [
      { role: 'user', content: [{ type: 'text', text: 'call' }] },
      {
        role: 'toolResult',
        content: [{ type: 'text', text: '{"name":"kernel_echo","value":"first"}' }],
      },
      {
        message: {
          role: 'toolResult',
          content: [{ type: 'text', text: TOOL_RESULT }],
        },
      },
    ],
  };
  assert.equal(findToolResultText(envelope), '{"name":"kernel_echo","value":"first"}');
  assert.equal(findLastToolResultText(envelope), TOOL_RESULT);
  assert.equal(findLastToolResultText({ messages: [] }), null);
  assert.equal(findLastToolResultText('not-a-transcript'), null);
});
