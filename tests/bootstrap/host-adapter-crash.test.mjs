import assert from 'node:assert/strict';
import test from 'node:test';

import { evaluateCrashEvidence } from '../../scripts/bootstrap/host-adapter-crash-evidence.mjs';

const RUN_ID = 'v1:12345678-1234-4123-8123-123456789abc';
const OTHER_RUN_ID = 'v1:abcdef12-1234-4123-8123-123456789abc';
const TIMESTAMP = '2026-12-14T00:00:00.000Z';
const DENIED = 'membrane tool call denied: E_TRAP_DESTROYED';
const SUCCESS = '{"name":"kernel_echo","value":"hello"}';

/**
 * @typedef {Object} CrashInput
 * @property {import('../../src/bootstrap/trace.mjs').TraceRecord[]} records
 * @property {string | null} errorMessage
 * @property {Array<string | null>} toolTexts
 * @property {string[]} assistantTexts
 * @property {boolean} reloadCommandObserved
 * @property {boolean} modelReselected
 * @property {string} expectedPluginId
 * @property {Array<Record<string, unknown>> | null} hostEvidence
 * @property {string | null} hostEvidenceError
 * @property {string} expectedRunId
 * @property {Array<number | null>} messageCountBeforeTurns
 * @property {Array<number | null>} messageCountAfterTurns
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

function passingTrace() {
  return [
    hostSpawnRecord(),
    traceRecord('adapter_import', 1),
    traceRecord('membrane_ready', 2),
    traceRecord('adapter_dispose', 3),
    traceRecord('adapter_import', 4),
    traceRecord('membrane_ready', 5),
    traceRecord('adapter_dispose', 6),
  ];
}

/**
 * @param {number} epoch
 * @param {Record<string, unknown>} [overrides]
 */
function readyRecord(epoch, overrides = {}) {
  return {
    schema: 'membrane.host.evidence.v1',
    event: 'host_ready',
    runId: RUN_ID,
    pluginId: 'host-adapter-crash-fixture',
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
 */
function disposeRecord(epoch, overrides = {}) {
  return {
    schema: 'membrane.host.evidence.v1',
    event: 'host_dispose',
    runId: RUN_ID,
    pluginId: 'host-adapter-crash-fixture',
    instanceEpoch: epoch,
    registeredToolNames: ['kernel_echo'],
    retainedResources: 0,
    finalRegistrations: [],
    exitObserved: true,
    trapClass: 'backend',
    committedBeforeTrap: ['kernel_echo'],
    capabilityDecisionIds: ['dec-0123456789abcdef'],
    pid: 123,
    wallTimestamp: TIMESTAMP,
    ...overrides,
  };
}

/**
 * @returns {CrashInput}
 */
function passingInput() {
  return {
    records: passingTrace(),
    errorMessage: null,
    toolTexts: [DENIED, DENIED, DENIED],
    assistantTexts: [
      'membrane tool completed',
      'post-reload membrane tool completed',
      'post-reload 2 membrane tool completed',
    ],
    reloadCommandObserved: true,
    modelReselected: true,
    expectedPluginId: 'host-adapter-crash-fixture',
    hostEvidence: [readyRecord(1), disposeRecord(1), readyRecord(2), disposeRecord(2)],
    hostEvidenceError: null,
    expectedRunId: RUN_ID,
    messageCountBeforeTurns: [0, 5, 9],
    messageCountAfterTurns: [5, 9, 13],
    hostExitCode: 0,
    hostSignalCode: null,
  };
}

/**
 * @param {ReturnType<typeof passingInput>} input
 */
function mutableEvidence(input) {
  assert.ok(input.hostEvidence !== null);
  return /** @type {Array<Record<string, unknown>>} */ (input.hostEvidence);
}

test('crash evidence passes only with post-readiness trap disposal and denied turns', () => {
  assert.deepEqual(evaluateCrashEvidence(passingInput()), {
    status: 'pass',
    failures: [],
    counts: { imports: 2, disposes: 2, ready: 2 },
  });
});

test('crash evidence rejects independent trap, cleanup, stale, and transcript failures', () => {
  /** @type {Array<{ name: string, expected: string, mutate: (input: ReturnType<typeof passingInput>) => void }>} */
  const cases = [
    {
      name: 'missing trap class',
      expected: 'expected the backend invocation trap',
      mutate: (input) => {
        mutableEvidence(input)[1].trapClass = null;
      },
    },
    {
      name: 'wrong trap class',
      expected: 'expected the backend invocation trap',
      mutate: (input) => {
        mutableEvidence(input)[3].trapClass = 'guest';
      },
    },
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
      name: 'nothing committed before trap',
      expected: 'did not commit kernel_echo before the trap',
      mutate: (input) => {
        mutableEvidence(input)[1].committedBeforeTrap = [];
      },
    },
    {
      name: 'no capability decisions',
      expected: 'recorded no capability decisions',
      mutate: (input) => {
        mutableEvidence(input)[1].capabilityDecisionIds = [];
      },
    },
    {
      name: 'stale tool at second epoch',
      expected: 'stale tool registrations',
      mutate: (input) => {
        mutableEvidence(input)[2].existingToolNames = ['read', 'kernel_echo'];
      },
    },
    {
      name: 'crash before registration',
      expected: 'did not register kernel_echo before the crash',
      mutate: (input) => {
        mutableEvidence(input)[0].registeredToolNames = [];
      },
    },
    {
      name: 'successful result after crash',
      expected: 'unexpectedly succeeded after the crash',
      mutate: (input) => {
        input.toolTexts[1] = SUCCESS;
      },
    },
    {
      name: 'post-reload turn not denied',
      expected: 'post-reload crash tool result was not the terminal',
      mutate: (input) => {
        input.toolTexts[2] = 'membrane tool completed without a tool result';
      },
    },
    {
      name: 'post-crash message count did not grow',
      expected: 'did not increase the transcript message count',
      mutate: (input) => {
        input.messageCountAfterTurns[1] = input.messageCountBeforeTurns[1];
      },
    },
    {
      name: 'missing second disposal evidence',
      expected: 'exactly 2 host_dispose',
      mutate: (input) => {
        mutableEvidence(input).splice(3, 1);
      },
    },
    {
      name: 'wrong plugin evidence',
      expected: 'unexpected plugin',
      mutate: (input) => {
        mutableEvidence(input)[0].pluginId = 'host-adapter-fixture';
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
      name: 'nonzero host exit',
      expected: 'did not exit gracefully',
      mutate: (input) => {
        input.hostExitCode = 3;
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
      name: 'forbidden canary launch record',
      expected: 'zero canary/plugin launch records',
      mutate: (input) => {
        input.records.splice(1, 0, traceRecord('canary_import', 99));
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
    const evaluation = evaluateCrashEvidence(input);
    assert.equal(evaluation.status, 'fail', broken.name);
    assert.ok(
      evaluation.failures.some((failure) => failure.includes(broken.expected)),
      `${broken.name}: ${evaluation.failures.join('; ')}`,
    );
  }
});
