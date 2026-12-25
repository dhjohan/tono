import assert from 'node:assert/strict';
import test from 'node:test';

import {
  evaluateToolCallEvidence,
  findToolResultText,
} from '../../scripts/bootstrap/host-adapter-tool-call-evidence.mjs';

test('tool-call evidence requires the guest result and the following assistant turn', () => {
  assert.deepEqual(
    evaluateToolCallEvidence({
      toolResultText: '{"name":"kernel_echo","value":"hello"}',
      assistantText: 'membrane tool completed',
      errorMessage: null,
    }),
    { status: 'pass', failures: [] },
  );

  for (const broken of [
    { toolResultText: null, assistantText: 'membrane tool completed', errorMessage: null },
    {
      toolResultText: 'Tool kernel_echo not found',
      assistantText: 'membrane tool completed',
      errorMessage: null,
    },
    {
      toolResultText: 'kernel_echo failed while processing hello',
      assistantText: 'membrane tool completed',
      errorMessage: null,
    },
    {
      toolResultText: '{"name":"kernel_echo","value":"hello"}',
      assistantText: 'membrane tool completed',
      errorMessage: null,
      toolResultIsError: true,
      toolName: 'kernel_echo',
    },
    {
      toolResultText: '{"name":"kernel_echo","value":"hello"}',
      assistantText: 'membrane tool completed',
      errorMessage: null,
      toolResultIsError: false,
      toolName: 'other_tool',
    },
    {
      toolResultText: '{"name":"kernel_echo","value":"hello"}',
      assistantText: '',
      errorMessage: null,
    },
    {
      toolResultText: '{"name":"kernel_echo","value":"hello"}',
      assistantText: 'membrane tool completed',
      errorMessage: 'boom',
    },
  ]) {
    assert.equal(evaluateToolCallEvidence(broken).status, 'fail');
  }
});

/** @typedef {import('../../src/bootstrap/trace.mjs').TraceRecord} TraceRecord */
/** @typedef {import('../../src/bootstrap/trace.mjs').TraceEventType} TraceEventType */

const RUN_ID = 'v1:123e4567-e89b-42d3-a456-426655440000';

/**
 * @param {string} eventType
 * @param {number} sequence
 * @param {Partial<TraceRecord>} [overrides]
 * @returns {TraceRecord}
 */
function traceRecord(eventType, sequence, overrides = {}) {
  return {
    runId: RUN_ID,
    host: /** @type {const} */ ('pi'),
    launchMode: /** @type {const} */ ('managed'),
    eventType: /** @type {TraceEventType} */ (eventType),
    identity: eventType === 'host_spawn' ? 'membrane-pi' : 'membrane-pi-host-adapter',
    sourcePath: '<membrane-host-adapter>',
    pid: 1,
    ppid: 1,
    perProcessSequence: sequence,
    wallTimestamp: '2026-12-23T00:00:00.000Z',
    monotonicTimestamp: sequence,
    artifactDigest: 'a'.repeat(64),
    ...overrides,
  };
}

const PASSING_TRACE = ['host_spawn', 'adapter_import', 'membrane_ready', 'adapter_dispose'].map(
  (eventType, index) => traceRecord(eventType, index + 1),
);

const PASSING_TRANSCRIPT = {
  toolResultText: '{"name":"kernel_echo","value":"hello"}',
  assistantText: 'membrane tool completed',
  errorMessage: null,
};

test('a complete trace, graceful exit, and transcript pass', () => {
  const result = evaluateToolCallEvidence({
    ...PASSING_TRANSCRIPT,
    records: PASSING_TRACE,
    expectedRunId: RUN_ID,
    hostExitCode: 0,
    hostSignalCode: null,
    hostForcedTermination: false,
  });
  assert.deepEqual(result, { status: 'pass', failures: [] });
});

/** @type {Array<[string, (records: TraceRecord[]) => TraceRecord[]]>} */
const traceMutations = [
  [
    'missing adapter_dispose',
    (records) => records.filter((entry) => entry.eventType !== 'adapter_dispose'),
  ],
  ['a canary event in the trace', (records) => [...records, traceRecord('canary_import', 5)]],
  ['a duplicate host_spawn', (records) => [...records, traceRecord('host_spawn', 5)]],
  [
    'a foreign run id',
    (records) =>
      records.map((entry) => ({ ...entry, runId: 'v1:123e4567-e89b-42d3-a456-426655440099' })),
  ],
];

for (const [name, mutate] of traceMutations) {
  test(`trace failure: ${name} fails closed`, () => {
    const result = evaluateToolCallEvidence({
      ...PASSING_TRANSCRIPT,
      records: mutate(PASSING_TRACE.map((entry) => ({ ...entry }))),
      expectedRunId: RUN_ID,
      hostExitCode: 0,
      hostSignalCode: null,
      hostForcedTermination: false,
    });
    assert.equal(result.status, 'fail');
    assert.ok(result.failures.length > 0);
  });
}

test('a non-zero exit, a signal, or a forced termination fails closed', () => {
  for (const exit of [
    { hostExitCode: 1, hostSignalCode: null, hostForcedTermination: false },
    { hostExitCode: 0, hostSignalCode: 'SIGTERM', hostForcedTermination: false },
    { hostExitCode: 0, hostSignalCode: null, hostForcedTermination: true },
  ]) {
    const result = evaluateToolCallEvidence({
      ...PASSING_TRANSCRIPT,
      records: PASSING_TRACE,
      expectedRunId: RUN_ID,
      ...exit,
    });
    assert.equal(result.status, 'fail');
  }
});

test('an empty trace fails closed', () => {
  const result = evaluateToolCallEvidence({
    ...PASSING_TRANSCRIPT,
    records: [],
    expectedRunId: RUN_ID,
    hostExitCode: 0,
    hostSignalCode: null,
    hostForcedTermination: false,
  });
  assert.equal(result.status, 'fail');
});

test('findToolResultText reads the public get_messages envelope only', () => {
  const envelope = {
    messages: [
      { role: 'user', content: [{ type: 'text', text: 'call' }] },
      { role: 'assistant', content: [{ type: 'text', text: 'calling' }] },
      {
        role: 'toolResult',
        content: [{ type: 'text', text: '{"name":"kernel_echo","value":"hello"}' }],
      },
    ],
  };
  assert.equal(findToolResultText(envelope), '{"name":"kernel_echo","value":"hello"}');
  assert.equal(findToolResultText({ messages: [] }), null);
  assert.equal(findToolResultText('not-a-transcript'), null);
});
