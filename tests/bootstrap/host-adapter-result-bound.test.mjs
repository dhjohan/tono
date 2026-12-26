import assert from 'node:assert/strict';
import test from 'node:test';

import {
  collectToolResults,
  evaluateResultBoundEvidence,
} from '../../scripts/bootstrap/host-adapter-result-bound-evidence.mjs';

/** @typedef {import('../../src/bootstrap/trace.mjs').TraceRecord} TraceRecord */
/** @typedef {import('../../src/bootstrap/trace.mjs').TraceEventType} TraceEventType */

const RUN_ID = 'v1:123e4567-e89b-42d3-a456-426655440000';
const TOOL_NAME = 'kernel_result_bound';
const REJECTED_TEXT = 'membrane tool result rejected by the host bound';
const FINAL_TEXT = 'membrane result-bound complete';
const SANITIZED_TEXT = JSON.stringify({
  name: TOOL_NAME,
  text: 'red\rc1separatortaglink\nline-0\nline-2000',
});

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
    wallTimestamp: '2026-12-25T00:00:00.000Z',
    monotonicTimestamp: sequence,
    artifactDigest: 'a'.repeat(64),
    ...overrides,
  };
}

const PASSING_TRACE = ['host_spawn', 'adapter_import', 'membrane_ready', 'adapter_dispose'].map(
  (eventType, index) => traceRecord(eventType, index + 1),
);

const PASSING_TOOL_RESULTS = [
  {
    text: SANITIZED_TEXT,
    isError: false,
    toolName: TOOL_NAME,
    details: { decisionId: 'dec-test' },
  },
  {
    text: REJECTED_TEXT,
    isError: true,
    toolName: TOOL_NAME,
    details: { code: 'E_SCHEMA_INVALID' },
  },
];

const PASSING_INPUT = {
  toolResults: PASSING_TOOL_RESULTS,
  assistantText: FINAL_TEXT,
  errorMessage: null,
};

test('result-bound evidence requires one sanitized result and one host rejection', () => {
  assert.deepEqual(evaluateResultBoundEvidence(PASSING_INPUT), {
    status: 'pass',
    failures: [],
  });

  for (const broken of [
    { ...PASSING_INPUT, toolResults: [PASSING_TOOL_RESULTS[0]] },
    { ...PASSING_INPUT, toolResults: [...PASSING_TOOL_RESULTS, PASSING_TOOL_RESULTS[0]] },
    {
      ...PASSING_INPUT,
      toolResults: [
        { ...PASSING_TOOL_RESULTS[0], text: SANITIZED_TEXT.replace('red', '\u001b[31mred') },
        PASSING_TOOL_RESULTS[1],
      ],
    },
    {
      ...PASSING_INPUT,
      toolResults: [
        {
          ...PASSING_TOOL_RESULTS[0],
          text: SANITIZED_TEXT.replace('link', 'https://example.com'),
        },
        PASSING_TOOL_RESULTS[1],
      ],
    },
    {
      ...PASSING_INPUT,
      toolResults: [
        { ...PASSING_TOOL_RESULTS[0], text: JSON.stringify({ name: TOOL_NAME }) },
        PASSING_TOOL_RESULTS[1],
      ],
    },
    {
      ...PASSING_INPUT,
      toolResults: [{ ...PASSING_TOOL_RESULTS[0], text: 'not-json' }, PASSING_TOOL_RESULTS[1]],
    },
    {
      ...PASSING_INPUT,
      toolResults: [
        { ...PASSING_TOOL_RESULTS[0], toolName: 'other_tool' },
        PASSING_TOOL_RESULTS[1],
      ],
    },
    {
      ...PASSING_INPUT,
      toolResults: [PASSING_TOOL_RESULTS[0], { ...PASSING_TOOL_RESULTS[1], isError: false }],
    },
    {
      ...PASSING_INPUT,
      toolResults: [PASSING_TOOL_RESULTS[0], { ...PASSING_TOOL_RESULTS[1], text: 'rejected' }],
    },
    {
      ...PASSING_INPUT,
      toolResults: [
        PASSING_TOOL_RESULTS[0],
        { ...PASSING_TOOL_RESULTS[1], details: { code: 'E_CAP_DENIED' } },
      ],
    },
    { ...PASSING_INPUT, assistantText: 'done' },
    { ...PASSING_INPUT, errorMessage: 'boom' },
  ]) {
    assert.equal(evaluateResultBoundEvidence(broken).status, 'fail');
  }
});

test('forbidden raw or parsed control, bidi, and default-ignorable characters fail closed', () => {
  const cleanText = 'red\rc1separatortaglink\nline-0\nline-2000\t';
  const parsedClean = JSON.stringify({ name: TOOL_NAME, text: cleanText });
  assert.equal(
    evaluateResultBoundEvidence({
      ...PASSING_INPUT,
      toolResults: [{ ...PASSING_TOOL_RESULTS[0], text: parsedClean }, PASSING_TOOL_RESULTS[1]],
    }).status,
    'pass',
  );
  for (const forbidden of ['\u001b', '\u0007', '\u009b', '\u200b', '\u202e', '\u2028']) {
    const raw = SANITIZED_TEXT.replace('red', `${forbidden}red`);
    const parsed = JSON.stringify({
      name: TOOL_NAME,
      text: cleanText.replace('red', `red${forbidden}`),
    });
    for (const text of [raw, parsed]) {
      const result = evaluateResultBoundEvidence({
        ...PASSING_INPUT,
        toolResults: [{ ...PASSING_TOOL_RESULTS[0], text }, PASSING_TOOL_RESULTS[1]],
      });
      assert.equal(result.status, 'fail');
      assert.ok(
        result.failures.some((failure) => failure.includes('forbidden control or bidi byte')),
      );
    }
  }
});

test('a complete trace, graceful exit, and transcript pass', () => {
  const result = evaluateResultBoundEvidence({
    ...PASSING_INPUT,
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
    const result = evaluateResultBoundEvidence({
      ...PASSING_INPUT,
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
    const result = evaluateResultBoundEvidence({
      ...PASSING_INPUT,
      records: PASSING_TRACE,
      expectedRunId: RUN_ID,
      ...exit,
    });
    assert.equal(result.status, 'fail');
  }
});

test('collectToolResults reads public transcript envelopes and nested message records', () => {
  const flat = collectToolResults({
    messages: [
      { role: 'user', content: [{ type: 'text', text: 'call' }] },
      {
        role: 'toolResult',
        toolName: TOOL_NAME,
        content: [{ type: 'text', text: 'first' }],
        isError: false,
        details: { decisionId: 'dec-1' },
      },
      {
        message: {
          role: 'toolResult',
          toolName: TOOL_NAME,
          content: [{ type: 'text', text: 'second' }],
          isError: true,
          details: { code: 'E_SCHEMA_INVALID' },
        },
      },
    ],
  });
  assert.equal(flat.length, 2);
  assert.equal(flat[0].text, 'first');
  assert.equal(flat[1].text, 'second');
  assert.equal(flat[1].isError, true);
  assert.deepEqual(flat[1].details, { code: 'E_SCHEMA_INVALID' });
  assert.deepEqual(collectToolResults('not-a-transcript'), []);
  assert.deepEqual(collectToolResults({ messages: [] }), []);
});
