import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import { evaluateUiQuotaEvidence } from '../../scripts/bootstrap/host-adapter-ui-quota-evidence.mjs';
import { buildUiQuotaPolicyPack } from '../../scripts/bootstrap/build-ui-quota-policy-pack.mjs';

/** @typedef {import('../../src/bootstrap/trace.mjs').TraceRecord} TraceRecord */
/** @typedef {import('../../src/bootstrap/trace.mjs').TraceEventType} TraceEventType */

const RUN_ID = 'v1:123e4567-e89b-42d3-a456-426655440000';
const OTHER_RUN_ID = 'v1:123e4567-e89b-42d3-a456-426655440099';
const PLUGIN_ID = 'host-adapter-ui-quota-fixture';
const TOOL_NAME = 'kernel_ui_probe';
const FINAL_TEXT = 'membrane ui quota complete';
const TIMESTAMP = '2026-12-26T00:00:00.000Z';
const REPO_ROOT = fileURLToPath(new URL('../../', import.meta.url));

/**
 * @param {number} index
 */
function decisionId(index) {
  return `dec-${String(index).padStart(16, '0')}`;
}

/**
 * @param {number} index
 * @param {Record<string, unknown>} [overrides]
 */
function committedFrame(index, overrides = {}) {
  return {
    decision: 'committed',
    decisionId: decisionId(index),
    ...overrides,
  };
}

/**
 * @param {number} index
 * @param {string} reason
 * @param {Record<string, unknown>} [overrides]
 */
function droppedFrame(index, reason, overrides = {}) {
  return {
    decision: 'dropped',
    decisionId: decisionId(index),
    reason,
    ...overrides,
  };
}

function quotaFrames() {
  return [
    committedFrame(1),
    droppedFrame(2, 'ui.revision'),
    droppedFrame(3, 'ui.maxFrameBytes'),
    committedFrame(4),
    droppedFrame(5, 'ui.maxHz'),
  ];
}

/**
 * @param {Record<string, unknown>} [overrides]
 */
function probeResult(overrides = {}) {
  return {
    name: TOOL_NAME,
    frames: quotaFrames(),
    ...overrides,
  };
}

/**
 * @param {unknown} frames
 */
function framesResult(frames) {
  return toolResultFor(JSON.stringify({ name: TOOL_NAME, frames }));
}

/**
 * @param {unknown} value
 * @param {Record<string, unknown>} [overrides]
 */
function toolResultFor(value, overrides = {}) {
  const text = typeof value === 'string' ? value : JSON.stringify(value);
  return {
    text,
    isError: false,
    toolName: TOOL_NAME,
    ...overrides,
  };
}

const PASSING_TOOL_RESULT = framesResult(quotaFrames());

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
    wallTimestamp: TIMESTAMP,
    monotonicTimestamp: sequence,
    artifactDigest: 'a'.repeat(64),
    ...overrides,
  };
}

const PASSING_TRACE = ['host_spawn', 'adapter_import', 'membrane_ready', 'adapter_dispose'].map(
  (eventType, index) => traceRecord(eventType, index + 1),
);

/**
 * @param {Record<string, unknown>} [overrides]
 */
function renderedRecord(overrides = {}) {
  return {
    schema: 'membrane.host.evidence.v1',
    event: 'ui_frame_rendered',
    runId: RUN_ID,
    pluginId: PLUGIN_ID,
    instanceEpoch: 1,
    slot: 'statusline',
    sink: 'setStatus',
    byteLength: 12,
    pid: 123,
    wallTimestamp: TIMESTAMP,
    ...overrides,
  };
}

/**
 * @param {Record<string, unknown>} [overrides]
 */
function disposeRecord(overrides = {}) {
  return {
    schema: 'membrane.host.evidence.v1',
    event: 'host_dispose',
    runId: RUN_ID,
    pluginId: PLUGIN_ID,
    instanceEpoch: 1,
    retainedResources: 0,
    finalRegistrations: [],
    exitObserved: true,
    trapClass: null,
    pid: 123,
    wallTimestamp: TIMESTAMP,
    ...overrides,
  };
}

/**
 * @param {Record<string, unknown>} [overrides]
 */
function hookDeniedRecord(overrides = {}) {
  return {
    schema: 'membrane.host.evidence.v1',
    event: 'host_hook_denied',
    runId: RUN_ID,
    pluginId: PLUGIN_ID,
    instanceEpoch: 1,
    pid: 123,
    wallTimestamp: TIMESTAMP,
    ...overrides,
  };
}

const PASSING_EVIDENCE = [renderedRecord(), renderedRecord(), disposeRecord()];

const PASSING_INPUT = {
  toolResults: [PASSING_TOOL_RESULT],
  assistantText: FINAL_TEXT,
  errorMessage: null,
  hostEvidence: PASSING_EVIDENCE,
  hostEvidenceError: null,
  expectedRunId: RUN_ID,
  expectedPluginId: PLUGIN_ID,
};

test('ui-quota evidence passes for the committed and dropped frame sequence with two renders', () => {
  assert.deepEqual(evaluateUiQuotaEvidence(PASSING_INPUT), {
    status: 'pass',
    failures: [],
  });
});

test('a malformed or non-quota ui-quota probe result fails closed', () => {
  for (const broken of [
    { ...PASSING_INPUT, toolResults: [] },
    { ...PASSING_INPUT, toolResults: [PASSING_TOOL_RESULT, PASSING_TOOL_RESULT] },
    { ...PASSING_INPUT, assistantText: 'done' },
    { ...PASSING_INPUT, errorMessage: 'boom' },
    {
      ...PASSING_INPUT,
      toolResults: [toolResultFor(probeResult(), { isError: true })],
    },
    {
      ...PASSING_INPUT,
      toolResults: [toolResultFor(probeResult(), { toolName: 'other_tool' })],
    },
    {
      ...PASSING_INPUT,
      toolResults: [toolResultFor(probeResult(), { text: '' })],
    },
    {
      ...PASSING_INPUT,
      toolResults: [toolResultFor('not-json')],
    },
    {
      ...PASSING_INPUT,
      toolResults: [toolResultFor(JSON.stringify(['not', 'a', 'record']))],
    },
    {
      ...PASSING_INPUT,
      toolResults: [toolResultFor(`${JSON.stringify(probeResult())}\n`)],
    },
    {
      ...PASSING_INPUT,
      toolResults: [toolResultFor({ ...probeResult(), frames: 'not-an-array' })],
    },
    {
      ...PASSING_INPUT,
      toolResults: [toolResultFor(probeResult({ name: 'other_tool' }))],
    },
    {
      ...PASSING_INPUT,
      toolResults: [toolResultFor(probeResult({ unexpected: 'key' }))],
    },
    {
      ...PASSING_INPUT,
      toolResults: [framesResult(quotaFrames().slice(0, 4))],
    },
    {
      ...PASSING_INPUT,
      toolResults: [framesResult([...quotaFrames(), droppedFrame(6, 'ui.maxHz')])],
    },
    {
      ...PASSING_INPUT,
      toolResults: [framesResult([null, ...quotaFrames().slice(1)])],
    },
    {
      ...PASSING_INPUT,
      toolResults: [
        framesResult([
          droppedFrame(1, 'ui.revision', { decision: 'denied' }),
          ...quotaFrames().slice(1),
        ]),
      ],
    },
    {
      ...PASSING_INPUT,
      toolResults: [
        framesResult([committedFrame(1, { decisionId: 'bad' }), ...quotaFrames().slice(1)]),
      ],
    },
    {
      ...PASSING_INPUT,
      toolResults: [framesResult([committedFrame(1, { extra: 'key' }), ...quotaFrames().slice(1)])],
    },
    {
      ...PASSING_INPUT,
      toolResults: [
        framesResult([
          quotaFrames()[0],
          { decision: 'dropped', decisionId: decisionId(2) },
          ...quotaFrames().slice(2),
        ]),
      ],
    },
    {
      ...PASSING_INPUT,
      toolResults: [
        framesResult([quotaFrames()[0], droppedFrame(2, ''), ...quotaFrames().slice(2)]),
      ],
    },
    {
      ...PASSING_INPUT,
      toolResults: [
        framesResult([
          quotaFrames()[0],
          droppedFrame(2, 'ui.revision', { extra: 'key' }),
          ...quotaFrames().slice(2),
        ]),
      ],
    },
    {
      ...PASSING_INPUT,
      toolResults: [
        framesResult([quotaFrames()[0], droppedFrame(2, 'ui.maxHz'), ...quotaFrames().slice(2)]),
      ],
    },
    {
      ...PASSING_INPUT,
      toolResults: [
        framesResult([
          ...quotaFrames().slice(0, 2),
          droppedFrame(3, 'ui.revision'),
          ...quotaFrames().slice(3),
        ]),
      ],
    },
    {
      ...PASSING_INPUT,
      toolResults: [
        framesResult([...quotaFrames().slice(0, 4), droppedFrame(5, 'ui.maxFrameBytes')]),
      ],
    },
    // The core negative controls: frames that must be dropped were committed.
    {
      ...PASSING_INPUT,
      toolResults: [framesResult([quotaFrames()[0], committedFrame(2), ...quotaFrames().slice(2)])],
    },
    {
      ...PASSING_INPUT,
      toolResults: [
        framesResult([...quotaFrames().slice(0, 2), committedFrame(3), ...quotaFrames().slice(3)]),
      ],
    },
    {
      ...PASSING_INPUT,
      toolResults: [framesResult([...quotaFrames().slice(0, 4), committedFrame(5)])],
    },
    // Frames that must be committed were dropped instead.
    {
      ...PASSING_INPUT,
      toolResults: [framesResult([droppedFrame(1, 'ui.revision'), ...quotaFrames().slice(1)])],
    },
    {
      ...PASSING_INPUT,
      toolResults: [
        framesResult([
          ...quotaFrames().slice(0, 3),
          droppedFrame(4, 'ui.maxHz'),
          ...quotaFrames().slice(4),
        ]),
      ],
    },
    // The two committed frames must carry distinct decision ids.
    {
      ...PASSING_INPUT,
      toolResults: [
        framesResult([
          committedFrame(1),
          quotaFrames()[1],
          quotaFrames()[2],
          committedFrame(1),
          quotaFrames()[4],
        ]),
      ],
    },
  ]) {
    assert.equal(evaluateUiQuotaEvidence(broken).status, 'fail');
  }
});

test('the core ui-quota negative controls fail for their specific reasons', () => {
  const committedDrop = evaluateUiQuotaEvidence({
    ...PASSING_INPUT,
    toolResults: [framesResult([quotaFrames()[0], committedFrame(2), ...quotaFrames().slice(2)])],
  });
  assert.equal(committedDrop.status, 'fail');
  assert.ok(
    committedDrop.failures.some((failure) => failure.includes('frames[1]')),
    'a committed frame where a stale-revision drop is required must fail frames[1]',
  );

  const droppedCommit = evaluateUiQuotaEvidence({
    ...PASSING_INPUT,
    toolResults: [framesResult([droppedFrame(1, 'ui.revision'), ...quotaFrames().slice(1)])],
  });
  assert.equal(droppedCommit.status, 'fail');
  assert.ok(
    droppedCommit.failures.some((failure) => failure.includes('frames[0]')),
    'a dropped frame where a commit is required must fail frames[0]',
  );

  const shared = evaluateUiQuotaEvidence({
    ...PASSING_INPUT,
    toolResults: [
      framesResult([
        committedFrame(1),
        quotaFrames()[1],
        quotaFrames()[2],
        committedFrame(1),
        quotaFrames()[4],
      ]),
    ],
  });
  assert.equal(shared.status, 'fail');
  assert.ok(shared.failures.some((failure) => failure.includes('share a decision id')));
});

test('missing, malformed, or contradicting ui-quota host evidence fails closed', () => {
  for (const broken of [
    { ...PASSING_INPUT, hostEvidence: null, hostEvidenceError: 'missing file' },
    { ...PASSING_INPUT, hostEvidence: [], hostEvidenceError: null },
    { ...PASSING_INPUT, hostEvidenceError: 'malformed record' },
    { ...PASSING_INPUT, hostEvidence: [disposeRecord()] },
    {
      ...PASSING_INPUT,
      hostEvidence: [renderedRecord(), renderedRecord(), renderedRecord(), disposeRecord()],
    },
    {
      ...PASSING_INPUT,
      hostEvidence: [renderedRecord(), disposeRecord()],
    },
    {
      ...PASSING_INPUT,
      hostEvidence: [renderedRecord({ slot: '' }), renderedRecord(), disposeRecord()],
    },
    {
      ...PASSING_INPUT,
      hostEvidence: [renderedRecord(), renderedRecord({ slot: 5 }), disposeRecord()],
    },
    {
      ...PASSING_INPUT,
      hostEvidence: [renderedRecord(), renderedRecord({ sink: '' }), disposeRecord()],
    },
    {
      ...PASSING_INPUT,
      hostEvidence: [renderedRecord(), renderedRecord({ sink: null }), disposeRecord()],
    },
    {
      ...PASSING_INPUT,
      hostEvidence: [renderedRecord(), renderedRecord({ byteLength: -1 }), disposeRecord()],
    },
    {
      ...PASSING_INPUT,
      hostEvidence: [renderedRecord(), renderedRecord({ byteLength: 1.5 }), disposeRecord()],
    },
    {
      ...PASSING_INPUT,
      hostEvidence: [renderedRecord(), renderedRecord({ byteLength: '12' }), disposeRecord()],
    },
    {
      ...PASSING_INPUT,
      hostEvidence: [renderedRecord({ runId: OTHER_RUN_ID }), renderedRecord(), disposeRecord()],
    },
    {
      ...PASSING_INPUT,
      hostEvidence: [renderedRecord(), renderedRecord(), disposeRecord({ runId: OTHER_RUN_ID })],
    },
    {
      ...PASSING_INPUT,
      hostEvidence: [
        renderedRecord({ pluginId: 'other-fixture' }),
        renderedRecord(),
        disposeRecord(),
      ],
    },
    {
      ...PASSING_INPUT,
      hostEvidence: [
        renderedRecord(),
        renderedRecord(),
        disposeRecord({ pluginId: 'other-fixture' }),
      ],
    },
    {
      ...PASSING_INPUT,
      hostEvidence: [renderedRecord({ instanceEpoch: 2 }), renderedRecord(), disposeRecord()],
    },
    {
      ...PASSING_INPUT,
      hostEvidence: [renderedRecord(), renderedRecord(), disposeRecord({ instanceEpoch: 2 })],
    },
    {
      ...PASSING_INPUT,
      hostEvidence: [renderedRecord(), hookDeniedRecord(), renderedRecord(), disposeRecord()],
    },
    {
      ...PASSING_INPUT,
      hostEvidence: [renderedRecord(), renderedRecord()],
    },
    {
      ...PASSING_INPUT,
      hostEvidence: [renderedRecord(), renderedRecord(), disposeRecord(), disposeRecord()],
    },
    {
      ...PASSING_INPUT,
      hostEvidence: [renderedRecord(), renderedRecord(), disposeRecord({ exitObserved: false })],
    },
    {
      ...PASSING_INPUT,
      hostEvidence: [renderedRecord(), renderedRecord(), disposeRecord({ retainedResources: 1 })],
    },
    {
      ...PASSING_INPUT,
      hostEvidence: [
        renderedRecord(),
        renderedRecord(),
        disposeRecord({ finalRegistrations: [TOOL_NAME] }),
      ],
    },
    {
      ...PASSING_INPUT,
      hostEvidence: [renderedRecord(), renderedRecord(), disposeRecord({ trapClass: 'backend' })],
    },
  ]) {
    assert.equal(evaluateUiQuotaEvidence(broken).status, 'fail');
  }
});

test('a complete ui-quota trace and graceful exit pass', () => {
  const result = evaluateUiQuotaEvidence({
    ...PASSING_INPUT,
    records: PASSING_TRACE,
    hostExitCode: 0,
    hostSignalCode: null,
    hostForcedTermination: false,
  });
  assert.deepEqual(result, { status: 'pass', failures: [] });
});

/** @type {Array<[string, (records: TraceRecord[]) => TraceRecord[]]>} */
const traceMutations = [
  [
    'missing adapter_import',
    (records) => records.filter((entry) => entry.eventType !== 'adapter_import'),
  ],
  [
    'missing adapter_dispose',
    (records) => records.filter((entry) => entry.eventType !== 'adapter_dispose'),
  ],
  [
    'missing membrane_ready',
    (records) => records.filter((entry) => entry.eventType !== 'membrane_ready'),
  ],
  ['missing host_spawn', (records) => records.filter((entry) => entry.eventType !== 'host_spawn')],
  [
    'a host_spawn with the wrong identity',
    (records) =>
      records.map((entry) =>
        entry.eventType === 'host_spawn' ? { ...entry, identity: 'other' } : entry,
      ),
  ],
  ['a canary event in the trace', (records) => [...records, traceRecord('canary_import', 5)]],
  ['a foreign run id', (records) => records.map((entry) => ({ ...entry, runId: OTHER_RUN_ID }))],
];

for (const [name, mutate] of traceMutations) {
  test(`ui-quota trace failure: ${name} fails closed`, () => {
    const result = evaluateUiQuotaEvidence({
      ...PASSING_INPUT,
      records: mutate(PASSING_TRACE.map((entry) => ({ ...entry }))),
      hostExitCode: 0,
      hostSignalCode: null,
      hostForcedTermination: false,
    });
    assert.equal(result.status, 'fail');
    assert.ok(result.failures.length > 0);
  });
}

test('a non-zero exit, a signal, or a forced termination fails ui-quota evidence', () => {
  for (const exit of [
    { hostExitCode: 1, hostSignalCode: null, hostForcedTermination: false },
    { hostExitCode: 0, hostSignalCode: 'SIGTERM', hostForcedTermination: false },
    { hostExitCode: 0, hostSignalCode: null, hostForcedTermination: true },
  ]) {
    const result = evaluateUiQuotaEvidence({
      ...PASSING_INPUT,
      records: PASSING_TRACE,
      ...exit,
    });
    assert.equal(result.status, 'fail');
  }
});

test('the committed ui-quota policy pack matches its generator', () => {
  const generated = buildUiQuotaPolicyPack(REPO_ROOT);
  const packRoot = join(REPO_ROOT, 'fixtures', 'host-adapter', 'policy-pack-ui-quota');
  const manifest = JSON.parse(readFileSync(join(packRoot, 'membrane.manifest.json'), 'utf8'));
  const lock = JSON.parse(readFileSync(join(packRoot, 'membrane.lock'), 'utf8'));
  const policyDigest = readFileSync(join(packRoot, 'policy.sha256'), 'utf8').trim();
  assert.deepEqual(manifest, generated.manifest);
  assert.deepEqual(lock, generated.lock);
  assert.equal(policyDigest, generated.policyDigest);
});
