import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import { evaluateRateQuarantineEvidence } from '../../scripts/bootstrap/host-adapter-rate-evidence.mjs';
import { buildRatePolicyPack } from '../../scripts/bootstrap/build-rate-policy-pack.mjs';

/** @typedef {import('../../src/bootstrap/trace.mjs').TraceRecord} TraceRecord */
/** @typedef {import('../../src/bootstrap/trace.mjs').TraceEventType} TraceEventType */

const RUN_ID = 'v1:123e4567-e89b-42d3-a456-426655440000';
const PLUGIN_ID = 'host-adapter-rate-quarantine-fixture';
const TOOL_NAME = 'kernel_rate_probe';
const FINAL_TEXT = 'membrane rate quarantine complete';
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
function droppedFrame(index, overrides = {}) {
  return {
    decision: 'dropped',
    decisionId: decisionId(index),
    reason: 'ui.maxFrameBytes',
    ...overrides,
  };
}

/**
 * @param {Record<string, unknown>} [overrides]
 */
function deniedFrame(overrides = {}) {
  return {
    decision: 'denied',
    code: 'E_GUEST_QUARANTINED',
    decisionId: decisionId(6),
    scope: 'ui.quarantine',
    ...overrides,
  };
}

function rateFrames() {
  return [
    droppedFrame(1),
    droppedFrame(2),
    droppedFrame(3),
    droppedFrame(4),
    droppedFrame(5),
    deniedFrame(),
  ];
}

/**
 * @param {Record<string, unknown>} [overrides]
 */
function probeResult(overrides = {}) {
  return {
    name: TOOL_NAME,
    frames: rateFrames(),
    ...overrides,
  };
}

/**
 * @param {unknown} frames
 */
function framesResult(frames) {
  return { ...PASSING_TOOL_RESULT, text: JSON.stringify({ name: TOOL_NAME, frames }) };
}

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

const PASSING_TOOL_RESULT = {
  text: JSON.stringify(probeResult()),
  isError: false,
  toolName: TOOL_NAME,
  details: { decisionId: 'dec-test' },
};

/**
 * @param {Record<string, unknown>} [overrides]
 */
function readyRecord(overrides = {}) {
  return {
    schema: 'membrane.host.evidence.v1',
    event: 'host_ready',
    runId: RUN_ID,
    pluginId: PLUGIN_ID,
    instanceEpoch: 1,
    existingToolNames: [],
    registeredToolNames: [TOOL_NAME],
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
    registeredToolNames: [],
    retainedResources: 0,
    finalRegistrations: [],
    exitObserved: true,
    trapClass: null,
    committedBeforeTrap: [TOOL_NAME],
    capabilityDecisionIds: [decisionId(6)],
    pid: 123,
    wallTimestamp: TIMESTAMP,
    ...overrides,
  };
}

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
    hook: 'tool_call',
    denials: [],
    pid: 123,
    wallTimestamp: TIMESTAMP,
    ...overrides,
  };
}

const PASSING_EVIDENCE = [readyRecord(), disposeRecord()];

const PASSING_INPUT = {
  toolResults: [PASSING_TOOL_RESULT],
  assistantText: FINAL_TEXT,
  errorMessage: null,
  hostEvidence: PASSING_EVIDENCE,
  hostEvidenceError: null,
  expectedRunId: RUN_ID,
  expectedPluginId: PLUGIN_ID,
};

test('rate-quarantine evidence requires five byte-quota drops and one quarantine denial', () => {
  assert.deepEqual(evaluateRateQuarantineEvidence(PASSING_INPUT), {
    status: 'pass',
    failures: [],
  });
});

test('a malformed or non-quarantine probe result fails closed', () => {
  for (const broken of [
    { ...PASSING_INPUT, toolResults: [] },
    { ...PASSING_INPUT, toolResults: [PASSING_TOOL_RESULT, PASSING_TOOL_RESULT] },
    { ...PASSING_INPUT, assistantText: 'done' },
    { ...PASSING_INPUT, errorMessage: 'boom' },
    {
      ...PASSING_INPUT,
      toolResults: [{ ...PASSING_TOOL_RESULT, isError: true }],
    },
    {
      ...PASSING_INPUT,
      toolResults: [{ ...PASSING_TOOL_RESULT, toolName: 'other_tool' }],
    },
    {
      ...PASSING_INPUT,
      toolResults: [{ ...PASSING_TOOL_RESULT, text: 'not-json' }],
    },
    {
      ...PASSING_INPUT,
      toolResults: [{ ...PASSING_TOOL_RESULT, text: JSON.stringify({ name: TOOL_NAME }) }],
    },
    {
      ...PASSING_INPUT,
      toolResults: [{ ...PASSING_TOOL_RESULT, text: `${JSON.stringify(probeResult())}\n` }],
    },
    {
      ...PASSING_INPUT,
      toolResults: [
        { ...PASSING_TOOL_RESULT, text: JSON.stringify(probeResult({ name: 'other_tool' })) },
      ],
    },
    {
      ...PASSING_INPUT,
      toolResults: [
        { ...PASSING_TOOL_RESULT, text: JSON.stringify(probeResult({ unexpected: 'key' })) },
      ],
    },
    {
      ...PASSING_INPUT,
      toolResults: [framesResult(rateFrames().slice(0, 5))],
    },
    {
      ...PASSING_INPUT,
      toolResults: [framesResult([...rateFrames(), droppedFrame(6)])],
    },
    {
      ...PASSING_INPUT,
      toolResults: [framesResult([null, ...rateFrames().slice(1)])],
    },
    {
      ...PASSING_INPUT,
      toolResults: [
        framesResult([droppedFrame(1, { decision: 'committed' }), ...rateFrames().slice(1)]),
      ],
    },
    {
      ...PASSING_INPUT,
      toolResults: [
        framesResult([
          ...rateFrames().slice(0, 4),
          droppedFrame(5, { reason: 'ui.maxHz' }),
          deniedFrame(),
        ]),
      ],
    },
    {
      ...PASSING_INPUT,
      toolResults: [
        framesResult([
          { decision: 'dropped', decisionId: decisionId(1) },
          ...rateFrames().slice(1),
        ]),
      ],
    },
    {
      ...PASSING_INPUT,
      toolResults: [framesResult([droppedFrame(1, { extra: 'key' }), ...rateFrames().slice(1)])],
    },
    {
      ...PASSING_INPUT,
      toolResults: [
        framesResult([droppedFrame(1, { decisionId: 'bad' }), ...rateFrames().slice(1)]),
      ],
    },
    {
      ...PASSING_INPUT,
      toolResults: [
        framesResult([...rateFrames().slice(0, 5), deniedFrame({ decision: 'dropped' })]),
      ],
    },
    {
      ...PASSING_INPUT,
      toolResults: [
        framesResult([...rateFrames().slice(0, 5), deniedFrame({ code: 'E_RATE_LIMITED' })]),
      ],
    },
    {
      ...PASSING_INPUT,
      toolResults: [framesResult([...rateFrames().slice(0, 5), deniedFrame({ scope: 'ui' })])],
    },
    {
      ...PASSING_INPUT,
      toolResults: [
        framesResult([
          ...rateFrames().slice(0, 5),
          { decision: 'denied', code: 'E_GUEST_QUARANTINED', decisionId: decisionId(6) },
        ]),
      ],
    },
    {
      ...PASSING_INPUT,
      toolResults: [framesResult([...rateFrames().slice(0, 5), deniedFrame({ extra: 'key' })])],
    },
    // The core negative control: the sixth frame committed instead of being quarantined.
    {
      ...PASSING_INPUT,
      toolResults: [
        framesResult([
          ...rateFrames().slice(0, 5),
          { decision: 'committed', decisionId: decisionId(6) },
        ]),
      ],
    },
  ]) {
    assert.equal(evaluateRateQuarantineEvidence(broken).status, 'fail');
  }
});

test('missing, malformed, or contradicting host evidence fails closed', () => {
  for (const broken of [
    { ...PASSING_INPUT, hostEvidence: null, hostEvidenceError: 'missing file' },
    { ...PASSING_INPUT, hostEvidence: [], hostEvidenceError: null },
    { ...PASSING_INPUT, hostEvidenceError: 'malformed record' },
    { ...PASSING_INPUT, hostEvidence: [readyRecord()] },
    { ...PASSING_INPUT, hostEvidence: [readyRecord(), disposeRecord(), disposeRecord()] },
    { ...PASSING_INPUT, hostEvidence: [readyRecord(), disposeRecord({ exitObserved: false })] },
    { ...PASSING_INPUT, hostEvidence: [readyRecord(), disposeRecord({ retainedResources: 1 })] },
    {
      ...PASSING_INPUT,
      hostEvidence: [readyRecord(), disposeRecord({ finalRegistrations: [TOOL_NAME] })],
    },
    { ...PASSING_INPUT, hostEvidence: [readyRecord(), disposeRecord({ trapClass: 'backend' })] },
    {
      ...PASSING_INPUT,
      hostEvidence: [
        readyRecord({ runId: 'v1:123e4567-e89b-42d3-a456-426655440099' }),
        disposeRecord(),
      ],
    },
    {
      ...PASSING_INPUT,
      hostEvidence: [readyRecord({ pluginId: 'other-fixture' }), disposeRecord()],
    },
    { ...PASSING_INPUT, hostEvidence: [readyRecord({ instanceEpoch: 2 }), disposeRecord()] },
    {
      ...PASSING_INPUT,
      hostEvidence: [readyRecord(), renderedRecord(), disposeRecord()],
    },
    {
      ...PASSING_INPUT,
      hostEvidence: [readyRecord(), hookDeniedRecord(), disposeRecord()],
    },
  ]) {
    assert.equal(evaluateRateQuarantineEvidence(broken).status, 'fail');
  }
});

test('a complete trace and graceful exit pass', () => {
  const result = evaluateRateQuarantineEvidence({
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
    'missing adapter_dispose',
    (records) => records.filter((entry) => entry.eventType !== 'adapter_dispose'),
  ],
  [
    'missing membrane_ready',
    (records) => records.filter((entry) => entry.eventType !== 'membrane_ready'),
  ],
  ['missing host_spawn', (records) => records.filter((entry) => entry.eventType !== 'host_spawn')],
  ['a canary event in the trace', (records) => [...records, traceRecord('canary_import', 5)]],
  [
    'a foreign run id',
    (records) =>
      records.map((entry) => ({ ...entry, runId: 'v1:123e4567-e89b-42d3-a456-426655440099' })),
  ],
];

for (const [name, mutate] of traceMutations) {
  test(`trace failure: ${name} fails closed`, () => {
    const result = evaluateRateQuarantineEvidence({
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

test('a non-zero exit, a signal, or a forced termination fails closed', () => {
  for (const exit of [
    { hostExitCode: 1, hostSignalCode: null, hostForcedTermination: false },
    { hostExitCode: 0, hostSignalCode: 'SIGTERM', hostForcedTermination: false },
    { hostExitCode: 0, hostSignalCode: null, hostForcedTermination: true },
  ]) {
    const result = evaluateRateQuarantineEvidence({
      ...PASSING_INPUT,
      records: PASSING_TRACE,
      ...exit,
    });
    assert.equal(result.status, 'fail');
  }
});

test('the committed rate-quarantine policy pack matches its generator', () => {
  const generated = buildRatePolicyPack(REPO_ROOT);
  const packRoot = join(REPO_ROOT, 'fixtures', 'host-adapter', 'policy-pack-rate');
  const manifest = JSON.parse(readFileSync(join(packRoot, 'membrane.manifest.json'), 'utf8'));
  const lock = JSON.parse(readFileSync(join(packRoot, 'membrane.lock'), 'utf8'));
  const policyDigest = readFileSync(join(packRoot, 'policy.sha256'), 'utf8').trim();
  assert.deepEqual(manifest, generated.manifest);
  assert.deepEqual(lock, generated.lock);
  assert.equal(policyDigest, generated.policyDigest);
});
