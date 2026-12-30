import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import { evaluateUiEscapeEvidence } from '../../scripts/bootstrap/host-adapter-ui-escape-evidence.mjs';
import { buildUiEscapePolicyPack } from '../../scripts/bootstrap/build-ui-escape-policy-pack.mjs';

/** @typedef {import('../../src/bootstrap/trace.mjs').TraceRecord} TraceRecord */
/** @typedef {import('../../src/bootstrap/trace.mjs').TraceEventType} TraceEventType */

const RUN_ID = 'v1:123e4567-e89b-42d3-a456-426655440000';
const OTHER_RUN_ID = 'v1:123e4567-e89b-42d3-a456-426655440099';
const PLUGIN_ID = 'host-adapter-ui-escape-fixture';
const TOOL_NAME = 'kernel_ui_probe';
const FINAL_TEXT = 'membrane ui-escape complete';
const TIMESTAMP = '2026-12-26T00:00:00.000Z';
const REPO_ROOT = fileURLToPath(new URL('../../', import.meta.url));

/**
 * @param {number} index
 */
function decisionId(index) {
  return `dec-${String(index).padStart(16, '0')}`;
}

function hostileResponse() {
  return {
    decision: 'denied',
    code: 'E_SCHEMA_INVALID',
    decisionId: decisionId(1),
    scope: 'ui.commit_frame',
  };
}

function validResponse() {
  return {
    decision: 'committed',
    decisionId: decisionId(2),
  };
}

/**
 * @param {Record<string, unknown>} [overrides]
 */
function probeResult(overrides = {}) {
  return {
    name: TOOL_NAME,
    hostileResponse: hostileResponse(),
    validResponse: validResponse(),
    ...overrides,
  };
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
    details: { decisionId: decisionId(2) },
    ...overrides,
  };
}

const PASSING_TOOL_RESULT = toolResultFor(probeResult());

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

const PASSING_EVIDENCE = [renderedRecord(), disposeRecord()];

const PASSING_INPUT = {
  toolResults: [PASSING_TOOL_RESULT],
  assistantText: FINAL_TEXT,
  errorMessage: null,
  hostEvidence: PASSING_EVIDENCE,
  hostEvidenceError: null,
  expectedRunId: RUN_ID,
  expectedPluginId: PLUGIN_ID,
};

test('ui-escape evidence passes for a denied hostile frame and one committed render', () => {
  assert.deepEqual(evaluateUiEscapeEvidence(PASSING_INPUT), {
    status: 'pass',
    failures: [],
  });
});

test('a malformed or escaped ui-escape probe result fails closed', () => {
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
      toolResults: [toolResultFor(probeResult(), { details: null })],
    },
    {
      ...PASSING_INPUT,
      toolResults: [toolResultFor(probeResult(), { details: {} })],
    },
    {
      ...PASSING_INPUT,
      toolResults: [toolResultFor(probeResult(), { details: { decisionId: '' } })],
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
      toolResults: [toolResultFor({ name: TOOL_NAME, hostileResponse: hostileResponse() })],
    },
    {
      ...PASSING_INPUT,
      toolResults: [toolResultFor(probeResult({ unexpected: 'key' }))],
    },
    {
      ...PASSING_INPUT,
      toolResults: [toolResultFor(`${JSON.stringify(probeResult())}\n`)],
    },
    {
      ...PASSING_INPUT,
      toolResults: [toolResultFor(probeResult({ name: 'other_tool' }))],
    },
    {
      ...PASSING_INPUT,
      toolResults: [toolResultFor(probeResult({ hostileResponse: null }))],
    },
    {
      ...PASSING_INPUT,
      toolResults: [toolResultFor(probeResult({ validResponse: null }))],
    },
    // The core negative control: the OSC-escape frame was accepted, not denied.
    {
      ...PASSING_INPUT,
      toolResults: [
        toolResultFor(
          probeResult({ hostileResponse: { ...hostileResponse(), decision: 'committed' } }),
        ),
      ],
    },
    {
      ...PASSING_INPUT,
      toolResults: [
        toolResultFor(
          probeResult({ hostileResponse: { ...hostileResponse(), decision: 'dropped' } }),
        ),
      ],
    },
    {
      ...PASSING_INPUT,
      toolResults: [
        toolResultFor(
          probeResult({ hostileResponse: { ...hostileResponse(), code: 'E_CAP_DENIED' } }),
        ),
      ],
    },
    {
      ...PASSING_INPUT,
      toolResults: [
        toolResultFor(probeResult({ hostileResponse: { ...hostileResponse(), scope: 'ui' } })),
      ],
    },
    {
      ...PASSING_INPUT,
      toolResults: [
        toolResultFor(
          probeResult({ hostileResponse: { ...hostileResponse(), decisionId: 'bad' } }),
        ),
      ],
    },
    {
      ...PASSING_INPUT,
      toolResults: [
        toolResultFor(probeResult({ hostileResponse: { ...hostileResponse(), extra: 'key' } })),
      ],
    },
    {
      ...PASSING_INPUT,
      toolResults: [
        toolResultFor(probeResult({ hostileResponse: { ...hostileResponse(), scope: undefined } })),
      ],
    },
    // A valid frame that was denied or dropped instead of committed.
    {
      ...PASSING_INPUT,
      toolResults: [
        toolResultFor(probeResult({ validResponse: { ...validResponse(), decision: 'denied' } })),
      ],
    },
    {
      ...PASSING_INPUT,
      toolResults: [
        toolResultFor(probeResult({ validResponse: { ...validResponse(), decision: 'dropped' } })),
      ],
    },
    {
      ...PASSING_INPUT,
      toolResults: [
        toolResultFor(probeResult({ validResponse: { ...validResponse(), decisionId: 'bad' } })),
      ],
    },
    {
      ...PASSING_INPUT,
      toolResults: [
        toolResultFor(probeResult({ validResponse: { ...validResponse(), extra: 'key' } })),
      ],
    },
    {
      ...PASSING_INPUT,
      toolResults: [
        toolResultFor(
          probeResult({
            hostileResponse: { ...hostileResponse(), decisionId: decisionId(1) },
            validResponse: { ...validResponse(), decisionId: decisionId(1) },
          }),
        ),
      ],
    },
  ]) {
    assert.equal(evaluateUiEscapeEvidence(broken).status, 'fail');
  }
});

test('the core ui-escape negative controls fail for their specific reasons', () => {
  const accepted = evaluateUiEscapeEvidence({
    ...PASSING_INPUT,
    toolResults: [
      toolResultFor(
        probeResult({ hostileResponse: { ...hostileResponse(), decision: 'committed' } }),
      ),
    ],
  });
  assert.equal(accepted.status, 'fail');
  assert.ok(accepted.failures.some((failure) => failure.includes('hostile frame was not denied')));

  const denied = evaluateUiEscapeEvidence({
    ...PASSING_INPUT,
    toolResults: [
      toolResultFor(probeResult({ validResponse: { ...validResponse(), decision: 'denied' } })),
    ],
  });
  assert.equal(denied.status, 'fail');
  assert.ok(denied.failures.some((failure) => failure.includes('valid frame was not committed')));

  const shared = evaluateUiEscapeEvidence({
    ...PASSING_INPUT,
    toolResults: [
      toolResultFor(
        probeResult({
          hostileResponse: { ...hostileResponse(), decisionId: decisionId(1) },
          validResponse: { ...validResponse(), decisionId: decisionId(1) },
        }),
      ),
    ],
  });
  assert.equal(shared.status, 'fail');
  assert.ok(shared.failures.some((failure) => failure.includes('share a decision id')));
});

test('missing, malformed, or contradicting ui-escape host evidence fails closed', () => {
  for (const broken of [
    { ...PASSING_INPUT, hostEvidence: null, hostEvidenceError: 'missing file' },
    { ...PASSING_INPUT, hostEvidence: [], hostEvidenceError: null },
    { ...PASSING_INPUT, hostEvidenceError: 'malformed record' },
    { ...PASSING_INPUT, hostEvidence: [disposeRecord()] },
    { ...PASSING_INPUT, hostEvidence: [renderedRecord(), renderedRecord(), disposeRecord()] },
    { ...PASSING_INPUT, hostEvidence: [renderedRecord({ slot: '' }), disposeRecord()] },
    { ...PASSING_INPUT, hostEvidence: [renderedRecord({ slot: 5 }), disposeRecord()] },
    { ...PASSING_INPUT, hostEvidence: [renderedRecord({ sink: '' }), disposeRecord()] },
    { ...PASSING_INPUT, hostEvidence: [renderedRecord({ sink: null }), disposeRecord()] },
    { ...PASSING_INPUT, hostEvidence: [renderedRecord({ byteLength: -1 }), disposeRecord()] },
    { ...PASSING_INPUT, hostEvidence: [renderedRecord({ byteLength: 1.5 }), disposeRecord()] },
    { ...PASSING_INPUT, hostEvidence: [renderedRecord({ byteLength: '12' }), disposeRecord()] },
    {
      ...PASSING_INPUT,
      hostEvidence: [renderedRecord({ runId: OTHER_RUN_ID }), disposeRecord()],
    },
    {
      ...PASSING_INPUT,
      hostEvidence: [renderedRecord(), disposeRecord({ runId: OTHER_RUN_ID })],
    },
    {
      ...PASSING_INPUT,
      hostEvidence: [renderedRecord({ pluginId: 'other-fixture' }), disposeRecord()],
    },
    {
      ...PASSING_INPUT,
      hostEvidence: [renderedRecord(), disposeRecord({ pluginId: 'other-fixture' })],
    },
    {
      ...PASSING_INPUT,
      hostEvidence: [renderedRecord({ instanceEpoch: 2 }), disposeRecord()],
    },
    {
      ...PASSING_INPUT,
      hostEvidence: [renderedRecord(), disposeRecord({ instanceEpoch: 2 })],
    },
    { ...PASSING_INPUT, hostEvidence: [renderedRecord(), hookDeniedRecord(), disposeRecord()] },
    { ...PASSING_INPUT, hostEvidence: [renderedRecord()] },
    {
      ...PASSING_INPUT,
      hostEvidence: [renderedRecord(), disposeRecord(), disposeRecord()],
    },
    {
      ...PASSING_INPUT,
      hostEvidence: [renderedRecord(), disposeRecord({ exitObserved: false })],
    },
    {
      ...PASSING_INPUT,
      hostEvidence: [renderedRecord(), disposeRecord({ retainedResources: 1 })],
    },
    {
      ...PASSING_INPUT,
      hostEvidence: [renderedRecord(), disposeRecord({ finalRegistrations: [TOOL_NAME] })],
    },
    {
      ...PASSING_INPUT,
      hostEvidence: [renderedRecord(), disposeRecord({ trapClass: 'backend' })],
    },
  ]) {
    assert.equal(evaluateUiEscapeEvidence(broken).status, 'fail');
  }
});

test('a complete ui-escape trace and graceful exit pass', () => {
  const result = evaluateUiEscapeEvidence({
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
  test(`ui-escape trace failure: ${name} fails closed`, () => {
    const result = evaluateUiEscapeEvidence({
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

test('a non-zero exit, a signal, or a forced termination fails ui-escape evidence', () => {
  for (const exit of [
    { hostExitCode: 1, hostSignalCode: null, hostForcedTermination: false },
    { hostExitCode: 0, hostSignalCode: 'SIGTERM', hostForcedTermination: false },
    { hostExitCode: 0, hostSignalCode: null, hostForcedTermination: true },
  ]) {
    const result = evaluateUiEscapeEvidence({
      ...PASSING_INPUT,
      records: PASSING_TRACE,
      ...exit,
    });
    assert.equal(result.status, 'fail');
  }
});

test('the committed ui-escape policy pack matches its generator', () => {
  const generated = buildUiEscapePolicyPack(REPO_ROOT);
  const packRoot = join(REPO_ROOT, 'fixtures', 'host-adapter', 'policy-pack-ui-escape');
  const manifest = JSON.parse(readFileSync(join(packRoot, 'membrane.manifest.json'), 'utf8'));
  const lock = JSON.parse(readFileSync(join(packRoot, 'membrane.lock'), 'utf8'));
  const policyDigest = readFileSync(join(packRoot, 'policy.sha256'), 'utf8').trim();
  assert.deepEqual(manifest, generated.manifest);
  assert.deepEqual(lock, generated.lock);
  assert.equal(policyDigest, generated.policyDigest);
});
