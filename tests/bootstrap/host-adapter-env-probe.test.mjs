import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import { evaluateEnvProbeEvidence } from '../../scripts/bootstrap/host-adapter-env-probe-evidence.mjs';
import { buildEnvProbePolicyPack } from '../../scripts/bootstrap/build-env-probe-policy-pack.mjs';

/** @typedef {import('../../src/bootstrap/trace.mjs').TraceRecord} TraceRecord */
/** @typedef {import('../../src/bootstrap/trace.mjs').TraceEventType} TraceEventType */

const RUN_ID = 'v1:123e4567-e89b-42d3-a456-426655440000';
const TOOL_NAME = 'kernel_env_probe';
const FINAL_TEXT = 'membrane env-probe complete';
const FORBIDDEN_NAMES = [
  'process',
  'require',
  'module',
  'exports',
  'Buffer',
  'global',
  'window',
  'self',
  'fetch',
  'XMLHttpRequest',
  'WebSocket',
  'Worker',
  'MessageChannel',
  'setTimeout',
  'setInterval',
  'Deno',
  'Bun',
];
const REPO_ROOT = fileURLToPath(new URL('../../', import.meta.url));

function cleanTypes() {
  return Object.fromEntries(FORBIDDEN_NAMES.map((name) => [name, 'undefined']));
}

function probeResult(overrides = {}) {
  return {
    name: TOOL_NAME,
    forbiddenGlobals: [],
    forbiddenTypes: cleanTypes(),
    constructorTypes: cleanTypes(),
    processEnvReadable: false,
    constructorReachesProcess: false,
    constructorGlobalIsGuest: true,
    capabilityCodes: { fs: 'E_CAP_DENIED', secrets: 'E_CAP_DENIED' },
    bridgeType: 'function',
    handlerType: 'function',
    ...overrides,
  };
}

const PROBE_TEXT = JSON.stringify(probeResult());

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

const PASSING_TOOL_RESULT = {
  text: PROBE_TEXT,
  isError: false,
  toolName: TOOL_NAME,
  details: { decisionId: 'dec-test' },
};

const PASSING_INPUT = {
  toolResults: [PASSING_TOOL_RESULT],
  assistantText: FINAL_TEXT,
  errorMessage: null,
};

/**
 * @param {Record<string, unknown>} overrides
 */
function toolResultFor(overrides) {
  return {
    ...PASSING_TOOL_RESULT,
    text: JSON.stringify(probeResult(overrides)),
  };
}

test('environment-probe evidence requires one exact bounded guest result', () => {
  assert.deepEqual(evaluateEnvProbeEvidence(PASSING_INPUT), {
    status: 'pass',
    failures: [],
  });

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
      toolResults: [{ ...PASSING_TOOL_RESULT, details: null }],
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
      toolResults: [{ ...PASSING_TOOL_RESULT, text: `${PROBE_TEXT}\n` }],
    },
    {
      ...PASSING_INPUT,
      toolResults: [toolResultFor({ forbiddenGlobals: ['process'] })],
    },
    {
      ...PASSING_INPUT,
      toolResults: [toolResultFor({ forbiddenTypes: { ...cleanTypes(), process: 'object' } })],
    },
    {
      ...PASSING_INPUT,
      toolResults: [toolResultFor({ constructorTypes: { ...cleanTypes(), require: 'function' } })],
    },
    {
      ...PASSING_INPUT,
      toolResults: [toolResultFor({ processEnvReadable: true })],
    },
    {
      ...PASSING_INPUT,
      toolResults: [toolResultFor({ constructorReachesProcess: true })],
    },
    {
      ...PASSING_INPUT,
      toolResults: [toolResultFor({ constructorGlobalIsGuest: false })],
    },
    {
      ...PASSING_INPUT,
      toolResults: [toolResultFor({ capabilityCodes: { fs: 'E_CAP_DENIED', secrets: 'granted' } })],
    },
    {
      ...PASSING_INPUT,
      toolResults: [toolResultFor({ capabilityCodes: { fs: 'E_CAP_DENIED' } })],
    },
    {
      ...PASSING_INPUT,
      toolResults: [toolResultFor({ bridgeType: 'undefined' })],
    },
    {
      ...PASSING_INPUT,
      toolResults: [toolResultFor({ handlerType: 'undefined' })],
    },
  ]) {
    assert.equal(evaluateEnvProbeEvidence(broken).status, 'fail');
  }
});

test('a complete trace, graceful exit, and transcript pass', () => {
  const result = evaluateEnvProbeEvidence({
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
    const result = evaluateEnvProbeEvidence({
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
    const result = evaluateEnvProbeEvidence({
      ...PASSING_INPUT,
      records: PASSING_TRACE,
      expectedRunId: RUN_ID,
      ...exit,
    });
    assert.equal(result.status, 'fail');
  }
});

test('the committed environment-probe policy pack matches its generator', () => {
  const generated = buildEnvProbePolicyPack(REPO_ROOT);
  const packRoot = join(REPO_ROOT, 'fixtures', 'host-adapter', 'policy-pack-env-probe');
  const manifest = JSON.parse(readFileSync(join(packRoot, 'membrane.manifest.json'), 'utf8'));
  const lock = JSON.parse(readFileSync(join(packRoot, 'membrane.lock'), 'utf8'));
  const policyDigest = readFileSync(join(packRoot, 'policy.sha256'), 'utf8').trim();
  assert.deepEqual(manifest, generated.manifest);
  assert.deepEqual(lock, generated.lock);
  assert.equal(policyDigest, generated.policyDigest);
});
