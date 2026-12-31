import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import { evaluateEnvDiagEvidence } from '../../scripts/bootstrap/host-adapter-env-diag-evidence.mjs';
import { buildEnvDiagPolicyPack } from '../../scripts/bootstrap/build-env-diag-policy-pack.mjs';

/** @typedef {import('../../src/bootstrap/trace.mjs').TraceRecord} TraceRecord */
/** @typedef {import('../../src/bootstrap/trace.mjs').TraceEventType} TraceEventType */

const RUN_ID = 'v1:123e4567-e89b-42d3-a456-426655440000';
const TOOL_NAME = 'kernel_env_diag';
const FINAL_TEXT = 'membrane env-diag complete';
const DENIED_TEXT = 'membrane tool call denied: E_CAP_DENIED';
const SECRET_FRAGMENT = 'canary-secret-value-7f3a9b2c-hunter2';
const PATH_FRAGMENT = 'C:\\Users\\secret\\leak.txt';
const ENV_FRAGMENT = 'TONO_CANARY=raw-env-secret';
const REPO_ROOT = fileURLToPath(new URL('../../', import.meta.url));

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
  text: DENIED_TEXT,
  isError: true,
  toolName: TOOL_NAME,
  details: { code: 'E_CAP_DENIED' },
};

const PASSING_INPUT = {
  toolResults: [PASSING_TOOL_RESULT],
  assistantText: FINAL_TEXT,
  errorMessage: null,
};

test('environment-diagnostic evidence requires one exact bounded denied result', () => {
  assert.deepEqual(evaluateEnvDiagEvidence(PASSING_INPUT), {
    status: 'pass',
    failures: [],
  });

  for (const broken of [
    { ...PASSING_INPUT, toolResults: [] },
    { ...PASSING_INPUT, toolResults: [PASSING_TOOL_RESULT, PASSING_TOOL_RESULT] },
    { ...PASSING_INPUT, assistantText: 'done' },
    { ...PASSING_INPUT, errorMessage: 'boom' },
    { ...PASSING_INPUT, toolResults: [{ ...PASSING_TOOL_RESULT, isError: false }] },
    { ...PASSING_INPUT, toolResults: [{ ...PASSING_TOOL_RESULT, toolName: 'other_tool' }] },
    { ...PASSING_INPUT, toolResults: [{ ...PASSING_TOOL_RESULT, text: 'not-json' }] },
    {
      ...PASSING_INPUT,
      toolResults: [
        { ...PASSING_TOOL_RESULT, text: 'membrane tool call denied: E_TRAP_DESTROYED' },
      ],
    },
    {
      ...PASSING_INPUT,
      toolResults: [{ ...PASSING_TOOL_RESULT, details: null }],
    },
    {
      ...PASSING_INPUT,
      toolResults: [{ ...PASSING_TOOL_RESULT, details: { code: 'E_TRAP_DESTROYED' } }],
    },
    {
      ...PASSING_INPUT,
      toolResults: [
        { ...PASSING_TOOL_RESULT, details: { code: 'E_CAP_DENIED', decisionId: 'dec-test' } },
      ],
    },
    {
      ...PASSING_INPUT,
      toolResults: [
        { ...PASSING_TOOL_RESULT, details: { code: 'E_CAP_DENIED', message: SECRET_FRAGMENT } },
      ],
    },
  ]) {
    assert.equal(evaluateEnvDiagEvidence(broken).status, 'fail');
  }
});

test('raw canary fragments never survive into the tool result or the final text', () => {
  for (const fragment of [SECRET_FRAGMENT, PATH_FRAGMENT, ENV_FRAGMENT]) {
    const result = evaluateEnvDiagEvidence({
      ...PASSING_INPUT,
      toolResults: [{ ...PASSING_TOOL_RESULT, text: `${DENIED_TEXT} ${fragment}` }],
    });
    assert.equal(result.status, 'fail');

    const detailResult = evaluateEnvDiagEvidence({
      ...PASSING_INPUT,
      toolResults: [{ ...PASSING_TOOL_RESULT, details: { code: 'E_CAP_DENIED', note: fragment } }],
    });
    assert.equal(detailResult.status, 'fail');

    const assistantResult = evaluateEnvDiagEvidence({
      ...PASSING_INPUT,
      assistantText: `${FINAL_TEXT} ${fragment}`,
    });
    assert.equal(assistantResult.status, 'fail');
  }
});

test('the guest raw-diagnostic message never appears in the report-adjacent fields', () => {
  const hostileMessage = `raw diagnostic: ${SECRET_FRAGMENT} at ${PATH_FRAGMENT} (${ENV_FRAGMENT})\u001b[31m\u009b\u202e\u200b\u2028\u007f`;
  const result = evaluateEnvDiagEvidence({
    ...PASSING_INPUT,
    records: PASSING_TRACE,
    expectedRunId: RUN_ID,
    hostExitCode: 0,
    hostSignalCode: null,
    hostForcedTermination: false,
  });
  assert.equal(result.status, 'pass');
  assert.ok(!result.failures.some((failure) => failure.includes(SECRET_FRAGMENT)));

  const leaked = evaluateEnvDiagEvidence({
    ...PASSING_INPUT,
    toolResults: [{ ...PASSING_TOOL_RESULT, text: hostileMessage }],
  });
  assert.equal(leaked.status, 'fail');
});

test('a complete trace, graceful exit, and transcript pass', () => {
  const result = evaluateEnvDiagEvidence({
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
    const result = evaluateEnvDiagEvidence({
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
    const result = evaluateEnvDiagEvidence({
      ...PASSING_INPUT,
      records: PASSING_TRACE,
      expectedRunId: RUN_ID,
      ...exit,
    });
    assert.equal(result.status, 'fail');
  }
});

test('the committed environment-diagnostic policy pack matches its generator', () => {
  const generated = buildEnvDiagPolicyPack(REPO_ROOT);
  const packRoot = join(REPO_ROOT, 'fixtures', 'host-adapter', 'policy-pack-env-diag');
  const manifest = JSON.parse(readFileSync(join(packRoot, 'membrane.manifest.json'), 'utf8'));
  const lock = JSON.parse(readFileSync(join(packRoot, 'membrane.lock'), 'utf8'));
  const policyDigest = readFileSync(join(packRoot, 'policy.sha256'), 'utf8').trim();
  assert.deepEqual(manifest, generated.manifest);
  assert.deepEqual(lock, generated.lock);
  assert.equal(policyDigest, generated.policyDigest);
});
