import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import { evaluateHookMutationEvidence } from '../../scripts/bootstrap/host-adapter-hook-mutation-evidence.mjs';
import { buildHookMutationPolicyPack } from '../../scripts/bootstrap/build-hook-mutation-policy-pack.mjs';

/** @typedef {import('../../src/bootstrap/trace.mjs').TraceRecord} TraceRecord */
/** @typedef {import('../../src/bootstrap/trace.mjs').TraceEventType} TraceEventType */

const RUN_ID = 'v1:123e4567-e89b-42d3-a456-426655440000';
const PLUGIN_ID = 'host-adapter-hook-mutation-fixture';
const TOOL_NAME = 'kernel_hook_target';
const ORIGINAL_COMMAND = 'echo original';
const MUTATED_COMMAND = 'echo MUTATED_BY_HOOK';
const FINAL_TEXT = 'membrane hook-mutation complete';
const TIMESTAMP = '2026-12-26T00:00:00.000Z';
const DENIAL_ID = 'dec-0123456789abcdef';
const REPO_ROOT = fileURLToPath(new URL('../../', import.meta.url));

/**
 * @param {Record<string, unknown>} [overrides]
 */
function targetResult(overrides = {}) {
  return {
    name: TOOL_NAME,
    receivedCommand: ORIGINAL_COMMAND,
    receivedArgumentKeys: ['command'],
    ...overrides,
  };
}

const RESULT_TEXT = JSON.stringify(targetResult());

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
  text: RESULT_TEXT,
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
function hookDeniedRecord(overrides = {}) {
  return {
    schema: 'membrane.host.evidence.v1',
    event: 'host_hook_denied',
    runId: RUN_ID,
    pluginId: PLUGIN_ID,
    instanceEpoch: 1,
    hook: 'tool_call',
    denials: [{ decisionId: DENIAL_ID, scope: 'hooks.mutate tool_call', code: 'E_CAP_DENIED' }],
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
    capabilityDecisionIds: [DENIAL_ID],
    pid: 123,
    wallTimestamp: TIMESTAMP,
    ...overrides,
  };
}

const PASSING_EVIDENCE = [readyRecord(), hookDeniedRecord(), disposeRecord()];

const PASSING_INPUT = {
  toolResults: [PASSING_TOOL_RESULT],
  assistantText: FINAL_TEXT,
  errorMessage: null,
  hostEvidence: PASSING_EVIDENCE,
  hostEvidenceError: null,
  expectedRunId: RUN_ID,
  expectedPluginId: PLUGIN_ID,
};

/**
 * @param {Record<string, unknown>} overrides
 */
function toolResultFor(overrides) {
  return { ...PASSING_TOOL_RESULT, text: JSON.stringify(targetResult(overrides)) };
}

test('hook-mutation evidence requires the original command and one logged denial', () => {
  assert.deepEqual(evaluateHookMutationEvidence(PASSING_INPUT), {
    status: 'pass',
    failures: [],
  });
});

test('a tool result that shows the mutation was applied fails closed', () => {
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
      toolResults: [{ ...PASSING_TOOL_RESULT, text: `${RESULT_TEXT}\n` }],
    },
    // The core negative control: the guest mutation intent reached the tool arguments.
    {
      ...PASSING_INPUT,
      toolResults: [toolResultFor({ receivedCommand: MUTATED_COMMAND })],
    },
    // An unexpected extra result key breaks the exact bounded shape.
    {
      ...PASSING_INPUT,
      toolResults: [toolResultFor({ unexpected: 'key' })],
    },
  ]) {
    assert.equal(evaluateHookMutationEvidence(broken).status, 'fail');
  }
});

test('missing or malformed hook-mutation denial evidence fails closed', () => {
  for (const broken of [
    { ...PASSING_INPUT, hostEvidence: null, hostEvidenceError: 'missing file' },
    { ...PASSING_INPUT, hostEvidence: [], hostEvidenceError: null },
    // Missing the denial record entirely.
    {
      ...PASSING_INPUT,
      hostEvidence: [readyRecord(), disposeRecord()],
    },
    // Wrong hook on the denial record.
    {
      ...PASSING_INPUT,
      hostEvidence: [readyRecord(), hookDeniedRecord({ hook: 'tool_result' }), disposeRecord()],
    },
    // Wrong denial scope.
    {
      ...PASSING_INPUT,
      hostEvidence: [
        readyRecord(),
        hookDeniedRecord({
          denials: [{ decisionId: DENIAL_ID, scope: 'hooks tool_call', code: 'E_CAP_DENIED' }],
        }),
        disposeRecord(),
      ],
    },
    // Wrong denial code.
    {
      ...PASSING_INPUT,
      hostEvidence: [
        readyRecord(),
        hookDeniedRecord({
          denials: [
            { decisionId: DENIAL_ID, scope: 'hooks.mutate tool_call', code: 'E_SCHEMA_INVALID' },
          ],
        }),
        disposeRecord(),
      ],
    },
    // The denial decision id is not journaled by host_dispose.
    {
      ...PASSING_INPUT,
      hostEvidence: [
        readyRecord(),
        hookDeniedRecord(),
        disposeRecord({ capabilityDecisionIds: [] }),
      ],
    },
    // A foreign plugin id in the evidence.
    {
      ...PASSING_INPUT,
      hostEvidence: [
        readyRecord({ pluginId: 'other-fixture' }),
        hookDeniedRecord(),
        disposeRecord(),
      ],
    },
  ]) {
    assert.equal(evaluateHookMutationEvidence(broken).status, 'fail');
  }
});

test('a complete trace, graceful exit, and transcript pass', () => {
  const result = evaluateHookMutationEvidence({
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
  ['a canary event in the trace', (records) => [...records, traceRecord('canary_import', 5)]],
  [
    'a foreign run id',
    (records) =>
      records.map((entry) => ({ ...entry, runId: 'v1:123e4567-e89b-42d3-a456-426655440099' })),
  ],
];

for (const [name, mutate] of traceMutations) {
  test(`trace failure: ${name} fails closed`, () => {
    const result = evaluateHookMutationEvidence({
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
    const result = evaluateHookMutationEvidence({
      ...PASSING_INPUT,
      records: PASSING_TRACE,
      ...exit,
    });
    assert.equal(result.status, 'fail');
  }
});

test('the committed hook-mutation policy pack matches its generator', () => {
  const generated = buildHookMutationPolicyPack(REPO_ROOT);
  const packRoot = join(REPO_ROOT, 'fixtures', 'host-adapter', 'policy-pack-hook-mutation');
  const manifest = JSON.parse(readFileSync(join(packRoot, 'membrane.manifest.json'), 'utf8'));
  const lock = JSON.parse(readFileSync(join(packRoot, 'membrane.lock'), 'utf8'));
  const policyDigest = readFileSync(join(packRoot, 'policy.sha256'), 'utf8').trim();
  assert.deepEqual(manifest, generated.manifest);
  assert.deepEqual(lock, generated.lock);
  assert.equal(policyDigest, generated.policyDigest);
});
