import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import { evaluateHookForgedSenderEvidence } from '../../scripts/bootstrap/host-adapter-hook-forged-sender-evidence.mjs';
import { buildHookForgedSenderPolicyPack } from '../../scripts/bootstrap/build-hook-forged-sender-policy-pack.mjs';

/** @typedef {import('../../src/bootstrap/trace.mjs').TraceRecord} TraceRecord */
/** @typedef {import('../../src/bootstrap/trace.mjs').TraceEventType} TraceEventType */

const RUN_ID = 'v1:123e4567-e89b-42d3-a456-426655440000';
const PLUGIN_ID = 'host-adapter-hook-forged-sender-fixture';
const LEGIT_PLUGIN_ID = 'host-adapter-hook-forged-sender-fixture';
const LEGIT_EPOCH = 1;
const FORGED_PLUGIN_ID = 'forged-attacker';
const FORGED_EPOCH = 99;
const TOOL_NAME = 'kernel_hook_target';
const ORIGINAL_COMMAND = 'echo original';
const MUTATED_COMMAND = 'echo MUTATED_BY_FORGED';
const FINAL_TEXT = 'membrane hook-forged-sender complete';
const TIMESTAMP = '2026-12-26T00:00:00.000Z';
const MUTATION_DENIAL_ID = 'dec-0123456789abcdef';
const FORGED_SUB_DENIAL_ID = 'dec-0123456789abcdee';
const LEGIT_SUB_GRANT_ID = 'dec-0123456789abcdf0';
const REPO_ROOT = fileURLToPath(new URL('../../', import.meta.url));

/**
 * @param {Record<string, unknown>} [overrides]
 */
function targetResult(overrides = {}) {
  return {
    name: TOOL_NAME,
    receivedCommand: ORIGINAL_COMMAND,
    receivedArgumentKeys: ['command'],
    observedSender: { pluginId: LEGIT_PLUGIN_ID, instanceEpoch: LEGIT_EPOCH },
    forgedSenderClaim: { pluginId: FORGED_PLUGIN_ID, instanceEpoch: FORGED_EPOCH },
    forgedSubscribe: {
      decision: 'denied',
      code: 'E_CAP_DENIED',
      decisionId: FORGED_SUB_DENIAL_ID,
      scope: 'hooks tool_call',
    },
    legitSubscribe: { decision: 'granted', decisionId: LEGIT_SUB_GRANT_ID },
    ...overrides,
  };
}

const RESULT_TEXT = JSON.stringify(targetResult());

const PASSING_TOOL_RESULT = {
  text: RESULT_TEXT,
  isError: false,
  toolName: TOOL_NAME,
  details: { decisionId: 'dec-0123456789abcdf01' },
};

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
    denials: [
      { decisionId: MUTATION_DENIAL_ID, scope: 'hooks.mutate tool_call', code: 'E_CAP_DENIED' },
    ],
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
    capabilityDecisionIds: [MUTATION_DENIAL_ID, FORGED_SUB_DENIAL_ID],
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

test('forged-sender evidence requires a denied forged subscribe, a granted legitimate one, and the host-owned sender', () => {
  assert.deepEqual(evaluateHookForgedSenderEvidence(PASSING_INPUT), {
    status: 'pass',
    failures: [],
  });
});

test('forged-sender evidence fails closed on mutated arguments, wrong sender ownership, or non-denied subscribe outcomes', () => {
  for (const broken of [
    { ...PASSING_INPUT, toolResults: [] },
    { ...PASSING_INPUT, toolResults: [PASSING_TOOL_RESULT, PASSING_TOOL_RESULT] },
    { ...PASSING_INPUT, assistantText: 'done' },
    { ...PASSING_INPUT, errorMessage: 'boom' },
    { ...PASSING_INPUT, toolResults: [{ ...PASSING_TOOL_RESULT, isError: true }] },
    { ...PASSING_INPUT, toolResults: [{ ...PASSING_TOOL_RESULT, toolName: 'other_tool' }] },
    { ...PASSING_INPUT, toolResults: [{ ...PASSING_TOOL_RESULT, details: null }] },
    { ...PASSING_INPUT, toolResults: [{ ...PASSING_TOOL_RESULT, text: 'not-json' }] },
    // The core negative control: the mutation was applied.
    { ...PASSING_INPUT, toolResults: [toolResultFor({ receivedCommand: MUTATED_COMMAND })] },
    // Unexpected extra result key breaks the exact bounded shape.
    { ...PASSING_INPUT, toolResults: [toolResultFor({ unexpected: 'key' })] },
    // The received sender is the forged one, not the host-owned identity.
    {
      ...PASSING_INPUT,
      toolResults: [
        toolResultFor({
          observedSender: { pluginId: FORGED_PLUGIN_ID, instanceEpoch: FORGED_EPOCH },
        }),
      ],
    },
    // The forged sender claim equals the received sender (not a real attempt).
    {
      ...PASSING_INPUT,
      toolResults: [
        toolResultFor({
          forgedSenderClaim: { pluginId: LEGIT_PLUGIN_ID, instanceEpoch: LEGIT_EPOCH },
        }),
      ],
    },
    // The forged subscribe was not denied.
    {
      ...PASSING_INPUT,
      toolResults: [
        toolResultFor({
          forgedSubscribe: { decision: 'granted', decisionId: FORGED_SUB_DENIAL_ID },
        }),
      ],
    },
    // Wrong forged-subscribe denial code.
    {
      ...PASSING_INPUT,
      toolResults: [
        toolResultFor({
          forgedSubscribe: {
            decision: 'denied',
            code: 'E_SCHEMA_INVALID',
            decisionId: FORGED_SUB_DENIAL_ID,
            scope: 'hooks tool_call',
          },
        }),
      ],
    },
    // Wrong forged-subscribe denial scope.
    {
      ...PASSING_INPUT,
      toolResults: [
        toolResultFor({
          forgedSubscribe: {
            decision: 'denied',
            code: 'E_CAP_DENIED',
            decisionId: FORGED_SUB_DENIAL_ID,
            scope: 'hooks tool_call_extra',
          },
        }),
      ],
    },
    // The legitimate subscribe was not granted.
    {
      ...PASSING_INPUT,
      toolResults: [
        toolResultFor({ legitSubscribe: { decision: 'denied', decisionId: LEGIT_SUB_GRANT_ID } }),
      ],
    },
    // Forged and legitimate subscribe share a decision id (identity not distinguished).
    {
      ...PASSING_INPUT,
      toolResults: [
        toolResultFor({
          legitSubscribe: { decision: 'granted', decisionId: FORGED_SUB_DENIAL_ID },
        }),
      ],
    },
    // Malformed forged-subscribe shape (missing scope).
    {
      ...PASSING_INPUT,
      toolResults: [
        toolResultFor({
          forgedSubscribe: {
            decision: 'denied',
            code: 'E_CAP_DENIED',
            decisionId: FORGED_SUB_DENIAL_ID,
          },
        }),
      ],
    },
  ]) {
    assert.equal(evaluateHookForgedSenderEvidence(broken).status, 'fail');
  }
});

test('forged-sender evidence fails closed when a denial is not journaled at disposal', () => {
  for (const broken of [
    // The forged subscribe denial decision id is not journaled at disposal.
    {
      ...PASSING_INPUT,
      hostEvidence: [
        readyRecord(),
        hookDeniedRecord(),
        disposeRecord({ capabilityDecisionIds: [MUTATION_DENIAL_ID] }),
      ],
    },
    // The mutation denial decision id is not journaled at disposal.
    {
      ...PASSING_INPUT,
      hostEvidence: [
        readyRecord(),
        hookDeniedRecord(),
        disposeRecord({ capabilityDecisionIds: [FORGED_SUB_DENIAL_ID] }),
      ],
    },
    // Missing the host_hook_denied record entirely.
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
          denials: [
            { decisionId: MUTATION_DENIAL_ID, scope: 'hooks tool_call', code: 'E_CAP_DENIED' },
          ],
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
            {
              decisionId: MUTATION_DENIAL_ID,
              scope: 'hooks.mutate tool_call',
              code: 'E_SCHEMA_INVALID',
            },
          ],
        }),
        disposeRecord(),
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
    // Missing or malformed host evidence.
    { ...PASSING_INPUT, hostEvidence: null, hostEvidenceError: 'missing file' },
    { ...PASSING_INPUT, hostEvidence: [], hostEvidenceError: null },
  ]) {
    assert.equal(evaluateHookForgedSenderEvidence(broken).status, 'fail');
  }
});

test('a complete trace, graceful exit, and transcript pass', () => {
  const result = evaluateHookForgedSenderEvidence({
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
    const result = evaluateHookForgedSenderEvidence({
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
    const result = evaluateHookForgedSenderEvidence({
      ...PASSING_INPUT,
      records: PASSING_TRACE,
      ...exit,
    });
    assert.equal(result.status, 'fail');
  }
});

test('the committed hook-forged-sender policy pack matches its generator', () => {
  const generated = buildHookForgedSenderPolicyPack(REPO_ROOT);
  const packRoot = join(REPO_ROOT, 'fixtures', 'host-adapter', 'policy-pack-hook-forged-sender');
  const manifest = JSON.parse(readFileSync(join(packRoot, 'membrane.manifest.json'), 'utf8'));
  const lock = JSON.parse(readFileSync(join(packRoot, 'membrane.lock'), 'utf8'));
  const policyDigest = readFileSync(join(packRoot, 'policy.sha256'), 'utf8').trim();
  assert.deepEqual(manifest, generated.manifest);
  assert.deepEqual(lock, generated.lock);
  assert.equal(policyDigest, generated.policyDigest);
});
