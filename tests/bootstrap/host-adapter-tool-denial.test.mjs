import assert from 'node:assert/strict';
import test from 'node:test';

import {
  evaluateToolCollisionEvidence,
  evaluateToolDenialEvidence,
} from '../../scripts/bootstrap/host-adapter-tool-denial-evidence.mjs';

const RUN_ID = 'v1:12345678-1234-4123-8123-123456789abc';
const OTHER_RUN_ID = 'v1:abcdef12-1234-4123-8123-123456789abc';
const TIMESTAMP = '2026-12-14T00:00:00.000Z';
const DENIAL_PLUGIN = 'host-adapter-tool-denial-fixture';
const COLLISION_PLUGIN = 'host-adapter-tool-collision-fixture';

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

/**
 * @param {string} pluginId
 * @param {Record<string, unknown>} [overrides]
 */
function deniedRecord(pluginId, overrides = {}) {
  return {
    schema: 'membrane.host.evidence.v1',
    event: 'host_tool_denied',
    runId: RUN_ID,
    pluginId,
    instanceEpoch: 1,
    existingToolNames: ['read'],
    kernelToolNames: ['kernel_echo'],
    piToolNames: [],
    denials: [
      {
        decisionId: 'dec-0000000000000001',
        scope: 'tools.register admin',
        code: 'E_RESERVED_TOOL',
      },
      {
        decisionId: 'dec-0000000000000002',
        scope: 'tools.register kernel_forbidden',
        code: 'E_CAP_DENIED',
      },
      {
        decisionId: 'dec-0000000000000003',
        scope: 'tools.register kernel_forbidden',
        code: 'E_CAP_DENIED',
      },
      {
        decisionId: 'dec-0000000000000004',
        scope: 'tools.register kernel_echo',
        code: 'E_CAP_DENIED',
      },
    ],
    pid: 123,
    wallTimestamp: TIMESTAMP,
    ...overrides,
  };
}

/**
 * @param {string} pluginId
 * @param {Record<string, unknown>} [overrides]
 */
function readyRecord(pluginId, overrides = {}) {
  return {
    schema: 'membrane.host.evidence.v1',
    event: 'host_ready',
    runId: RUN_ID,
    pluginId,
    instanceEpoch: 1,
    existingToolNames: ['read'],
    registeredToolNames: ['kernel_echo'],
    pid: 123,
    wallTimestamp: TIMESTAMP,
    ...overrides,
  };
}

/**
 * @param {string} pluginId
 * @param {Record<string, unknown>} [overrides]
 */
function disposeRecord(pluginId, overrides = {}) {
  return {
    schema: 'membrane.host.evidence.v1',
    event: 'host_dispose',
    runId: RUN_ID,
    pluginId,
    instanceEpoch: 1,
    registeredToolNames: ['kernel_echo'],
    retainedResources: 0,
    finalRegistrations: [],
    exitObserved: true,
    trapClass: null,
    committedBeforeTrap: ['kernel_echo'],
    capabilityDecisionIds: [
      'dec-0000000000000001',
      'dec-0000000000000002',
      'dec-0000000000000003',
      'dec-0000000000000004',
      'dec-0000000000000005',
    ],
    pid: 123,
    wallTimestamp: TIMESTAMP,
    ...overrides,
  };
}

function passingDenialInput() {
  return {
    records: [
      hostSpawnRecord(),
      traceRecord('adapter_import', 1),
      traceRecord('membrane_ready', 2),
      traceRecord('adapter_dispose', 3),
    ],
    errorMessage: null,
    toolText: '{"name":"kernel_echo","value":"hello"}',
    assistantText: 'membrane tool completed',
    expectedRunId: RUN_ID,
    expectedPluginId: DENIAL_PLUGIN,
    hostEvidence: [
      deniedRecord(DENIAL_PLUGIN),
      readyRecord(DENIAL_PLUGIN),
      disposeRecord(DENIAL_PLUGIN),
    ],
    hostEvidenceError: null,
    messageCountBefore: 0,
    messageCountAfter: 5,
    hostExitCode: 0,
    hostSignalCode: null,
  };
}

function passingCollisionInput() {
  return {
    records: [
      hostSpawnRecord(),
      traceRecord('adapter_import', 1),
      traceRecord('adapter_dispose', 2),
    ],
    errorMessage: null,
    expectedRunId: RUN_ID,
    expectedPluginId: COLLISION_PLUGIN,
    hostEvidence: [
      deniedRecord(COLLISION_PLUGIN, {
        existingToolNames: ['read', 'kernel_echo'],
        denials: [
          {
            decisionId: 'dec-0000000000000009',
            scope: 'tools.register kernel_echo',
            code: 'E_TOOL_OWNERSHIP',
          },
        ],
      }),
      disposeRecord(COLLISION_PLUGIN, {
        registeredToolNames: [],
        capabilityDecisionIds: ['dec-0000000000000009'],
      }),
    ],
    hostEvidenceError: null,
    hostExitCode: 0,
    hostSignalCode: null,
  };
}

/**
 * @param {{ hostEvidence: Array<Record<string, unknown>> | null }} input
 */
function evidenceOf(input) {
  assert.ok(input.hostEvidence !== null);
  return input.hostEvidence;
}

test('tool denial evidence passes only with exact denials and the approved registration', () => {
  assert.deepEqual(evaluateToolDenialEvidence(passingDenialInput()), {
    status: 'pass',
    failures: [],
    counts: { imports: 1, disposes: 1, ready: 1 },
  });
});

test('tool denial evidence rejects reserved, batch, collision, and lifecycle failures', () => {
  /** @type {Array<{ name: string, expected: string, mutate: (input: ReturnType<typeof passingDenialInput>) => void }>} */
  const cases = [
    {
      name: 'missing reserved denial',
      expected: 'expected registration denials',
      mutate: (input) => {
        const denials = /** @type {Array<Record<string, unknown>>} */ (
          evidenceOf(input)[0].denials
        );
        denials.splice(0, 1);
      },
    },
    {
      name: 'reserved denial with wrong code',
      expected: 'expected registration denials',
      mutate: (input) => {
        const denials = /** @type {Array<Record<string, unknown>>} */ (
          evidenceOf(input)[0].denials
        );
        denials[0].code = 'E_CAP_DENIED';
      },
    },
    {
      name: 'missing mixed-batch denial',
      expected: 'expected registration denials',
      mutate: (input) => {
        const denials = /** @type {Array<Record<string, unknown>>} */ (
          evidenceOf(input)[0].denials
        );
        denials.splice(2, 1);
      },
    },
    {
      name: 'duplicate denial decision IDs',
      expected: 'not unique',
      mutate: (input) => {
        const denials = /** @type {Array<Record<string, unknown>>} */ (
          evidenceOf(input)[0].denials
        );
        denials[1].decisionId = denials[0].decisionId;
      },
    },
    {
      name: 'batch partially committed kernel_atomic',
      expected: 'only kernel_echo committed in the kernel',
      mutate: (input) => {
        evidenceOf(input)[0].kernelToolNames = ['kernel_atomic', 'kernel_echo'];
      },
    },
    {
      name: 'unauthorized pi registration',
      expected: 'only kernel_echo registered with pi',
      mutate: (input) => {
        evidenceOf(input)[1].registeredToolNames = ['kernel_atomic', 'kernel_echo'];
      },
    },
    {
      name: 'denial recorded after adapter registration',
      expected: 'after adapter tools were registered',
      mutate: (input) => {
        evidenceOf(input)[0].piToolNames = ['kernel_echo'];
      },
    },
    {
      name: 'denial evidence after readiness',
      expected: 'host_tool_denied, host_ready, host_dispose',
      mutate: (input) => {
        const evidence = evidenceOf(input);
        const denied = evidence[0];
        evidence[0] = evidence[1];
        evidence[1] = denied;
      },
    },
    {
      name: 'guest tool leaked into existing pi tools',
      expected: 'pre-existing pi tools',
      mutate: (input) => {
        evidenceOf(input)[0].existingToolNames = ['read', 'kernel_echo'];
      },
    },
    {
      name: 'denials missing from disposal journal',
      expected: 'does not journal',
      mutate: (input) => {
        evidenceOf(input)[2].capabilityDecisionIds = [];
      },
    },
    {
      name: 'approved call did not succeed',
      expected: 'approved tool result did not reach the transcript',
      mutate: (input) => {
        input.toolText = 'membrane tool call denied: E_CAP_DENIED';
      },
    },
    {
      name: 'no transcript growth',
      expected: 'did not increase the transcript message count',
      mutate: (input) => {
        input.messageCountAfter = input.messageCountBefore;
      },
    },
    {
      name: 'wrong plugin evidence',
      expected: 'unexpected plugin',
      mutate: (input) => {
        evidenceOf(input)[0].pluginId = COLLISION_PLUGIN;
      },
    },
    {
      name: 'wrong evidence run',
      expected: 'unexpected run',
      mutate: (input) => {
        evidenceOf(input)[0].runId = OTHER_RUN_ID;
      },
    },
  ];

  for (const broken of cases) {
    const input = passingDenialInput();
    broken.mutate(input);
    const evaluation = evaluateToolDenialEvidence(input);
    assert.equal(evaluation.status, 'fail', broken.name);
    assert.ok(
      evaluation.failures.some((failure) => failure.includes(broken.expected)),
      `${broken.name}: ${evaluation.failures.join('; ')}`,
    );
  }
});

test('tool collision evidence passes only with ownership denial and zero adapter tools', () => {
  assert.deepEqual(evaluateToolCollisionEvidence(passingCollisionInput()), {
    status: 'pass',
    failures: [],
    counts: { imports: 1, disposes: 1, ready: 0 },
  });
});

test('tool collision evidence rejects ownership, readiness, and registration failures', () => {
  /** @type {Array<{ name: string, expected: string, mutate: (input: ReturnType<typeof passingCollisionInput>) => void }>} */
  const cases = [
    {
      name: 'collision denied with wrong code',
      expected: 'expected registration denials',
      mutate: (input) => {
        const denials = /** @type {Array<Record<string, unknown>>} */ (
          evidenceOf(input)[0].denials
        );
        denials[0].code = 'E_CAP_DENIED';
      },
    },
    {
      name: 'sibling name absent before activation',
      expected: 'did not observe the sibling-owned kernel_echo',
      mutate: (input) => {
        evidenceOf(input)[0].existingToolNames = ['read'];
      },
    },
    {
      name: 'collision emitted readiness',
      expected: 'without readiness',
      mutate: (input) => {
        evidenceOf(input).splice(1, 0, readyRecord(COLLISION_PLUGIN));
      },
    },
    {
      name: 'collision registered an adapter tool',
      expected: 'registered adapter tools with pi',
      mutate: (input) => {
        evidenceOf(input)[1].registeredToolNames = ['kernel_echo'];
      },
    },
    {
      name: 'kernel committed an unauthorized extra tool',
      expected: 'only kernel_echo committed in the kernel',
      mutate: (input) => {
        evidenceOf(input)[0].kernelToolNames = ['kernel_atomic', 'kernel_echo'];
      },
    },
    {
      name: 'adapter tool existed during denial',
      expected: 'after adapter tools were registered',
      mutate: (input) => {
        evidenceOf(input)[0].piToolNames = ['kernel_echo'];
      },
    },
  ];

  for (const broken of cases) {
    const input = passingCollisionInput();
    broken.mutate(input);
    const evaluation = evaluateToolCollisionEvidence(input);
    assert.equal(evaluation.status, 'fail', broken.name);
    assert.ok(
      evaluation.failures.some((failure) => failure.includes(broken.expected)),
      `${broken.name}: ${evaluation.failures.join('; ')}`,
    );
  }
});
