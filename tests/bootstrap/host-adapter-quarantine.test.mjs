import assert from 'node:assert/strict';
import test from 'node:test';

import { evaluateQuarantineEvidence } from '../../scripts/bootstrap/host-adapter-quarantine-evidence.mjs';

const RUN_ID = 'v1:12345678-1234-4123-8123-123456789abc';
const TIMESTAMP = '2026-12-28T00:00:00.000Z';
const PLUGIN_ID = 'host-adapter-fixture';
const ADAPTER_DIGEST = 'a'.repeat(64);
const ORIGINAL_POLICY_DIGEST = 'b'.repeat(64);
const REAPPROVED_POLICY_DIGEST = 'c'.repeat(64);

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
    artifactDigest: ADAPTER_DIGEST,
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
 * @param {Partial<import('../../scripts/bootstrap/host-adapter-quarantine-evidence.mjs').RefusalObservation>} [overrides]
 * @returns {import('../../scripts/bootstrap/host-adapter-quarantine-evidence.mjs').RefusalObservation}
 */
function quarantineRefusal(overrides = {}) {
  return {
    errorCode: 'E_GUEST_QUARANTINED',
    errorStage: 'policy',
    errorMessage:
      'E_GUEST_QUARANTINED policy: policy approved content identity is quarantined (decision dec-0000000000000001) (actual: quarantine host-adapter-fixture@0.1.0)',
    traceExists: false,
    runRootExists: false,
    ...overrides,
  };
}

/**
 * @param {Partial<import('../../scripts/bootstrap/host-adapter-quarantine-evidence.mjs').RefusalObservation>} [overrides]
 * @returns {import('../../scripts/bootstrap/host-adapter-quarantine-evidence.mjs').RefusalObservation}
 */
function malformedRefusal(overrides = {}) {
  return {
    errorCode: 'E_SCHEMA_INVALID',
    errorStage: 'lockfile',
    errorMessage: 'E_SCHEMA_INVALID lockfile: quarantine store must be strict JSON',
    traceExists: false,
    runRootExists: false,
    ...overrides,
  };
}

/**
 * @returns {Parameters<typeof evaluateQuarantineEvidence>[0]}
 */
function passingInput() {
  return {
    errorMessage: null,
    expectedRunId: RUN_ID,
    expectedAdapterDigest: ADAPTER_DIGEST,
    expectedPluginId: PLUGIN_ID,
    originalApprovalId: 'host-adapter-fixture-0001',
    reapprovedApprovalId: 'host-adapter-fixture-0001-reapproved',
    originalPolicyDigest: ORIGINAL_POLICY_DIGEST,
    reapprovedPolicyDigest: REAPPROVED_POLICY_DIGEST,
    denied: quarantineRefusal(),
    reapproved: quarantineRefusal(),
    malformed: malformedRefusal(),
    released: {
      records: [
        hostSpawnRecord(),
        traceRecord('adapter_import', 1),
        traceRecord('membrane_ready', 2),
        traceRecord('adapter_dispose', 3),
      ],
      errorMessage: null,
      hostExitCode: 0,
      hostSignalCode: null,
      hostForcedTermination: false,
    },
  };
}

test('quarantine evidence passes only with pre-spawn refusals and a clean released launch', () => {
  assert.deepEqual(evaluateQuarantineEvidence(passingInput()), {
    status: 'pass',
    failures: [],
    counts: {
      refusedDeniedTraces: 0,
      refusedReapprovedTraces: 0,
      refusedMalformedTraces: 0,
      releasedHostSpawn: 1,
      releasedAdapterImport: 1,
      releasedReady: 1,
      releasedDispose: 1,
    },
  });
});

test('quarantine evidence rejects missing refusals, bad codes, and post-refusal artifacts', () => {
  /** @type {Array<{ name: string, expected: string, mutate: (input: ReturnType<typeof passingInput>) => void }>} */
  const cases = [
    {
      name: 'case error',
      expected: 'case reported error',
      mutate: (input) => {
        input.errorMessage = 'setup failed';
      },
    },
    {
      name: 'denied launch not refused',
      expected: 'denied: expected E_GUEST_QUARANTINED',
      mutate: (input) => {
        input.denied.errorCode = null;
        input.denied.errorMessage = 'launch was not refused';
      },
    },
    {
      name: 'denied wrong stage',
      expected: 'denied: expected stage policy',
      mutate: (input) => {
        input.denied.errorStage = 'lockfile';
      },
    },
    {
      name: 'denied missing decision id',
      expected: 'denied: denial did not include a dec-* decision id',
      mutate: (input) => {
        input.denied.errorMessage = 'E_GUEST_QUARANTINED policy: refused';
      },
    },
    {
      name: 'denied scope without plugin id',
      expected: 'denied: denial scope did not name the quarantined plugin',
      mutate: (input) => {
        input.denied.errorMessage =
          'E_GUEST_QUARANTINED policy: refused (decision dec-0000000000000001)';
      },
    },
    {
      name: 'denied trace exists',
      expected: 'denied: trace exists',
      mutate: (input) => {
        input.denied.traceExists = true;
      },
    },
    {
      name: 'denied run root exists',
      expected: 'denied: refused launch created a run root',
      mutate: (input) => {
        input.denied.runRootExists = true;
      },
    },
    {
      name: 'reapproval reused approvalId',
      expected: 're-approval did not use a distinct approvalId',
      mutate: (input) => {
        input.reapprovedApprovalId = input.originalApprovalId;
      },
    },
    {
      name: 'reapproval reused policy digest',
      expected: 're-approval did not change the bound policy digest',
      mutate: (input) => {
        input.reapprovedPolicyDigest = input.originalPolicyDigest;
      },
    },
    {
      name: 'reapproved launch not refused',
      expected: 'reapproved: expected E_GUEST_QUARANTINED',
      mutate: (input) => {
        input.reapproved.errorCode = 'E_SCHEMA_INVALID';
      },
    },
    {
      name: 'malformed store wrong code',
      expected: 'malformed: expected E_SCHEMA_INVALID',
      mutate: (input) => {
        input.malformed.errorCode = 'E_GUEST_QUARANTINED';
      },
    },
    {
      name: 'malformed store wrong stage',
      expected: 'malformed: expected stage lockfile',
      mutate: (input) => {
        input.malformed.errorStage = 'policy';
      },
    },
    {
      name: 'malformed refusal created trace',
      expected: 'malformed: trace exists',
      mutate: (input) => {
        input.malformed.traceExists = true;
      },
    },
  ];
  for (const testCase of cases) {
    const input = passingInput();
    testCase.mutate(input);
    const result = evaluateQuarantineEvidence(input);
    assert.equal(result.status, 'fail', testCase.name);
    assert.ok(
      result.failures.some((failure) => failure.includes(testCase.expected)),
      `${testCase.name}: expected failure containing ${JSON.stringify(testCase.expected)}, got ${JSON.stringify(result.failures)}`,
    );
  }
});

test('quarantine evidence rejects released launch lifecycle, provenance, and exit failures', () => {
  /** @type {Array<{ name: string, expected: string, mutate: (input: ReturnType<typeof passingInput>) => void }>} */
  const cases = [
    {
      name: 'released error message',
      expected: 'released launch reported error',
      mutate: (input) => {
        input.released.errorMessage = 'get_state failed';
      },
    },
    {
      name: 'released missing host_spawn',
      expected: 'expected exactly 1 membrane-pi host_spawn',
      mutate: (input) => {
        input.released.records.splice(0, 1);
      },
    },
    {
      name: 'released wrong adapter digest',
      expected: 'released adapter trace records do not carry the expected adapter digest',
      mutate: (input) => {
        input.released.records[1].artifactDigest = 'f'.repeat(64);
      },
    },
    {
      name: 'released wrong run id',
      expected: 'unexpected run',
      mutate: (input) => {
        input.released.records[2].runId = 'v1:abcdef12-1234-4123-8123-123456789abc';
      },
    },
    {
      name: 'released missing dispose',
      expected: 'expected at least 1 adapter_dispose',
      mutate: (input) => {
        input.released.records.splice(3, 1);
      },
    },
    {
      name: 'released lifecycle out of order',
      expected: 'expected released trace lifecycle',
      mutate: (input) => {
        const ready = input.released.records[2];
        input.released.records[2] = input.released.records[1];
        input.released.records[1] = ready;
      },
    },
    {
      name: 'released forced termination',
      expected: 'did not exit gracefully',
      mutate: (input) => {
        input.released.hostForcedTermination = true;
      },
    },
    {
      name: 'released host signal',
      expected: 'did not exit gracefully',
      mutate: (input) => {
        input.released.hostSignalCode = 'SIGKILL';
      },
    },
  ];
  for (const testCase of cases) {
    const input = passingInput();
    testCase.mutate(input);
    const result = evaluateQuarantineEvidence(input);
    assert.equal(result.status, 'fail', testCase.name);
    assert.ok(
      result.failures.some((failure) => failure.includes(testCase.expected)),
      `${testCase.name}: expected failure containing ${JSON.stringify(testCase.expected)}, got ${JSON.stringify(result.failures)}`,
    );
  }
});

test('quarantine evidence fails closed on missing or malformed provenance expectations', () => {
  /** @type {Array<{ name: string, expected: string, mutate: (input: ReturnType<typeof passingInput>) => void }>} */
  const cases = [
    {
      name: 'missing expectedPluginId',
      expected: 'denied: expected pluginId is missing',
      mutate: (input) => {
        input.expectedPluginId = null;
      },
    },
    {
      name: 'empty expectedPluginId',
      expected: 'reapproved: expected pluginId is missing',
      mutate: (input) => {
        input.expectedPluginId = '';
      },
    },
    {
      name: 'missing expectedAdapterDigest',
      expected: 'expected adapter digest is missing or malformed',
      mutate: (input) => {
        input.expectedAdapterDigest = null;
      },
    },
    {
      name: 'malformed expectedAdapterDigest',
      expected: 'expected adapter digest is missing or malformed',
      mutate: (input) => {
        input.expectedAdapterDigest = 'not-a-sha256-digest';
      },
    },
  ];
  for (const testCase of cases) {
    const input = passingInput();
    testCase.mutate(input);
    const result = evaluateQuarantineEvidence(input);
    assert.equal(result.status, 'fail', testCase.name);
    assert.ok(
      result.failures.some((failure) => failure.includes(testCase.expected)),
      `${testCase.name}: expected failure containing ${JSON.stringify(testCase.expected)}, got ${JSON.stringify(result.failures)}`,
    );
  }
});
