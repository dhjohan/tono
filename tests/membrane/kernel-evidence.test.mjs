import assert from 'node:assert/strict';
import test from 'node:test';

import {
  createKernelEvidenceReport,
  createKernelParityReport,
  createKernelTrace,
} from '../../src/membrane/kernel/evidence.mjs';
import { SchemaError } from '../../src/membrane/schema-error.mjs';

const digest = 'a'.repeat(64);

/**
 * @returns {import('../../src/membrane/kernel/evidence.mjs').KernelTraceInput}
 */
function traceInput() {
  return {
    sequence: 1,
    event: 'capability_granted',
    backend: 'quickjs',
    instanceId: 'instance-fixture',
    pluginId: 'kernel-fixture',
    instanceEpoch: 1,
    decisionId: 'dec-0000000000000001',
    code: null,
    stage: 'policy',
    trapClass: null,
  };
}

/**
 * @returns {import('../../src/membrane/kernel/evidence.mjs').KernelEvidenceInput}
 */
function evidenceInput() {
  return {
    generatedAtUtc: '2026-12-13T00:00:00.000Z',
    backend: 'quickjs',
    backendVersion: '0.32.0',
    runtimeArtifactDigest: digest,
    artifactDigest: digest,
    instanceEpochLabel: 'kernel-fixture#1',
    caseId: 'MI-CPU-001',
    variant: 'quickjs-fuel',
    nodeVersion: '22.19.0',
    rustVersion: null,
    os: 'linux',
    architecture: 'x64',
    status: 'pass',
    expectedResult: 'guest traps and backend exits',
    actualResult: 'trap fuel; exit observed',
    trapClass: 'fuel',
    disposed: true,
    exitObserved: true,
    retainedResources: 0,
    capabilityDecisionIds: ['dec-0000000000000001'],
    notRunReason: null,
  };
}

test('kernel trace records are closed, frozen, and reject unknown event or trap classes', () => {
  const record = createKernelTrace(traceInput());
  assert.equal(Object.isFrozen(record), true);
  assert.equal(record.event, 'capability_granted');
  assert.equal(record.decisionId, 'dec-0000000000000001');

  assert.throws(
    () => createKernelTrace({ ...traceInput(), event: 'raw_payload' }),
    (error) => error instanceof SchemaError && error.stage === 'kernel',
  );
  assert.throws(
    () => createKernelTrace({ ...traceInput(), trapClass: 'native-escape' }),
    (error) => error instanceof SchemaError && error.stage === 'kernel',
  );
});

test('kernel evidence reports require target identity, status, and honest not-run data', () => {
  const report = createKernelEvidenceReport(evidenceInput());
  assert.equal(Object.isFrozen(report), true);
  assert.equal(report.surface, 'kernel-harness');
  assert.equal(report.backend, 'quickjs');
  assert.equal(report.caseId, 'MI-CPU-001');
  assert.equal(report.status, 'pass');
  assert.equal(report.notRunReason, null);

  assert.throws(
    () =>
      createKernelEvidenceReport({
        ...evidenceInput(),
        status: 'not-run',
        notRunReason: null,
      }),
    (error) => error instanceof SchemaError && error.stage === 'kernel',
  );
  assert.throws(
    () =>
      createKernelEvidenceReport({
        ...evidenceInput(),
        status: 'unsupported',
        notRunReason: 'no target evidence',
      }),
    (error) => error instanceof SchemaError && error.stage === 'kernel',
  );
  assert.throws(
    () =>
      createKernelEvidenceReport({
        ...evidenceInput(),
        capabilityDecisionIds: ['dec-0000000000000001', 'dec-0000000000000001'],
        retainedResources: -1,
      }),
    (error) => error instanceof SchemaError && error.stage === 'kernel',
  );
});

test('a not-run report preserves its reason and never becomes a pass', () => {
  const report = createKernelEvidenceReport({
    ...evidenceInput(),
    status: 'not-run',
    notRunReason: 'target matrix has not executed this backend',
    trapClass: null,
  });
  assert.equal(report.status, 'not-run');
  assert.equal(report.notRunReason, 'target matrix has not executed this backend');
});

test('kernel parity reports require distinct backends, digests, and honest status', () => {
  const input = {
    generatedAtUtc: '2026-12-13T00:00:00.000Z',
    pairId: 'benign',
    leftBackend: /** @type {const} */ ('quickjs'),
    rightBackend: /** @type {const} */ ('wasmtime'),
    leftRuntimeArtifactDigest: digest,
    rightRuntimeArtifactDigest: 'b'.repeat(64),
    guestArtifactDigest: digest,
    status: /** @type {const} */ ('pass'),
    expectedResult: 'normalized decisions and effects match',
    actualResult: 'normalized decisions and effects match',
    trapClass: null,
    decisionCount: 2,
    disposed: true,
    exitObserved: true,
    retainedResources: 0,
    nodeVersion: '22.19.0',
    rustVersion: '1.100.1',
    os: 'linux',
    architecture: 'x64',
    notRunReason: null,
  };
  const report = createKernelParityReport(input);
  assert.equal(report.surface, 'kernel-parity');
  assert.equal(report.pairId, 'benign');
  assert.equal(Object.isFrozen(report), true);

  assert.throws(
    () => createKernelParityReport({ ...input, rightBackend: 'quickjs' }),
    (error) => error instanceof SchemaError && error.stage === 'kernel',
  );
  assert.throws(
    () =>
      createKernelParityReport({
        ...input,
        status: 'not-run',
        notRunReason: null,
      }),
    (error) => error instanceof SchemaError && error.stage === 'kernel',
  );
});
