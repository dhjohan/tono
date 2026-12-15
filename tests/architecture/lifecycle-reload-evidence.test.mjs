import assert from 'node:assert/strict';
import test from 'node:test';

import {
  evaluateLifecycleEvidence,
  LIFECYCLE_ADAPTER_IDENTITY,
  LIFECYCLE_CANARY_IDENTITY,
  LIFECYCLE_RELOAD_CASE_ID,
} from '../../scripts/bootstrap/lifecycle-run.mjs';

/** @typedef {import('../../src/bootstrap/trace.mjs').TraceRecord} TraceRecord */
/** @typedef {import('../../src/bootstrap/trace.mjs').TraceEventType} TraceEventType */

const RUN_ID = 'v1:00000000-0000-4000-8000-000000000000';
const BASE_TIME = Date.UTC(2026, 11, 10, 0, 0, 0);

const ALL_CASE_IDS = [
  'PI-LIFECYCLE-NEW',
  'PI-LIFECYCLE-RESUME',
  'PI-LIFECYCLE-IMPORT',
  'PI-LIFECYCLE-FORK',
  LIFECYCLE_RELOAD_CASE_ID,
];

let sequence = 0;

/**
 * Build a lightweight fake trace record with strictly increasing timestamps.
 *
 * @param {TraceEventType} eventType
 * @param {string} [identity]
 * @returns {TraceRecord}
 */
function makeRecord(eventType, identity = 'test-identity') {
  sequence += 1;
  return {
    runId: RUN_ID,
    host: 'pi',
    launchMode: 'managed',
    eventType,
    identity,
    sourcePath: '<fake>',
    pid: 4000 + sequence,
    ppid: 1,
    perProcessSequence: sequence,
    wallTimestamp: new Date(BASE_TIME + sequence * 1000).toISOString(),
    monotonicTimestamp: sequence * 100,
    artifactDigest: null,
  };
}

/**
 * Minimal startup records: one host spawn plus adapter import and readiness.
 *
 * @returns {TraceRecord[]}
 */
function startupRecords() {
  return [
    makeRecord('host_spawn', 'membrane-pi'),
    makeRecord('adapter_import', LIFECYCLE_ADAPTER_IDENTITY),
    makeRecord('membrane_ready', LIFECYCLE_ADAPTER_IDENTITY),
  ];
}

test('importing lifecycle-run.mjs does not run main or spawn hosts', () => {
  assert.equal(process.exitCode, undefined);
});

test('non-reload case passes with a minimal initial/final record set', () => {
  const initial = startupRecords();
  const result = evaluateLifecycleEvidence({
    case: 'PI-LIFECYCLE-NEW',
    initialTraceRecords: initial,
    finalTraceRecords: [...initial],
    errorMessage: null,
  });

  assert.equal(result.status, 'pass');
  assert.equal(result.postReloadAdapterDisposeCount, 0);
  assert.equal(result.postReloadAdapterReadyCount, 0);
  assert.equal(result.canaryEventCount, 0);
  assert.equal(result.pluginMountCount, 0);
  assert.equal(typeof result.failureReason, 'string');
  assert.ok(result.failureReason.length > 0);
});

test('reload case passes when a post-reload adapter dispose and readiness follow the initial records', () => {
  const initial = startupRecords();
  const final = [
    ...initial,
    makeRecord('adapter_dispose', LIFECYCLE_ADAPTER_IDENTITY),
    makeRecord('membrane_ready', LIFECYCLE_ADAPTER_IDENTITY),
  ];
  const result = evaluateLifecycleEvidence({
    case: LIFECYCLE_RELOAD_CASE_ID,
    initialTraceRecords: initial,
    finalTraceRecords: final,
    errorMessage: null,
  });

  assert.equal(result.status, 'pass');
  assert.equal(result.postReloadAdapterDisposeCount, 1);
  assert.equal(result.postReloadAdapterReadyCount, 1);
  assert.equal(result.canaryEventCount, 0);
  assert.equal(result.pluginMountCount, 0);
});

test('reload case fails when only initial startup records exist', () => {
  const initial = startupRecords();
  const result = evaluateLifecycleEvidence({
    case: LIFECYCLE_RELOAD_CASE_ID,
    initialTraceRecords: initial,
    finalTraceRecords: [...initial],
    errorMessage: null,
  });

  assert.equal(result.status, 'fail');
  assert.equal(result.postReloadAdapterDisposeCount, 0);
  assert.equal(result.postReloadAdapterReadyCount, 0);
  assert.equal(typeof result.failureReason, 'string');
  assert.ok(result.failureReason.length > 0);
});

test('reload case fails when a post-reload adapter dispose exists but no post-reload readiness exists', () => {
  const initial = startupRecords();
  const final = [...initial, makeRecord('adapter_dispose', LIFECYCLE_ADAPTER_IDENTITY)];
  const result = evaluateLifecycleEvidence({
    case: LIFECYCLE_RELOAD_CASE_ID,
    initialTraceRecords: initial,
    finalTraceRecords: final,
    errorMessage: null,
  });

  assert.equal(result.status, 'fail');
  assert.equal(result.postReloadAdapterDisposeCount, 1);
  assert.equal(result.postReloadAdapterReadyCount, 0);
  assert.ok(result.failureReason.length > 0);
});

test('reload case fails when a post-reload readiness exists but no post-reload adapter dispose exists', () => {
  const initial = startupRecords();
  const final = [...initial, makeRecord('membrane_ready', LIFECYCLE_ADAPTER_IDENTITY)];
  const result = evaluateLifecycleEvidence({
    case: LIFECYCLE_RELOAD_CASE_ID,
    initialTraceRecords: initial,
    finalTraceRecords: final,
    errorMessage: null,
  });

  assert.equal(result.status, 'fail');
  assert.equal(result.postReloadAdapterDisposeCount, 0);
  assert.equal(result.postReloadAdapterReadyCount, 1);
  assert.ok(result.failureReason.length > 0);
});

test('every case fails when any canary event exists', () => {
  for (const caseId of ALL_CASE_IDS) {
    for (const eventType of /** @type {const} */ (['canary_import', 'canary_factory'])) {
      const initial = startupRecords();
      const final = [...initial, makeRecord(eventType, LIFECYCLE_CANARY_IDENTITY)];
      const result = evaluateLifecycleEvidence({
        case: caseId,
        initialTraceRecords: initial,
        finalTraceRecords: final,
        errorMessage: null,
      });

      assert.equal(result.status, 'fail', `${caseId} with ${eventType}`);
      assert.equal(result.canaryEventCount, 1, `${caseId} with ${eventType}`);
      assert.ok(result.failureReason.length > 0, `${caseId} with ${eventType}`);
    }
  }
});

test('every case fails when any plugin mount exists', () => {
  for (const caseId of ALL_CASE_IDS) {
    const initial = startupRecords();
    const final = [...initial, makeRecord('plugin_mount')];
    const result = evaluateLifecycleEvidence({
      case: caseId,
      initialTraceRecords: initial,
      finalTraceRecords: final,
      errorMessage: null,
    });

    assert.equal(result.status, 'fail', caseId);
    assert.equal(result.pluginMountCount, 1, caseId);
    assert.ok(result.failureReason.length > 0, caseId);
  }
});

test('every case fails when errorMessage is non-null', () => {
  for (const caseId of ALL_CASE_IDS) {
    const initial = startupRecords();
    const final =
      caseId === LIFECYCLE_RELOAD_CASE_ID
        ? [
            ...initial,
            makeRecord('adapter_import', LIFECYCLE_ADAPTER_IDENTITY),
            makeRecord('membrane_ready', LIFECYCLE_ADAPTER_IDENTITY),
          ]
        : [...initial];
    const result = evaluateLifecycleEvidence({
      case: caseId,
      initialTraceRecords: initial,
      finalTraceRecords: final,
      errorMessage: 'candidate action failed',
    });

    assert.equal(result.status, 'fail', caseId);
    assert.ok(result.failureReason.includes('candidate action failed'), caseId);
  }
});

test('failure reasons are non-empty strings for passing and failing results', () => {
  const initial = startupRecords();
  const passing = evaluateLifecycleEvidence({
    case: 'PI-LIFECYCLE-NEW',
    initialTraceRecords: initial,
    finalTraceRecords: [...initial],
    errorMessage: null,
  });
  const failing = evaluateLifecycleEvidence({
    case: LIFECYCLE_RELOAD_CASE_ID,
    initialTraceRecords: initial,
    finalTraceRecords: [...initial],
    errorMessage: null,
  });

  for (const result of [passing, failing]) {
    assert.equal(typeof result.failureReason, 'string');
    assert.ok(result.failureReason.length > 0);
  }
  assert.equal(passing.status, 'pass');
  assert.equal(failing.status, 'fail');
});

test('lifecycle evidence binds run, adapter digest, and graceful exit when supplied', () => {
  const digest = 'a'.repeat(64);
  const initial = startupRecords().map((record) =>
    record.identity === LIFECYCLE_ADAPTER_IDENTITY ? { ...record, artifactDigest: digest } : record,
  );
  const passing = evaluateLifecycleEvidence({
    case: 'PI-LIFECYCLE-NEW',
    initialTraceRecords: initial,
    finalTraceRecords: [...initial],
    errorMessage: null,
    expectedRunId: RUN_ID,
    expectedAdapterDigest: digest,
    hostExitCode: 0,
    hostSignalCode: null,
    hostForcedTermination: false,
  });
  assert.equal(passing.status, 'pass');

  const wrongRun = initial.map((record, index) =>
    index === 0 ? { ...record, runId: 'v1:11111111-1111-4111-8111-111111111111' } : record,
  );
  assert.equal(
    evaluateLifecycleEvidence({
      case: 'PI-LIFECYCLE-NEW',
      initialTraceRecords: initial,
      finalTraceRecords: wrongRun,
      errorMessage: null,
      expectedRunId: RUN_ID,
      expectedAdapterDigest: digest,
      hostExitCode: 0,
      hostSignalCode: null,
    }).status,
    'fail',
  );
  assert.equal(
    evaluateLifecycleEvidence({
      case: 'PI-LIFECYCLE-NEW',
      initialTraceRecords: initial,
      finalTraceRecords: [...initial],
      errorMessage: null,
      expectedRunId: RUN_ID,
      expectedAdapterDigest: 'b'.repeat(64),
      hostExitCode: 0,
      hostSignalCode: null,
    }).status,
    'fail',
  );
  assert.equal(
    evaluateLifecycleEvidence({
      case: 'PI-LIFECYCLE-NEW',
      initialTraceRecords: initial,
      finalTraceRecords: [...initial],
      errorMessage: null,
      expectedRunId: RUN_ID,
      expectedAdapterDigest: digest,
      hostExitCode: null,
      hostSignalCode: 'SIGKILL',
      hostForcedTermination: true,
    }).status,
    'fail',
  );
});
