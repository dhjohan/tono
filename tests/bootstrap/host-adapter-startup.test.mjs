import assert from 'node:assert/strict';
import test from 'node:test';

import { HOST_ADAPTER_IDENTITY } from '../../src/membrane/host/adapter.mjs';
import { evaluateHostAdapterStartup } from '../../scripts/bootstrap/host-adapter-run.mjs';

/**
 * @param {string} eventType
 * @param {string} identity
 * @returns {Record<string, unknown>}
 */
function record(eventType, identity) {
  return {
    runId: 'v1:00000000-0000-4000-8000-000000000000',
    host: 'pi',
    launchMode: 'managed',
    eventType,
    identity,
    sourcePath: '<test>',
    pid: 1,
    ppid: 1,
    perProcessSequence: 1,
    wallTimestamp: new Date(0).toISOString(),
    monotonicTimestamp: 0,
    artifactDigest: null,
  };
}

const BASE = [
  record('host_spawn', '<wrapper>'),
  record('adapter_import', HOST_ADAPTER_IDENTITY),
  record('membrane_ready', HOST_ADAPTER_IDENTITY),
  record('adapter_dispose', HOST_ADAPTER_IDENTITY),
];

test('startup evidence passes only with import, readiness, and shutdown disposal', () => {
  const evaluation = evaluateHostAdapterStartup({
    records: /** @type {never} */ (BASE),
    errorMessage: null,
  });
  assert.equal(evaluation.status, 'pass');
  assert.deepEqual(evaluation.counts, {
    hostSpawn: 1,
    adapterImport: 1,
    ready: 1,
    dispose: 1,
    canary: 0,
    pluginMount: 0,
  });
});

test('startup evidence fails on missing readiness, missing disposal, or a canary', () => {
  for (const records of [
    BASE.filter((entry) => entry.eventType !== 'membrane_ready'),
    BASE.filter((entry) => entry.eventType !== 'adapter_dispose'),
    [...BASE, record('canary_import', 'fixtures/bootstrap/canary-pi.mjs')],
  ]) {
    const evaluation = evaluateHostAdapterStartup({
      records: /** @type {never} */ (records),
      errorMessage: null,
    });
    assert.equal(evaluation.status, 'fail');
    assert.ok(evaluation.failures.length > 0);
  }
  const errored = evaluateHostAdapterStartup({
    records: /** @type {never} */ (BASE),
    errorMessage: 'host failed',
  });
  assert.equal(errored.status, 'fail');
});
