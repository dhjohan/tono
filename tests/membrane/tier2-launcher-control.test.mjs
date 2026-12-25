import assert from 'node:assert/strict';
import test from 'node:test';

import { parseTier2LauncherControl } from '../../src/membrane/tier2/windows-appcontainer.mjs';
import { readTier2Environment } from '../../src/membrane/tier2/launch-root.mjs';

const VALID_CONTROL = Object.freeze({
  disposition: 'natural',
  exitCode: 0,
  peakJobMemoryBytes: 1024,
  peakProcessMemoryBytes: 512,
  totalUserTime100ns: 100,
  totalKernelTime100ns: 100,
  totalProcesses: 2,
  totalTerminatedProcesses: 0,
  profileDeleted: true,
});

/** @param {Record<string, unknown>} overrides */
function controlText(overrides) {
  return JSON.stringify({ ...VALID_CONTROL, ...overrides });
}

test('a complete launcher control record parses', () => {
  const parsed = parseTier2LauncherControl(controlText({}));
  assert.equal(parsed.disposition, 'natural');
  assert.equal(parsed.exitCode, 0);
  assert.equal(parsed.profileDeleted, true);
});

test('the launcher control schema is closed: unexpected keys are rejected', () => {
  assert.throws(() => parseTier2LauncherControl(controlText({ extra: 1 })), /unexpected field/);
});

test('the launcher control schema requires every key', () => {
  for (const key of Object.keys(VALID_CONTROL)) {
    /** @type {Record<string, unknown>} */
    const record = { ...VALID_CONTROL };
    delete record[key];
    assert.throws(
      () => parseTier2LauncherControl(JSON.stringify(record)),
      /missing field/,
      `missing ${key} must fail`,
    );
  }
});

test('the launcher control rejects bad types and unknown dispositions', () => {
  assert.throws(() => parseTier2LauncherControl(controlText({ exitCode: -1 })));
  assert.throws(() => parseTier2LauncherControl(controlText({ exitCode: 1.5 })));
  assert.throws(() => parseTier2LauncherControl(controlText({ disposition: 'other' })));
  assert.throws(() => parseTier2LauncherControl(controlText({ profileDeleted: 'yes' })));
});

test('readTier2Environment accepts a minimal allowlisted environment', () => {
  assert.deepEqual(readTier2Environment(undefined), {});
  assert.deepEqual(readTier2Environment({ TIER2_SCENARIO: 'probe' }), {
    TIER2_SCENARIO: 'probe',
  });
});

test('readTier2Environment rejects denied and malformed entries', () => {
  for (const env of [
    { TIER2_API_KEY: 'x' },
    { TIER2_SECRET_STORE: 'x' },
    { TIER2_PATH_OK: 'x' },
    { TIER2_HOME: 'x' },
    { TIER2_USER: 'x' },
    { TIER2_token: 'x' },
    { TIER2_OK: 'has\nnewline' },
    { TIER2_OK: 'has\rcarriage' },
    { TIER2_OK: 'has\u0000null' },
    { TIER2_OK: 'has\u007fdel' },
    { TIER2_OK: 'has\u0095c1' },
  ]) {
    assert.throws(() => readTier2Environment(env), /Tier 2/);
  }
  assert.throws(() =>
    readTier2Environment(
      Object.fromEntries(Array.from({ length: 9 }, (_, index) => ['TIER2_' + 'K' + index, 'v'])),
    ),
  );
});
