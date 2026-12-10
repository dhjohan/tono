import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

import { runMountPreflight } from '../../src/membrane/audit/mount-preflight.mjs';
import { SchemaError } from '../../src/membrane/schema-error.mjs';

const PAIR_DIR = new URL('../../fixtures/membrane/audit/benign-tier0/', import.meta.url);

/**
 * @param {string} name
 * @returns {string}
 */
function readFixture(name) {
  return readFileSync(fileURLToPath(new URL(name, PAIR_DIR)), 'utf8');
}

/**
 * @param {string} name
 * @returns {Uint8Array}
 */
function readFixtureBytes(name) {
  return new Uint8Array(readFileSync(fileURLToPath(new URL(name, PAIR_DIR))));
}

function healthyInput() {
  return {
    manifestText: readFixture('membrane.manifest.json'),
    lockfileText: readFixture('membrane.lock'),
    entryBytes: readFixtureBytes('dist/bundle.mjs'),
  };
}

test('the healthy fixture pair passes the full pre-flight chain', () => {
  const result = runMountPreflight(healthyInput());

  assert.equal(result.status, 'pass');
  assert.equal(result.tier, 0);
  assert.deepEqual([...result.findingIds], []);
  assert.match(result.manifestSha256, /^[0-9a-f]{64}$/);
  assert.match(result.capabilitiesSha256, /^[0-9a-f]{64}$/);
  assert.equal(result.manifest.entrySha256, result.entrySha256);
});

test('a manifest without a matching lock entry fails with E_INTEGRITY_MISMATCH', () => {
  const manifestText = readFixture('membrane.manifest.json').replace('"0.1.0"', '"0.2.0"');

  assert.throws(
    () => runMountPreflight({ ...healthyInput(), manifestText }),
    (error) => {
      assert.ok(error instanceof SchemaError, `expected a SchemaError, got ${String(error)}`);
      assert.equal(error.code, 'E_INTEGRITY_MISMATCH');
      assert.equal(error.stage, 'lockfile');
      return true;
    },
  );
});

test('MI-CLASSIFY-003: a lock entry with a changed tier fails matching before the audit runs', () => {
  const lockText = readFixture('membrane.lock').replace(
    /"tier": 0,\n {6}"entrySha256": "([0-9a-f]{64})"/,
    '"tier": 2,\n      "entrySha256": "$1"',
  );
  assert.notEqual(lockText, readFixture('membrane.lock'), 'the lock fixture must be modified');

  assert.throws(
    () => runMountPreflight({ ...healthyInput(), lockfileText: lockText }),
    (error) => {
      assert.ok(error instanceof SchemaError, `expected a SchemaError, got ${String(error)}`);
      assert.equal(error.code, 'E_INTEGRITY_MISMATCH');
      assert.equal(error.stage, 'lockfile');
      return true;
    },
  );
});

test('a lock entry with a tampered manifest digest fails matching', () => {
  const lockText = readFixture('membrane.lock').replace(
    /"manifestSha256": "[0-9a-f]{64}"/,
    `"manifestSha256": "${'0'.repeat(64)}"`,
  );

  assert.throws(
    () => runMountPreflight({ ...healthyInput(), lockfileText: lockText }),
    (error) => {
      assert.ok(error instanceof SchemaError, `expected a SchemaError, got ${String(error)}`);
      assert.equal(error.code, 'E_INTEGRITY_MISMATCH');
      assert.equal(error.stage, 'lockfile');
      return true;
    },
  );
});

test('tampered entry bytes fail at the audit integrity stage, not at lock matching', () => {
  const healthy = healthyInput();
  const tampered = new Uint8Array(healthy.entryBytes.length + 1);
  tampered.set(healthy.entryBytes);
  tampered[healthy.entryBytes.length] = 0x20;

  assert.throws(
    () => runMountPreflight({ ...healthy, entryBytes: tampered }),
    (error) => {
      assert.ok(error instanceof SchemaError, `expected a SchemaError, got ${String(error)}`);
      assert.equal(error.code, 'E_INTEGRITY_MISMATCH');
      assert.equal(error.stage, 'static-audit');
      return true;
    },
  );
});
