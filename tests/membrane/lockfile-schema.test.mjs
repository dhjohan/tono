import assert from 'node:assert/strict';
import test from 'node:test';

import {
  computeCapabilitiesDigest,
  computeManifestDigest,
} from '../../src/membrane/manifest/manifest-schema.mjs';
import { SchemaError } from '../../src/membrane/schema-error.mjs';
import {
  LOCK_VERSION,
  validateLockEntry,
  validateLockfile,
  validateManifestAgainstLock,
} from '../../src/membrane/manifest/lockfile-schema.mjs';

const VALID_DIGEST = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';

/**
 * @param {Record<string, unknown>} value
 * @returns {Record<string, unknown>}
 */
function clone(value) {
  return /** @type {Record<string, unknown>} */ (JSON.parse(JSON.stringify(value)));
}

/**
 * @returns {Record<string, unknown>}
 */
function manifestFixture() {
  return {
    schema: 'membrane.v1',
    pluginId: 'working-activity',
    version: '1.4.0',
    tier: 1,
    entry: 'dist/bundle.mjs',
    entrySha256: VALID_DIGEST,
    hostContracts: { piExtensionApi: '^1.1.0' },
    capabilities: {
      tools: { register: ['activity_status'], allowOverrideBuiltins: false },
      ui: { slots: ['statusline'], maxFrameBytes: 16384, maxHz: 4 },
    },
  };
}

/**
 * A lock entry whose digests are computed from the current manifest fixture.
 *
 * @param {Record<string, unknown>} [overrides]
 * @returns {Record<string, unknown>}
 */
function lockEntry(overrides = {}) {
  const manifest = manifestFixture();
  const manifestCapabilities = /** @type {unknown} */ (manifest.capabilities);
  return {
    pluginId: manifest.pluginId,
    version: manifest.version,
    tier: manifest.tier,
    entrySha256: manifest.entrySha256,
    manifestSha256: computeManifestDigest(manifest),
    capabilitiesSha256: computeCapabilitiesDigest(manifestCapabilities),
    hostContracts: { piExtensionApi: '^1.1.0' },
    approvalId: 'appr-2026-12-09-0001',
    ...overrides,
  };
}

/**
 * @param {() => unknown} fn
 * @param {string} code
 * @param {string} stage
 */
function assertSchemaFail(fn, code, stage) {
  assert.throws(fn, (error) => {
    assert.ok(error instanceof SchemaError, `expected a SchemaError, got ${String(error)}`);
    assert.equal(error.code, code);
    assert.equal(error.stage, stage);
    return true;
  });
}

test('declares lock version 1', () => {
  assert.equal(LOCK_VERSION, 1);
});

test('accepts an empty lockfile', () => {
  const lockfile = validateLockfile({ lockVersion: 1, entries: [] });

  assert.equal(lockfile.lockVersion, 1);
  assert.equal(Object.isFrozen(lockfile), true);
});

test('validates a lock entry and freezes it', () => {
  const entry = validateLockEntry(lockEntry());

  assert.equal(entry.approvalId, 'appr-2026-12-09-0001');
  assert.equal(Object.isFrozen(entry), true);
  assert.equal(Object.isFrozen(entry.hostContracts), true);
});

test('accepts a manifest with a matching entry and freezes both', () => {
  const verified = validateManifestAgainstLock(manifestFixture(), lockEntry());

  assert.equal(verified.entry.pluginId, 'working-activity');
  assert.equal(Object.isFrozen(verified.manifest), true);
  assert.equal(Object.isFrozen(verified.entry), true);
});

test('accepts two entries for different versions of one plugin', () => {
  const lockfile = validateLockfile({
    lockVersion: 1,
    entries: [lockEntry(), lockEntry({ version: '1.5.0' })],
  });

  assert.equal(lockfile.entries.length, 2);
});

test('rejects duplicate lock entries', () => {
  assertSchemaFail(
    () => validateLockfile({ lockVersion: 1, entries: [lockEntry(), lockEntry()] }),
    'E_SCHEMA_INVALID',
    'lockfile',
  );
});

test('rejects an incorrect lockfile version', () => {
  for (const lockVersion of [2, '1', 1.5, null]) {
    assertSchemaFail(
      () => validateLockfile({ lockVersion, entries: [] }),
      'E_SCHEMA_INVALID',
      'lockfile',
    );
  }
});

test('rejects an unknown lockfile field', () => {
  assertSchemaFail(
    () => validateLockfile({ lockVersion: 1, entries: [], signed: true }),
    'E_SCHEMA_INVALID',
    'lockfile',
  );
});

test('rejects malformed entries', () => {
  const malformed = [
    { ...lockEntry(), signed: true },
    { ...lockEntry(), manifestSha256: 'A'.repeat(64) },
    { ...lockEntry(), capabilitiesSha256: 'abc' },
    { ...lockEntry(), entrySha256: VALID_DIGEST.slice(0, 63) },
    { ...lockEntry(), approvalId: '' },
    { ...lockEntry(), approvalId: 'x'.repeat(129) },
    { ...lockEntry(), approvalId: 'line\nbreak' },
    { ...lockEntry(), tier: 3 },
    { ...lockEntry(), version: '^1.4.0' },
    { ...lockEntry(), hostContracts: {} },
    { ...lockEntry(), hostContracts: { piExtensionApi: '^1' } },
  ];
  for (const value of malformed) {
    assertSchemaFail(() => validateLockEntry(value), 'E_SCHEMA_INVALID', 'lockfile');
  }
});

test('rejects a manifest without a matching entry', () => {
  assertSchemaFail(
    () => validateManifestAgainstLock({ ...manifestFixture(), version: '9.9.9' }, lockEntry()),
    'E_INTEGRITY_MISMATCH',
    'lockfile',
  );
});

test('rejects a plugin identity change', () => {
  assertSchemaFail(
    () =>
      validateManifestAgainstLock({ ...manifestFixture(), pluginId: 'other-plugin' }, lockEntry()),
    'E_INTEGRITY_MISMATCH',
    'lockfile',
  );
});

test('rejects a tier mismatch between manifest and lock entry', () => {
  assertSchemaFail(
    () => validateManifestAgainstLock(manifestFixture(), lockEntry({ tier: 2 })),
    'E_INTEGRITY_MISMATCH',
    'lockfile',
  );
});

test('rejects an entry-hash mismatch', () => {
  assertSchemaFail(
    () =>
      validateManifestAgainstLock(manifestFixture(), lockEntry({ entrySha256: 'f'.repeat(64) })),
    'E_INTEGRITY_MISMATCH',
    'lockfile',
  );
});

test('rejects a manifest digest mismatch after harmless manifest edits', () => {
  const edited = clone(manifestFixture());
  const capabilities = /** @type {Record<string, unknown>} */ (edited.capabilities);
  const ui = /** @type {Record<string, unknown>} */ (capabilities.ui);
  ui.maxFrameBytes = 32768;

  assertSchemaFail(
    () => validateManifestAgainstLock(edited, lockEntry()),
    'E_INTEGRITY_MISMATCH',
    'lockfile',
  );
});

test('rejects a capabilities digest mismatch', () => {
  assertSchemaFail(
    () =>
      validateManifestAgainstLock(
        manifestFixture(),
        lockEntry({ capabilitiesSha256: 'f'.repeat(64) }),
      ),
    'E_INTEGRITY_MISMATCH',
    'lockfile',
  );
});

test('rejects a capability added to the manifest after approval', () => {
  const expanded = clone(manifestFixture());
  const capabilities = /** @type {Record<string, unknown>} */ (expanded.capabilities);
  capabilities.net = { egress: ['api.example.com:443'] };

  assertSchemaFail(
    () => validateManifestAgainstLock(expanded, lockEntry()),
    'E_INTEGRITY_MISMATCH',
    'lockfile',
  );
});

test('rejects a widened host contract range', () => {
  assertSchemaFail(
    () =>
      validateManifestAgainstLock(
        manifestFixture(),
        lockEntry({ hostContracts: { piExtensionApi: '^1.0.0' } }),
      ),
    'E_INTEGRITY_MISMATCH',
    'lockfile',
  );
});

test('rejects a host contract set change', () => {
  assertSchemaFail(
    () =>
      validateManifestAgainstLock(
        manifestFixture(),
        lockEntry({ hostContracts: { piExtensionApi: '^1.1.0', dshStd: '^0.3.0' } }),
      ),
    'E_INTEGRITY_MISMATCH',
    'lockfile',
  );
});

test('rejects malformed manifest input before integrity checks run', () => {
  assertSchemaFail(
    () => validateManifestAgainstLock([1], lockEntry()),
    'E_SCHEMA_INVALID',
    'manifest',
  );
  assertSchemaFail(
    () => validateManifestAgainstLock(manifestFixture(), []),
    'E_SCHEMA_INVALID',
    'lockfile',
  );
});
