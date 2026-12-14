import assert from 'node:assert/strict';
import { Buffer } from 'node:buffer';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

import { runMountPreflight } from '../../src/membrane/audit/mount-preflight.mjs';
import {
  computePolicyDigest,
  createPolicyPack,
  loadPolicyPack,
  verifyAdapterDigest,
} from '../../src/membrane/host/policy-pack.mjs';
import {
  computeCapabilitiesDigest,
  computeManifestDigest,
} from '../../src/membrane/manifest/manifest-schema.mjs';
import { SchemaError } from '../../src/membrane/schema-error.mjs';

const FIXTURE_ROOT = fileURLToPath(
  new URL('../../fixtures/host-adapter/policy-pack/', import.meta.url),
);
const MANIFEST_PATH = join(FIXTURE_ROOT, 'membrane.manifest.json');
const LOCK_PATH = join(FIXTURE_ROOT, 'membrane.lock');
const ENTRY_PATH = join(FIXTURE_ROOT, 'guest.mjs');

/**
 * @param {string} manifestText
 * @param {string} lockfileText
 * @param {Uint8Array} entryBytes
 * @returns {string}
 */
function expectedDigest(manifestText, lockfileText, entryBytes) {
  const preflight = runMountPreflight({ manifestText, lockfileText, entryBytes });
  return computePolicyDigest({
    pluginId: /** @type {string} */ (preflight.manifest.pluginId),
    version: /** @type {string} */ (preflight.manifest.version),
    tier: preflight.tier,
    entrySha256: preflight.entrySha256,
    manifestSha256: preflight.manifestSha256,
    capabilitiesSha256: preflight.capabilitiesSha256,
    approvalId: /** @type {string} */ (preflight.lockEntry.approvalId),
  });
}

test('the host-adapter fixture policy pack loads and binds its digest', () => {
  const manifestText = readFileSync(MANIFEST_PATH, 'utf8');
  const lockfileText = readFileSync(LOCK_PATH, 'utf8');
  const entryBytes = new Uint8Array(readFileSync(ENTRY_PATH));
  const digest = expectedDigest(manifestText, lockfileText, entryBytes);
  assert.equal(
    readFileSync(join(FIXTURE_ROOT, 'policy.sha256'), 'utf8').trim(),
    digest,
    'the committed policy digest must match the fixture bytes',
  );
  const pack = loadPolicyPack({
    manifestPath: MANIFEST_PATH,
    lockPath: LOCK_PATH,
    entryPath: ENTRY_PATH,
    expectedPolicyDigest: digest,
  });
  assert.equal(pack.pluginId, 'host-adapter-fixture');
  assert.equal(pack.version, '0.1.0');
  assert.equal(pack.tier, 1);
  assert.equal(pack.policyDigest, digest);
  assert.deepEqual(pack.capabilities.tools, {
    register: ['kernel_echo'],
    allowOverrideBuiltins: false,
  });
  assert.equal(Object.isFrozen(pack), true);
});

test('a mismatched policy digest is refused before any host effect', () => {
  const manifestText = readFileSync(MANIFEST_PATH, 'utf8');
  const lockfileText = readFileSync(LOCK_PATH, 'utf8');
  const entryBytes = new Uint8Array(readFileSync(ENTRY_PATH));
  assert.throws(
    () =>
      createPolicyPack({
        manifestText,
        lockfileText,
        entryBytes,
        expectedPolicyDigest: 'a'.repeat(64),
      }),
    (error) => {
      assert.ok(error instanceof SchemaError);
      assert.equal(error.stage, 'policy');
      assert.match(/** @type {string} */ (error.expected), /policy digest/);
      return true;
    },
  );
});

test('policy-pack ingestion refuses tier 2 and missing wrapper paths', () => {
  const manifest = JSON.parse(readFileSync(MANIFEST_PATH, 'utf8'));
  const entryBytes = new Uint8Array(readFileSync(ENTRY_PATH));
  const tierTwoManifest = {
    ...manifest,
    tier: 2,
    entrySha256: createHash('sha256').update(entryBytes).digest('hex'),
  };
  const tierTwoManifestText = JSON.stringify(tierTwoManifest);
  const tierTwoLock = JSON.stringify({
    lockVersion: 1,
    entries: [
      {
        pluginId: tierTwoManifest.pluginId,
        version: tierTwoManifest.version,
        tier: 2,
        entrySha256: tierTwoManifest.entrySha256,
        manifestSha256: computeManifestDigest(tierTwoManifest),
        capabilitiesSha256: computeCapabilitiesDigest(tierTwoManifest.capabilities),
        hostContracts: tierTwoManifest.hostContracts,
        approvalId: 'host-adapter-fixture-tier2',
      },
    ],
  });
  const digest = expectedDigest(tierTwoManifestText, tierTwoLock, entryBytes);
  assert.throws(
    () =>
      createPolicyPack({
        manifestText: tierTwoManifestText,
        lockfileText: tierTwoLock,
        entryBytes,
        expectedPolicyDigest: digest,
      }),
    (error) => {
      assert.ok(error instanceof SchemaError);
      assert.equal(error.stage, 'policy');
      assert.match(/** @type {string} */ (error.expected), /tier 2 is refused/);
      return true;
    },
  );

  assert.throws(
    () =>
      loadPolicyPack({
        manifestPath: 'membrane.manifest.json',
        lockPath: LOCK_PATH,
        entryPath: ENTRY_PATH,
        expectedPolicyDigest: 'a'.repeat(64),
      }),
    /absolute wrapper-owned path/,
  );
  assert.throws(
    () =>
      loadPolicyPack({
        manifestPath: join(FIXTURE_ROOT, 'missing.manifest.json'),
        lockPath: LOCK_PATH,
        entryPath: ENTRY_PATH,
        expectedPolicyDigest: 'a'.repeat(64),
      }),
    /must all be readable/,
  );
});

test('adapter digest verification compares exact adapter bytes', () => {
  const adapterBytes = new Uint8Array(Buffer.from('export default function adapter() {}\n'));
  const digest = createHash('sha256').update(adapterBytes).digest('hex');
  assert.equal(verifyAdapterDigest({ adapterBytes, expectedAdapterDigest: digest }), digest);
  assert.throws(
    () => verifyAdapterDigest({ adapterBytes, expectedAdapterDigest: 'b'.repeat(64) }),
    /must equal the wrapper-owned adapter digest/,
  );
});
