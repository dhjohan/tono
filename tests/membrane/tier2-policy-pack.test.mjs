import assert from 'node:assert/strict';
import { Buffer } from 'node:buffer';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

import { approveTier2 } from '../../src/membrane/cli/approval.mjs';
import {
  LINUX_BWRAP_PROFILE,
  WINDOWS_APPCONTAINER_PROFILE,
  assertKnownSandboxProfile,
  computeTier2PolicyDigest,
  createTier2PolicyPack,
  loadTier2PolicyPack,
} from '../../src/membrane/host/tier2-policy-pack.mjs';
import {
  computeCapabilitiesDigest,
  computeManifestDigest,
} from '../../src/membrane/manifest/manifest-schema.mjs';
import { SchemaError } from '../../src/membrane/schema-error.mjs';

const NATIVE_ENTRY = readFileSync(
  fileURLToPath(new URL('../../fixtures/membrane/audit/native-addon.mjs', import.meta.url)),
);
const NATIVE_PAYLOAD = new Uint8Array([0x7f, 0x45, 0x4c, 0x46, 0x00]);

/**
 * @param {Uint8Array} entryBytes
 * @returns {import('../../src/membrane/host/tier2-artifacts.mjs').Tier2ArtifactInput[]}
 */
function artifactInputs(entryBytes) {
  return [
    { path: 'native-addon.mjs', bytes: entryBytes },
    { path: 'build/Release/fast-addon.node', bytes: NATIVE_PAYLOAD },
  ];
}

/**
 * @param {Uint8Array} entryBytes
 * @param {number} tier
 * @returns {string}
 */
function manifestText(entryBytes, tier = 2) {
  return JSON.stringify({
    schema: 'membrane.v1',
    pluginId: 'tier2-gate-fixture',
    version: '0.2.0',
    tier,
    entry: 'native-addon.mjs',
    entrySha256: createHash('sha256').update(entryBytes).digest('hex'),
    hostContracts: { piExtensionApi: '^1.1.0' },
    capabilities: {
      tools: { register: ['native_echo'], allowOverrideBuiltins: false },
      limits: {
        memoryBytes: 8388608,
        initTimeoutMs: 10000,
        callTimeoutMs: 10000,
        fuelPerCall: 50000000,
        maxInflightHostCalls: 4,
      },
    },
  });
}

/**
 * Approve the fixture through the real approval core and return every input
 * the gate needs.
 *
 * @param {string} platform
 * @param {Uint8Array} [entryBytes]
 * @param {number} [tier]
 */
function approvedFixture(platform, entryBytes = new Uint8Array(NATIVE_ENTRY), tier = 2) {
  const text = manifestText(entryBytes, tier);
  const approved = approveTier2({
    manifestText: text,
    entryBytes,
    artifacts: artifactInputs(entryBytes),
    approvalId: 'gate-approval-1',
    existingLockfileText: null,
    platform,
  });
  return { manifestText: text, entryBytes, lockfileText: approved.lockfileText, approved };
}

test('the Tier 2 consent gate admits an approved native plugin under its profile', () => {
  const { manifestText: text, entryBytes, lockfileText, approved } = approvedFixture('linux');
  const pack = createTier2PolicyPack({
    manifestText: text,
    lockfileText,
    entryBytes,
    artifacts: artifactInputs(entryBytes),
    expectedTier2PolicyDigest: approved.summary.tier2PolicyDigest,
    sandboxProfile: LINUX_BWRAP_PROFILE,
  });
  assert.equal(pack.pluginId, 'tier2-gate-fixture');
  assert.equal(pack.tier, 2);
  assert.equal(pack.tier2PolicyDigest, approved.summary.tier2PolicyDigest);
  assert.equal(pack.sandboxProfile.profileId, 'linux-bwrap-seccomp-v2');
  assert.equal(pack.artifactClosureSha256, approved.summary.artifactClosureSha256);
  assert.ok(pack.findingIds.includes('SA-NATIVE-ADDON'));
  assert.equal(Object.isFrozen(pack), true);
});

test('missing or revoked approval refuses before any pack exists', () => {
  const { manifestText: text, entryBytes, approved } = approvedFixture('linux');
  assert.throws(
    () =>
      createTier2PolicyPack({
        manifestText: text,
        lockfileText: JSON.stringify({ lockVersion: 1, entries: [] }),
        entryBytes,
        artifacts: artifactInputs(entryBytes),
        expectedTier2PolicyDigest: approved.summary.tier2PolicyDigest,
        sandboxProfile: LINUX_BWRAP_PROFILE,
      }),
    (error) => {
      assert.ok(error instanceof SchemaError);
      assert.equal(error.code, 'E_INTEGRITY_MISMATCH');
      assert.equal(error.stage, 'lockfile');
      assert.match(/** @type {string} */ (error.expected), /exactly one lock entry/);
      return true;
    },
  );
});

test('a changed sandbox profile invalidates the previously approved digest', () => {
  const { manifestText: text, entryBytes, lockfileText, approved } = approvedFixture('linux');
  // Same approval, different pinned profile: the digest no longer matches.
  assert.throws(
    () =>
      createTier2PolicyPack({
        manifestText: text,
        lockfileText,
        entryBytes,
        artifacts: artifactInputs(entryBytes),
        expectedTier2PolicyDigest: approved.summary.tier2PolicyDigest,
        sandboxProfile: WINDOWS_APPCONTAINER_PROFILE,
      }),
    /must equal the wrapper-owned Tier 2 policy digest/,
  );

  // A caller-invented profile or program digest is refused even when copied
  // from a real profile; only the exact pinned record canonicalizes to itself.
  const forged = {
    ...LINUX_BWRAP_PROFILE,
    profileVersion: 99,
    profileDigest: '0'.repeat(64),
  };
  assert.throws(() => assertKnownSandboxProfile(forged), /pinned wrapper-owned sandbox profile/);
  // The pinned constants themselves canonicalize to themselves.
  assert.equal(assertKnownSandboxProfile(LINUX_BWRAP_PROFILE), LINUX_BWRAP_PROFILE);
  assert.equal(
    assertKnownSandboxProfile({ ...WINDOWS_APPCONTAINER_PROFILE }),
    WINDOWS_APPCONTAINER_PROFILE,
  );
});

test('digest mismatch and malformed gate inputs refuse closed', () => {
  const { manifestText: text, entryBytes, lockfileText, approved } = approvedFixture('win32');
  assert.throws(
    () =>
      createTier2PolicyPack({
        manifestText: text,
        lockfileText,
        entryBytes,
        artifacts: artifactInputs(entryBytes),
        expectedTier2PolicyDigest: 'a'.repeat(64),
        sandboxProfile: WINDOWS_APPCONTAINER_PROFILE,
      }),
    /must equal the wrapper-owned Tier 2 policy digest/,
  );
  assert.throws(
    () =>
      createTier2PolicyPack({
        manifestText: text,
        lockfileText,
        entryBytes,
        artifacts: artifactInputs(entryBytes),
        expectedTier2PolicyDigest: 'not-a-digest',
        sandboxProfile: WINDOWS_APPCONTAINER_PROFILE,
      }),
    /lowercase SHA-256/,
  );
  assert.throws(
    () =>
      createTier2PolicyPack({
        manifestText: text,
        lockfileText,
        entryBytes,
        artifacts: [],
        expectedTier2PolicyDigest: approved.summary.tier2PolicyDigest,
        sandboxProfile: WINDOWS_APPCONTAINER_PROFILE,
      }),
    /non-empty artifact array/,
  );
});

test('the Tier 2 gate refuses Tier 0/1 declarations but admits declared Tier 2 pure JS', () => {
  const entryBytes = new Uint8Array(NATIVE_ENTRY);
  const pureBytes = new Uint8Array(Buffer.from('export const x = 1;\n'));

  // Native evidence declared Tier 1: the shared preflight refuses first.
  const weakText = manifestText(entryBytes, 1);
  assert.throws(
    () =>
      createTier2PolicyPack({
        manifestText: weakText,
        lockfileText: JSON.stringify({ lockVersion: 1, entries: [] }),
        entryBytes,
        artifacts: artifactInputs(entryBytes),
        expectedTier2PolicyDigest: 'a'.repeat(64),
        sandboxProfile: LINUX_BWRAP_PROFILE,
      }),
    (error) => error instanceof SchemaError,
  );

  // Pure JS declared Tier 1 with an otherwise matching lock entry: the gate
  // tier rule refuses, even with a correctly computed Tier 2 digest.
  const tier1Text = manifestText(pureBytes, 1);
  const tier1Manifest = JSON.parse(tier1Text);
  const tier1LockText = JSON.stringify({
    lockVersion: 1,
    entries: [
      {
        pluginId: tier1Manifest.pluginId,
        version: tier1Manifest.version,
        tier: 1,
        entrySha256: tier1Manifest.entrySha256,
        manifestSha256: computeManifestDigest(tier1Manifest),
        capabilitiesSha256: computeCapabilitiesDigest(tier1Manifest.capabilities),
        hostContracts: tier1Manifest.hostContracts,
        approvalId: 'tier1-must-refuse',
      },
    ],
  });
  const tier1Digest = computeTier2PolicyDigest({
    pluginId: tier1Manifest.pluginId,
    version: tier1Manifest.version,
    tier: 1,
    entrySha256: tier1Manifest.entrySha256,
    manifestSha256: computeManifestDigest(tier1Manifest),
    capabilitiesSha256: computeCapabilitiesDigest(tier1Manifest.capabilities),
    approvalId: 'tier1-must-refuse',
    artifactClosureSha256: '0'.repeat(64),
    sandboxProfile: LINUX_BWRAP_PROFILE,
  });
  assert.throws(
    () =>
      createTier2PolicyPack({
        manifestText: tier1Text,
        lockfileText: tier1LockText,
        entryBytes: pureBytes,
        artifacts: artifactInputs(pureBytes),
        expectedTier2PolicyDigest: tier1Digest,
        sandboxProfile: LINUX_BWRAP_PROFILE,
      }),
    (error) => {
      assert.ok(error instanceof SchemaError);
      assert.equal(error.code, 'E_TIER_MISMATCH');
      return true;
    },
  );

  // Pure JS declared Tier 2: required tier follows the declaration, gate admits.
  const declared = approvedFixture('linux', pureBytes, 2);
  const pack = createTier2PolicyPack({
    manifestText: declared.manifestText,
    lockfileText: declared.lockfileText,
    entryBytes: pureBytes,
    artifacts: artifactInputs(pureBytes),
    expectedTier2PolicyDigest: declared.approved.summary.tier2PolicyDigest,
    sandboxProfile: LINUX_BWRAP_PROFILE,
  });
  assert.equal(pack.tier, 2);
  assert.deepEqual(pack.findingIds, []);
});

test('loadTier2PolicyPack reads wrapper-owned absolute paths exactly once', () => {
  const directory = mkdtempSync(join(tmpdir(), 'tono-tier2-gate-'));
  try {
    const entryBytes = new Uint8Array(NATIVE_ENTRY);
    const { manifestText: text, lockfileText, approved } = approvedFixture('linux');
    const manifestPath = join(directory, 'membrane.manifest.json');
    const lockPath = join(directory, 'membrane.lock');
    const entryPath = join(directory, 'native-addon.mjs');
    const nativePath = join(directory, 'fast-addon.node');
    const artifactPaths = [
      { path: 'native-addon.mjs', filePath: entryPath },
      { path: 'build/Release/fast-addon.node', filePath: nativePath },
    ];
    writeFileSync(manifestPath, text);
    writeFileSync(lockPath, lockfileText);
    writeFileSync(entryPath, entryBytes);
    writeFileSync(nativePath, NATIVE_PAYLOAD);

    const pack = loadTier2PolicyPack({
      manifestPath,
      lockPath,
      entryPath,
      artifactPaths,
      expectedTier2PolicyDigest: approved.summary.tier2PolicyDigest,
      sandboxProfile: LINUX_BWRAP_PROFILE,
    });
    assert.equal(pack.tier2PolicyDigest, approved.summary.tier2PolicyDigest);

    // Relative paths are not wrapper-owned paths.
    assert.throws(
      () =>
        loadTier2PolicyPack({
          manifestPath: 'membrane.manifest.json',
          lockPath,
          entryPath,
          artifactPaths,
          expectedTier2PolicyDigest: approved.summary.tier2PolicyDigest,
          sandboxProfile: LINUX_BWRAP_PROFILE,
        }),
      /absolute wrapper-owned path/,
    );
    // Missing files refuse closed.
    assert.throws(
      () =>
        loadTier2PolicyPack({
          manifestPath: join(directory, 'missing.json'),
          lockPath,
          entryPath,
          artifactPaths,
          expectedTier2PolicyDigest: approved.summary.tier2PolicyDigest,
          sandboxProfile: LINUX_BWRAP_PROFILE,
        }),
      /must all be readable/,
    );
    // A digest computed for the other platform's profile does not transfer.
    const otherPlatformDigest = computeTier2PolicyDigest({
      pluginId: pack.pluginId,
      version: pack.version,
      tier: pack.tier,
      entrySha256: pack.entrySha256,
      manifestSha256: pack.manifestSha256,
      capabilitiesSha256: pack.capabilitiesSha256,
      approvalId: 'gate-approval-1',
      artifactClosureSha256: pack.artifactClosureSha256,
      sandboxProfile: WINDOWS_APPCONTAINER_PROFILE,
    });
    assert.throws(
      () =>
        loadTier2PolicyPack({
          manifestPath,
          lockPath,
          entryPath,
          artifactPaths,
          expectedTier2PolicyDigest: otherPlatformDigest,
          sandboxProfile: LINUX_BWRAP_PROFILE,
        }),
      /must equal the wrapper-owned Tier 2 policy digest/,
    );
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});
