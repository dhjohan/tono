/**
 * Quarantine launch-admission gate coverage
 * (`docs/trace-quarantine-cli-spec.md` §3.4, §4.2, ADR 0007).
 *
 * The gate is exercised on the wired Tier 2 launcher entry points
 * (`launchLinuxTier2`, `launchWindowsTier2`) after pack admission and before
 * authorization consumption/backend staging/spawn, using a `child_process.spawn`
 * recorder as the spawn boundary. Positive/negative controls prove the refusal
 * is caused by quarantine and not by the test platform. These are launcher
 * admission tests; they do not by themselves prove real Tier 2 enforcement on a
 * host/platform, which remains `not-run` without target-specific evidence.
 */

import assert from 'node:assert/strict';
import childProcess from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

import { approveTier2 } from '../../src/membrane/cli/approval.mjs';
import {
  buildQuarantineEntry,
  serializeQuarantineStoreEntries,
  validateQuarantineEntry,
} from '../../src/membrane/quarantine/quarantine-store.mjs';
import {
  LINUX_BWRAP_PROFILE,
  WINDOWS_APPCONTAINER_PROFILE,
  createTier2PolicyPack,
} from '../../src/membrane/host/tier2-policy-pack.mjs';
import { SchemaError } from '../../src/membrane/schema-error.mjs';
import { SdkWireError } from '../../src/membrane/sdk/errors.mjs';
import { launchLinuxTier2 } from '../../src/membrane/tier2/linux-bwrap.mjs';
import { launchWindowsTier2 } from '../../src/membrane/tier2/windows-appcontainer.mjs';
import {
  evaluateQuarantineAdmission,
  quarantineIdentityFromPack,
} from '../../src/membrane/tier2/quarantine-gate.mjs';

const NATIVE_ENTRY = readFileSync(
  fileURLToPath(new URL('../../fixtures/membrane/audit/native-addon.mjs', import.meta.url)),
);
const NATIVE_PAYLOAD = new Uint8Array([0x4d, 0x5a, 0x00, 0x01]);
const TIMESTAMP = '2026-12-26T00:00:00.000Z';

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
 * @param {string} pluginId
 * @returns {string}
 */
function tier2ManifestText(entryBytes, tier, pluginId) {
  return JSON.stringify({
    schema: 'membrane.v1',
    pluginId,
    version: '0.1.0',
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
 * @param {string} pluginId
 * @param {string} approvalId
 * @returns {{
 *   pluginId: string,
 *   manifestText: string,
 *   entryBytes: Uint8Array,
 *   built: ReturnType<typeof approveTier2>,
 *   packInput: Parameters<typeof launchLinuxTier2>[0],
 *   pack: ReturnType<typeof createTier2PolicyPack>,
 *   summary: Record<string, unknown>,
 * }}
 */
function approvedPack(pluginId, approvalId) {
  const entryBytes = new Uint8Array(NATIVE_ENTRY);
  const manifestText = tier2ManifestText(entryBytes, 2, pluginId);
  const built = approveTier2({
    manifestText,
    entryBytes,
    artifacts: artifactInputs(entryBytes),
    approvalId,
    existingLockfileText: null,
    platform: 'linux',
  });
  const packInput = {
    manifestText,
    lockfileText: built.lockfileText,
    entryBytes,
    artifacts: artifactInputs(entryBytes),
    expectedTier2PolicyDigest: built.summary.tier2PolicyDigest,
    sandboxProfile: LINUX_BWRAP_PROFILE,
  };
  return {
    pluginId,
    manifestText,
    entryBytes,
    built,
    packInput,
    pack: createTier2PolicyPack(packInput),
    summary: built.summary,
  };
}

/**
 * @param {Record<string, unknown>} summary
 * @param {string} reason
 * @returns {string}
 */
function storeTextFor(summary, reason) {
  const entry = buildQuarantineEntry(summary, reason, TIMESTAMP);
  return serializeQuarantineStoreEntries([validateQuarantineEntry(entry)]);
}

/**
 * @param {unknown} error
 * @returns {string | undefined}
 */
function errorCode(error) {
  return typeof error === 'object' && error !== null && 'code' in error
    ? String(/** @type {{ code: unknown }} */ (error).code)
    : undefined;
}

/**
 * Install a spawn recorder that fails the test if the launcher reaches spawn.
 *
 * @returns {{ calls: () => number, restore: () => void }}
 */
function patchSpawnRecorder() {
  const originalSpawn = childProcess.spawn;
  const originalSpawnSync = childProcess.spawnSync;
  let calls = 0;
  /**
   * @returns {never}
   */
  function recorder() {
    calls += 1;
    throw new Error('host_spawn observed');
  }
  childProcess.spawn = /** @type {typeof childProcess.spawn} */ (recorder);
  childProcess.spawnSync = /** @type {typeof childProcess.spawnSync} */ (recorder);
  return {
    calls: () => calls,
    restore() {
      childProcess.spawn = originalSpawn;
      childProcess.spawnSync = originalSpawnSync;
    },
  };
}

test('the wired Linux launcher refuses an exact quarantine before any host_spawn', async () => {
  const directory = mkdtempSync(join(tmpdir(), 'tono-quarantine-gate-'));
  const recorder = patchSpawnRecorder();
  try {
    const pack = approvedPack('quarantined-plugin', 'approval-one');
    const storePath = join(directory, 'quarantine.json');
    writeFileSync(storePath, storeTextFor(pack.summary, 'operator quarantine'));

    await assert.rejects(
      launchLinuxTier2(
        pack.packInput,
        { quarantinePath: storePath },
        { platform: 'win32', arch: 'x64' },
      ),
      (error) => {
        assert.ok(error instanceof SdkWireError);
        assert.equal(error.code, 'E_GUEST_QUARANTINED');
        assert.equal(error.stage, 'policy');
        assert.match(error.message, /dec-[0-9a-f]{16}/);
        assert.match(error.message, /quarantined-plugin/);
        return true;
      },
    );
    assert.equal(recorder.calls(), 0, 'no host_spawn may occur for a quarantined identity');
  } finally {
    recorder.restore();
    rmSync(directory, { recursive: true, force: true });
  }
});

test('the wired Linux launcher allows a non-matching identity and a missing store (positive control)', async () => {
  const directory = mkdtempSync(join(tmpdir(), 'tono-quarantine-gate-positive-'));
  const recorder = patchSpawnRecorder();
  try {
    const pack = approvedPack('quarantined-plugin', 'approval-one');
    const other = approvedPack('other-plugin', 'approval-other');
    const storePath = join(directory, 'quarantine.json');
    writeFileSync(storePath, storeTextFor(other.summary, 'other plugin quarantined'));

    await assert.rejects(
      launchLinuxTier2(
        pack.packInput,
        { quarantinePath: storePath },
        { platform: 'win32', arch: 'x64' },
      ),
      (error) => {
        // The gate granted; the launcher then fails on the deliberately
        // mismatched test platform, not with the quarantine denial.
        assert.notEqual(errorCode(error), 'E_GUEST_QUARANTINED');
        assert.ok(error instanceof Error);
        assert.match(error.message, /requires linux x64/);
        return true;
      },
    );
    assert.equal(recorder.calls(), 0);

    // Absent store in an existing parent is the empty set and also grants.
    const absentPath = join(directory, 'absent.json');
    await assert.rejects(
      launchLinuxTier2(
        pack.packInput,
        { quarantinePath: absentPath },
        { platform: 'win32', arch: 'x64' },
      ),
      (error) => {
        assert.notEqual(errorCode(error), 'E_GUEST_QUARANTINED');
        assert.ok(error instanceof Error);
        assert.match(error.message, /requires linux x64/);
        return true;
      },
    );
  } finally {
    recorder.restore();
    rmSync(directory, { recursive: true, force: true });
  }
});

test('the wired Linux launcher refuses a malformed quarantine store before any spawn', async () => {
  const directory = mkdtempSync(join(tmpdir(), 'tono-quarantine-gate-malformed-'));
  const recorder = patchSpawnRecorder();
  try {
    const pack = approvedPack('quarantined-plugin', 'approval-one');
    const storePath = join(directory, 'quarantine.json');
    writeFileSync(storePath, '{not json');
    await assert.rejects(
      launchLinuxTier2(
        pack.packInput,
        { quarantinePath: storePath },
        { platform: 'win32', arch: 'x64' },
      ),
      (error) => {
        assert.ok(error instanceof SchemaError);
        assert.equal(error.code, 'E_SCHEMA_INVALID');
        assert.equal(error.stage, 'lockfile');
        return true;
      },
    );
    assert.equal(recorder.calls(), 0);
  } finally {
    recorder.restore();
    rmSync(directory, { recursive: true, force: true });
  }
});

test('the wired Windows launcher refuses an exact quarantine before any spawn', async () => {
  const directory = mkdtempSync(join(tmpdir(), 'tono-quarantine-gate-win-'));
  const recorder = patchSpawnRecorder();
  try {
    const pack = approvedPack('quarantined-plugin', 'approval-one');
    const storePath = join(directory, 'quarantine.json');
    writeFileSync(storePath, storeTextFor(pack.summary, 'operator quarantine'));
    await assert.rejects(
      launchWindowsTier2(
        pack.packInput,
        { quarantinePath: storePath },
        { platform: 'win32', arch: 'x64' },
      ),
      (error) => {
        assert.ok(error instanceof SdkWireError);
        assert.equal(error.code, 'E_GUEST_QUARANTINED');
        assert.equal(error.stage, 'policy');
        return true;
      },
    );
    assert.equal(recorder.calls(), 0);
  } finally {
    recorder.restore();
    rmSync(directory, { recursive: true, force: true });
  }
});

/**
 * Invoke the wired Linux launcher with deliberately invalid launch options.
 * The cast is deliberate: the static launch signature already requires an
 * absolute `quarantinePath`, and these tests prove the runtime guard also
 * rejects the shapes the static type forbids.
 *
 * @param {Parameters<typeof launchLinuxTier2>[0]} packInput
 * @param {Record<string, unknown> | null} [options] invalid launch options
 * @returns {Promise<unknown>}
 */
function launchLinuxWithRawOptions(packInput, options) {
  return launchLinuxTier2(
    packInput,
    /** @type {Parameters<typeof launchLinuxTier2>[1]} */ (options),
  );
}

/**
 * @param {Parameters<typeof launchWindowsTier2>[0]} packInput
 * @param {Record<string, unknown> | null} [options] invalid launch options
 * @returns {Promise<unknown>}
 */
function launchWindowsWithRawOptions(packInput, options) {
  return launchWindowsTier2(
    packInput,
    /** @type {Parameters<typeof launchWindowsTier2>[1]} */ (options),
  );
}

test('the wired launchers refuse a missing, empty, or relative quarantinePath before any spawn', async () => {
  const directory = mkdtempSync(join(tmpdir(), 'tono-quarantine-gate-path-'));
  const recorder = patchSpawnRecorder();
  try {
    const pack = approvedPack('quarantined-plugin', 'approval-one');
    const invalidOptions =
      /** @type {Array<[string, Record<string, unknown> | null | undefined]>} */ ([
        ['omitted', undefined],
        ['null', null],
        ['missing', {}],
        ['empty', { quarantinePath: '' }],
        ['relative', { quarantinePath: 'relative/quarantine.json' }],
      ]);
    /**
     * @type {Array<[string, (packInput: Parameters<typeof launchLinuxTier2>[0], options?: Record<string, unknown> | null) => Promise<unknown>]>}
     */
    const launchers = [
      ['linux', launchLinuxWithRawOptions],
      ['windows', launchWindowsWithRawOptions],
    ];
    for (const [name, launch] of launchers) {
      for (const [label, options] of invalidOptions) {
        await assert.rejects(
          launch(pack.packInput, options),
          (error) => {
            assert.ok(error instanceof SchemaError, `${name} ${label}`);
            assert.equal(error.code, 'E_SCHEMA_INVALID', `${name} ${label}`);
            assert.equal(error.stage, 'policy', `${name} ${label}`);
            return true;
          },
          `${name} ${label} quarantinePath`,
        );
      }
      // A truly omitted options argument (one argument call) refuses the same
      // structured way rather than surfacing a raw TypeError.
      await assert.rejects(
        launch(pack.packInput),
        (error) => {
          assert.ok(error instanceof SchemaError, `${name} one-argument`);
          assert.equal(error.code, 'E_SCHEMA_INVALID', `${name} one-argument`);
          assert.equal(error.stage, 'policy', `${name} one-argument`);
          return true;
        },
        `${name} one-argument`,
      );
      // A store whose parent directory does not exist fails closed at stage
      // lockfile, still before any spawn.
      await assert.rejects(
        launch(pack.packInput, { quarantinePath: join(directory, 'missing-parent', 'q.json') }),
        (error) => {
          assert.ok(error instanceof SchemaError, `${name} missing parent`);
          assert.equal(error.code, 'E_SCHEMA_INVALID', `${name} missing parent`);
          assert.equal(error.stage, 'lockfile', `${name} missing parent`);
          return true;
        },
        `${name} missing parent`,
      );
    }
    assert.equal(recorder.calls(), 0);
  } finally {
    recorder.restore();
    rmSync(directory, { recursive: true, force: true });
  }
});

test('both sandbox profiles bind the quarantine gate and store closure', () => {
  const required = [
    'src/membrane/tier2/quarantine-gate.mjs',
    'src/membrane/quarantine/quarantine-store.mjs',
    'src/membrane/quarantine/quarantine-io.mjs',
  ];
  for (const profile of [LINUX_BWRAP_PROFILE, WINDOWS_APPCONTAINER_PROFILE]) {
    const paths = profile.programArtifacts.map((artifact) => artifact.path);
    for (const requiredPath of required) {
      assert.ok(paths.includes(requiredPath), `${profile.profileId} must bind ${requiredPath}`);
    }
  }
});

test('the immutable admission matcher covers absent/malformed/exact/non-matching/re-approval/isolation', () => {
  const quarantined = approvedPack('quarantined-plugin', 'approval-one');
  const other = approvedPack('other-plugin', 'approval-other');
  const reapproved = approvedPack('quarantined-plugin', 'approval-two');

  // Absent store grants.
  assert.equal(evaluateQuarantineAdmission(quarantined.pack, null).decision, 'granted');

  // Malformed store fails closed (throws) rather than granting.
  assert.throws(
    () => evaluateQuarantineAdmission(quarantined.pack, '{not json'),
    (error) =>
      error instanceof SchemaError &&
      error.code === 'E_SCHEMA_INVALID' &&
      error.stage === 'lockfile',
  );

  const quarantinedStore = storeTextFor(quarantined.summary, 'reason a');
  const exact = evaluateQuarantineAdmission(quarantined.pack, quarantinedStore);
  assert.equal(exact.decision, 'denied');
  assert.ok(exact.entry !== null);
  assert.match(exact.decisionRecord.decisionId, /^dec-[0-9a-f]{16}$/);
  assert.equal(exact.decisionRecord.scope, 'quarantine quarantined-plugin@0.1.0');

  // Re-approving identical content with a new approvalId must not clear the
  // quarantine: approvalId is not part of the stored identity.
  assert.equal(evaluateQuarantineAdmission(reapproved.pack, quarantinedStore).decision, 'denied');

  // A different content identity under the same plugin@version is not matched.
  const sameKeyDifferentContent = storeTextFor(
    {
      ...quarantined.summary,
      entrySha256: 'b'.repeat(64),
      manifestSha256: 'b'.repeat(64),
      capabilitiesSha256: 'b'.repeat(64),
    },
    'different content',
  );
  assert.equal(
    evaluateQuarantineAdmission(quarantined.pack, sameKeyDifferentContent).decision,
    'granted',
  );

  // One plugin's quarantine never gates another plugin.
  assert.equal(evaluateQuarantineAdmission(other.pack, quarantinedStore).decision, 'granted');
  assert.equal(
    evaluateQuarantineAdmission(quarantined.pack, storeTextFor(other.summary, 'other')).decision,
    'granted',
  );

  // The pack identity matches the lock entry identity exactly.
  assert.equal(quarantineIdentityFromPack(quarantined.pack).pluginId, 'quarantined-plugin');
});
