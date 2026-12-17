import assert from 'node:assert/strict';
import { Buffer } from 'node:buffer';
import childProcess from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

import { approveTier2 } from '../../src/membrane/cli/approval.mjs';
import {
  LINUX_BWRAP_PROFILE,
  WINDOWS_APPCONTAINER_PROFILE,
  authorizeTier2Launch,
  consumeTier2LaunchAuthorization,
  createTier2PolicyPack,
} from '../../src/membrane/host/tier2-policy-pack.mjs';
import { launchLinuxTier2 } from '../../src/membrane/tier2/linux-bwrap.mjs';
import { stageTier2Launch } from '../../src/membrane/tier2/launch-root.mjs';
import { launchWindowsTier2 } from '../../src/membrane/tier2/windows-appcontainer.mjs';
import { SchemaError } from '../../src/membrane/schema-error.mjs';

const ENTRY = new Uint8Array(
  readFileSync(
    fileURLToPath(new URL('../../fixtures/membrane/audit/native-addon.mjs', import.meta.url)),
  ),
);
const NATIVE = new Uint8Array([0x7f, 0x45, 0x4c, 0x46, 0x01]);

/**
 * @param {Uint8Array} [nativeBytes]
 */
function artifacts(nativeBytes = NATIVE) {
  return [
    { path: 'native-addon.mjs', bytes: ENTRY },
    { path: 'build/Release/fast-addon.node', bytes: nativeBytes },
  ];
}

function manifestText() {
  return JSON.stringify({
    schema: 'membrane.v1',
    pluginId: 'tier2-launch-binding',
    version: '1.0.0',
    tier: 2,
    entry: 'native-addon.mjs',
    entrySha256: createHash('sha256').update(ENTRY).digest('hex'),
    hostContracts: { piExtensionApi: '^1.1.0' },
    capabilities: {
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
 * @param {'linux' | 'win32'} platform
 */
function approved(platform) {
  return approveTier2({
    manifestText: manifestText(),
    entryBytes: ENTRY,
    artifacts: artifacts(),
    approvalId: `launch-${platform}-1`,
    existingLockfileText: null,
    platform,
  });
}

/**
 * @param {'linux' | 'win32'} platform
 * @param {ReturnType<typeof approveTier2>} approval
 * @param {Array<{ path: string, bytes: Uint8Array }>} [closure]
 */
function packInput(platform, approval, closure = artifacts()) {
  return {
    manifestText: manifestText(),
    lockfileText: approval.lockfileText,
    entryBytes: ENTRY,
    artifacts: closure,
    expectedTier2PolicyDigest: approval.summary.tier2PolicyDigest,
    sandboxProfile: platform === 'linux' ? LINUX_BWRAP_PROFILE : WINDOWS_APPCONTAINER_PROFILE,
  };
}

test('native approvals require and bind every native payload byte', () => {
  assert.throws(
    () =>
      approveTier2({
        manifestText: manifestText(),
        entryBytes: ENTRY,
        artifacts: [{ path: 'native-addon.mjs', bytes: ENTRY }],
        approvalId: 'missing-native',
        existingLockfileText: null,
        platform: 'linux',
      }),
    /native \.node payload closure/,
  );

  const approval = approved('linux');
  const tampered = artifacts(new Uint8Array([...NATIVE.subarray(0, -1), 0xff]));
  assert.throws(
    () => createTier2PolicyPack(packInput('linux', approval, tampered)),
    (error) =>
      error instanceof SchemaError &&
      error.code === 'E_INTEGRITY_MISMATCH' &&
      error.stage === 'policy',
  );
});

test('approval and mount enforce the same artifact size cap', () => {
  const oversized = new Uint8Array(16 * 1024 * 1024 + 1);
  assert.throws(
    () =>
      approveTier2({
        manifestText: manifestText(),
        entryBytes: ENTRY,
        artifacts: artifacts(oversized),
        approvalId: 'oversized-native',
        existingLockfileText: null,
        platform: 'linux',
      }),
    /between 1 and 16777216 bytes/,
  );
  assert.throws(
    () => createTier2PolicyPack(packInput('linux', approved('linux'), artifacts(oversized))),
    /between 1 and 16777216 bytes/,
  );
});

test('only branded one-use authorizations expose the approved staging bytes and budgets', () => {
  const approval = approved('win32');
  const pack = createTier2PolicyPack(packInput('win32', approval));
  assert.throws(() => authorizeTier2Launch({ ...pack }), /admitted pack from this policy gate/);
  const authorization = authorizeTier2Launch(pack);
  assert.equal(authorization.memoryBytes, 8388608);
  assert.equal(authorization.timeoutMs, 10000);
  assert.equal(authorization.cpuSeconds, 10);
  assert.throws(
    () => consumeTier2LaunchAuthorization({ ...authorization }, 'win32'),
    /live authorization issued by the policy gate/,
  );
  const consumed = consumeTier2LaunchAuthorization(authorization, 'win32');
  const stagedNative = consumed.artifactBytes.get('build/Release/fast-addon.node');
  assert.ok(stagedNative !== undefined);
  assert.deepEqual(Buffer.from(stagedNative), Buffer.from(NATIVE));
  assert.throws(
    () => consumeTier2LaunchAuthorization(authorization, 'win32'),
    /live authorization issued by the policy gate/,
  );
});

test('staging uses a fresh wrapper root and exactly the approved bytes', () => {
  const approval = approved('win32');
  const pack = createTier2PolicyPack(packInput('win32', approval));
  const staged = stageTier2Launch(authorizeTier2Launch(pack), 'win32');
  const root = staged.rootDir;
  try {
    assert.deepEqual(readFileSync(staged.entryPath), Buffer.from(ENTRY));
    assert.deepEqual(
      readFileSync(`${staged.guestDir}/build/Release/fast-addon.node`),
      Buffer.from(NATIVE),
    );
    assert.equal(staged.relativeEntryPath, 'native-addon.mjs');
  } finally {
    staged.cleanup();
  }
  assert.equal(existsSync(root), false);
  staged.cleanup();
});

test('integrated missing and mismatched consent make zero subprocess calls', async (t) => {
  const spawn = t.mock.method(childProcess, 'spawn', () => {
    throw new Error('host_spawn must not occur');
  });
  const spawnSync = t.mock.method(childProcess, 'spawnSync', () => {
    throw new Error('backend discovery must not occur before consent');
  });
  const approval = approved('linux');
  const missing = {
    ...packInput('linux', approval),
    lockfileText: JSON.stringify({ lockVersion: 1, entries: [] }),
  };
  await assert.rejects(launchLinuxTier2(missing), (error) => {
    assert.ok(error instanceof SchemaError);
    assert.equal(error.code, 'E_INTEGRITY_MISMATCH');
    assert.equal(error.stage, 'lockfile');
    return true;
  });
  await assert.rejects(
    launchLinuxTier2(packInput('linux', approval, artifacts(new Uint8Array([1])))),
  );
  await assert.rejects(launchWindowsTier2(missing));
  assert.equal(spawn.mock.callCount(), 0);
  assert.equal(spawnSync.mock.callCount(), 0);
});
