import assert from 'node:assert/strict';
import { Buffer } from 'node:buffer';
import childProcess from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

import { approveTier2 } from '../../src/membrane/cli/approval.mjs';
import {
  WINDOWS_APPCONTAINER_PROFILE,
  authorizeTier2Launch,
  createTier2PolicyPack,
} from '../../src/membrane/host/tier2-policy-pack.mjs';
import {
  readLauncherPin,
  verifyLauncherExecutable,
} from '../../src/membrane/tier2/launcher-pin.mjs';
import { runWindowsAppContainer } from '../../src/membrane/tier2/windows-appcontainer.mjs';

function fixture() {
  const dir = mkdtempSync(join(tmpdir(), 'tono-tier2-pin-test-'));
  const exe = join(dir, 'launcher.exe');
  const bytes = Buffer.from('pinned-launcher-bytes');
  writeFileSync(exe, bytes);
  const digest = createHash('sha256').update(bytes).digest('hex');
  const pinPath = join(dir, 'pin.json');
  const pin = {
    schemaVersion: 1,
    algorithm: 'sha256',
    build: {
      package: 'tono-tier2-appcontainer',
      profile: 'dev',
      rustToolchain: '1.100.1',
      rustflags: ['-C', 'link-args=/Brepro'],
      target: 'x86_64-pc-windows-msvc',
    },
    sha256: digest,
  };
  writeFileSync(pinPath, JSON.stringify(pin));
  return { exe, pin, pinPath, bytes };
}

test('readLauncherPin returns the pinned digest for a valid pin file', () => {
  const { pin, pinPath } = fixture();
  const parsed = readLauncherPin(pinPath);
  assert.equal(parsed.sha256, pin.sha256);
  assert.equal(parsed.build.rustToolchain, '1.100.1');
});

test('readLauncherPin rejects malformed pins', () => {
  const dir = mkdtempSync(join(tmpdir(), 'tono-tier2-pin-bad-'));
  const cases = [
    ['not json', 'not json'],
    ['array', '[]'],
    [
      'wrong schema',
      JSON.stringify({ schemaVersion: 2, algorithm: 'sha256', sha256: 'a'.repeat(64), build: {} }),
    ],
    [
      'wrong algorithm',
      JSON.stringify({ schemaVersion: 1, algorithm: 'sha1', sha256: 'a'.repeat(64), build: {} }),
    ],
    [
      'short digest',
      JSON.stringify({ schemaVersion: 1, algorithm: 'sha256', sha256: 'abcd', build: {} }),
    ],
    [
      'missing build',
      JSON.stringify({ schemaVersion: 1, algorithm: 'sha256', sha256: 'a'.repeat(64) }),
    ],
  ];
  for (const [name, contents] of cases) {
    const pinPath = join(dir, `${name.replace(/\W+/g, '_')}.json`);
    writeFileSync(pinPath, contents);
    assert.throws(() => readLauncherPin(pinPath), Error, name);
  }
});

test('verifyLauncherExecutable accepts the matching binary and returns the digest', () => {
  const { exe, pin, pinPath } = fixture();
  assert.equal(verifyLauncherExecutable(exe, pinPath), pin.sha256);
});

test('verifyLauncherExecutable rejects a tampered binary before spawn', () => {
  const { exe, pinPath } = fixture();
  writeFileSync(exe, Buffer.from('tampered-bytes'));
  assert.throws(() => verifyLauncherExecutable(exe, pinPath), /digest mismatch/);
});

test('verifyLauncherExecutable rejects a missing binary', () => {
  const { pinPath } = fixture();
  assert.throws(
    () => verifyLauncherExecutable(join(tmpdir(), 'does-not-exist-tono-pin.exe'), pinPath),
    /unreadable/,
  );
});

test('an unpinned launcher is refused before any subprocess spawn', async (t) => {
  const spawn = t.mock.method(childProcess, 'spawn', () => {
    throw new Error('host_spawn must not occur for an unpinned launcher');
  });
  const entry = new Uint8Array(
    readFileSync(
      fileURLToPath(new URL('../../fixtures/membrane/audit/native-addon.mjs', import.meta.url)),
    ),
  );
  const native = new Uint8Array([0x7f, 0x45, 0x4c, 0x46, 0x01]);
  const artifacts = [
    { path: 'native-addon.mjs', bytes: entry },
    { path: 'build/Release/fast-addon.node', bytes: native },
  ];
  const manifestText = () =>
    JSON.stringify({
      schema: 'membrane.v1',
      pluginId: 'tier2-unpinned-launcher',
      version: '1.0.0',
      tier: 2,
      entry: 'native-addon.mjs',
      entrySha256: createHash('sha256').update(entry).digest('hex'),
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
  const approval = approveTier2({
    manifestText: manifestText(),
    entryBytes: entry,
    artifacts,
    approvalId: 'launcher-pin-test-1',
    existingLockfileText: null,
    platform: 'win32',
  });
  const pack = createTier2PolicyPack({
    manifestText: manifestText(),
    lockfileText: approval.lockfileText,
    entryBytes: entry,
    artifacts,
    expectedTier2PolicyDigest: approval.summary.tier2PolicyDigest,
    sandboxProfile: WINDOWS_APPCONTAINER_PROFILE,
  });
  const { exe } = fixture();
  await assert.rejects(
    runWindowsAppContainer(
      authorizeTier2Launch(pack),
      {
        launcherPath: exe,
        // Deliberately no launcherPinPath: the repository pin is enforced.
      },
      { platform: 'win32', arch: 'x64' },
    ),
    /digest mismatch/,
  );
  assert.equal(spawn.mock.callCount(), 0);
});
