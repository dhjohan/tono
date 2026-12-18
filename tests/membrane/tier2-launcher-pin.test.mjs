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

/**
 * Stage a throwaway launcher binary and a matching v2 pin file. Returns paths
 * for the mocked spawn; the fake exe is never executed.
 */
function fixture() {
  const dir = mkdtempSync(join(tmpdir(), 'tono-tier2-pin-test-'));
  const exe = join(dir, 'launcher.exe');
  const bytes = Buffer.from('pinned-launcher-bytes');
  writeFileSync(exe, bytes);
  const pinPath = join(dir, 'pin.json');
  const pin = {
    schemaVersion: 2,
    algorithm: 'sha256',
    accepted: [
      {
        sha256: createHash('sha256').update(bytes).digest('hex'),
        environment: 'test fixture',
      },
    ],
  };
  writeFileSync(pinPath, JSON.stringify(pin));
  return { exe, pin, pinPath, bytes };
}

test('readLauncherPin returns the pinned digests for a valid pin file', () => {
  const { pin, pinPath } = fixture();
  const parsed = readLauncherPin(pinPath);
  assert.equal(parsed.accepted.length, 1);
  assert.equal(parsed.accepted[0].sha256, pin.accepted[0].sha256);
  assert.equal(parsed.accepted[0].environment, 'test fixture');
});

test('readLauncherPin rejects malformed pins', () => {
  const dir = mkdtempSync(join(tmpdir(), 'tono-tier2-pin-bad-'));
  const validEntry = { sha256: 'a'.repeat(64), environment: 'test fixture' };
  const cases = [
    ['not json', 'not json'],
    ['array', '[]'],
    [
      'old schema',
      JSON.stringify({ schemaVersion: 1, algorithm: 'sha256', sha256: 'a'.repeat(64) }),
    ],
    [
      'wrong algorithm',
      JSON.stringify({ schemaVersion: 2, algorithm: 'sha1', accepted: [validEntry] }),
    ],
    ['empty accepted set', JSON.stringify({ schemaVersion: 2, algorithm: 'sha256', accepted: [] })],
    [
      'short digest',
      JSON.stringify({
        schemaVersion: 2,
        algorithm: 'sha256',
        accepted: [{ sha256: 'abcd', environment: 'test fixture' }],
      }),
    ],
    [
      'missing environment',
      JSON.stringify({
        schemaVersion: 2,
        algorithm: 'sha256',
        accepted: [{ sha256: 'a'.repeat(64) }],
      }),
    ],
    [
      'duplicate digests',
      JSON.stringify({
        schemaVersion: 2,
        algorithm: 'sha256',
        accepted: [validEntry, { ...validEntry, environment: 'second fixture' }],
      }),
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
  assert.equal(verifyLauncherExecutable(exe, pinPath), pin.accepted[0].sha256);
});

test('verifyLauncherExecutable accepts any audited build in the pin', () => {
  const { pinPath } = fixture();
  const current = JSON.parse(readFileSync(pinPath, 'utf8'));
  const other = createHash('sha256').update(Buffer.from('other audited build')).digest('hex');
  writeFileSync(
    pinPath,
    JSON.stringify({
      ...current,
      accepted: [...current.accepted, { sha256: other, environment: 'second audited build' }],
    }),
  );
  const otherExe = join(mkdtempSync(join(tmpdir(), 'tono-tier2-pin-other-')), 'other.exe');
  writeFileSync(otherExe, Buffer.from('other audited build'));
  assert.equal(verifyLauncherExecutable(otherExe, pinPath), other);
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
