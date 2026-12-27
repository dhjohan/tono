import assert from 'node:assert/strict';
import { Buffer } from 'node:buffer';
import childProcess from 'node:child_process';
import { createHash } from 'node:crypto';
import { EventEmitter } from 'node:events';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

import { tmpdir } from 'node:os';
import { join } from 'node:path';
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
import {
  launchWindowsTier2,
  runWindowsAppContainer,
} from '../../src/membrane/tier2/windows-appcontainer.mjs';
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
 * Stage a throwaway launcher binary and a matching pin file. Returns paths
 * for the mocked spawn; the fake exe is never executed.
 */
function fakeLauncherPin() {
  const dir = mkdtempSync(join(tmpdir(), 'tono-tier2-pin-'));
  const exe = join(dir, 'launcher.exe');
  const bytes = Buffer.from('fake-launcher-bytes');
  writeFileSync(exe, bytes);
  const pinPath = join(dir, 'launcher.sha256.json');
  writeFileSync(
    pinPath,
    JSON.stringify({
      schemaVersion: 2,
      algorithm: 'sha256',
      accepted: [
        { sha256: createHash('sha256').update(bytes).digest('hex'), environment: 'test fixture' },
      ],
    }),
  );
  return { exe, pinPath };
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
  // The mandatory quarantine gate requires an absolute wrapper-owned path; an
  // absent store in this existing directory is the empty set. Consent failures
  // must still refuse before the gate is consulted.
  const directory = mkdtempSync(join(tmpdir(), 'tono-tier2-consent-'));
  const quarantinePath = join(directory, 'membrane.quarantine.json');
  try {
    const approval = approved('linux');
    const missing = {
      ...packInput('linux', approval),
      lockfileText: JSON.stringify({ lockVersion: 1, entries: [] }),
    };
    await assert.rejects(launchLinuxTier2(missing, { quarantinePath }), (error) => {
      assert.ok(error instanceof SchemaError);
      assert.equal(error.code, 'E_INTEGRITY_MISMATCH');
      assert.equal(error.stage, 'lockfile');
      return true;
    });
    await assert.rejects(
      launchLinuxTier2(packInput('linux', approval, artifacts(new Uint8Array([1]))), {
        quarantinePath,
      }),
      (error) => {
        assert.ok(error instanceof SchemaError);
        assert.equal(error.code, 'E_INTEGRITY_MISMATCH');
        assert.equal(error.stage, 'policy');
        return true;
      },
    );
    await assert.rejects(launchWindowsTier2(missing, { quarantinePath }), (error) => {
      assert.ok(error instanceof SchemaError);
      assert.equal(error.code, 'E_INTEGRITY_MISMATCH');
      assert.equal(error.stage, 'lockfile');
      return true;
    });
    assert.equal(spawn.mock.callCount(), 0);
    assert.equal(spawnSync.mock.callCount(), 0);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

/**
 * @param {number} status
 */
function fakeLauncherChild(status = 0) {
  const child = Object.assign(new EventEmitter(), {
    stdout: new EventEmitter(),
    stderr: new EventEmitter(),
    /** @type {number | null} */
    exitCode: null,
    /** @type {string | null} */
    signalCode: null,
    killed: false,
    /** @param {string} [signal] */
    kill: (signal) => {
      if (child.killed) {
        return true;
      }
      child.killed = true;
      child.exitCode = status;
      setTimeout(() => child.emit('close', status, signal ?? null));
      return true;
    },
  });
  setTimeout(() => {
    child.emit('spawn');
    setTimeout(() => {
      if (child.exitCode === null) {
        child.exitCode = status;
      }
      child.emit('close', status, null);
    });
  });
  return child;
}

test('lifecycle publishes consent, start, and observed stop in order with approved identity', async (t) => {
  const approval = approved('win32');
  const pack = createTier2PolicyPack(packInput('win32', approval));
  const { exe: fakeExe, pinPath: fakePin } = fakeLauncherPin();
  const child = fakeLauncherChild();
  t.mock.method(childProcess, 'spawn', () => child);
  /** @type {Array<Record<string, unknown>>} */
  const events = [];
  const result = await runWindowsAppContainer(
    authorizeTier2Launch(pack),
    {
      launcherPath: fakeExe,
      launcherPinPath: fakePin,
      lifecycle: { instanceEpoch: 7, publish: (event) => events.push(event) },
    },
    { platform: 'win32', arch: 'x64' },
  );
  assert.equal(result.exitCode, 0);
  assert.deepEqual(
    events.map((event) => event.event),
    ['tier2_consent_granted', 'tier2_process_started', 'tier2_process_stopped'],
  );
  for (const event of events) {
    assert.equal(event.pluginId, approval.summary.pluginId);
    assert.equal(event.instanceEpoch, 7);
    assert.equal(event.approvalId, approval.summary.approvalId);
    assert.equal(event.sandboxProfileDigest, WINDOWS_APPCONTAINER_PROFILE.profileDigest);
  }
});

test('a lifecycle publisher failure terminates the child and emits no stopped evidence', async (t) => {
  const approval = approved('win32');
  const pack = createTier2PolicyPack(packInput('win32', approval));
  const { exe: fakeExe, pinPath: fakePin } = fakeLauncherPin();
  const child = fakeLauncherChild();
  t.mock.method(childProcess, 'spawn', () => child);
  /** @type {string[]} */
  const events = [];
  await assert.rejects(
    runWindowsAppContainer(
      authorizeTier2Launch(pack),
      {
        launcherPath: fakeExe,
        launcherPinPath: fakePin,
        lifecycle: {
          instanceEpoch: 1,
          publish: (event) => {
            events.push(String(event.event));
            if (event.event === 'tier2_process_started') {
              throw new Error('publisher failed');
            }
          },
        },
      },
      { platform: 'win32', arch: 'x64' },
    ),
    /publisher failed/,
  );
  assert.equal(child.killed, true);
  assert.deepEqual(events, ['tier2_consent_granted', 'tier2_process_started']);
});

test('a failed spawn rejects before any process_started event and does not kill blindly', async (t) => {
  const approval = approved('win32');
  const pack = createTier2PolicyPack(packInput('win32', approval));
  const spawnError = new Error('spawn /bin/false ENOENT');
  const child = Object.assign(new EventEmitter(), {
    stdout: new EventEmitter(),
    stderr: new EventEmitter(),
    exitCode: null,
    signalCode: null,
    killed: false,
    kill: () => {
      child.killed = true;
      return true;
    },
  });
  const { exe: fakeExe, pinPath: fakePin } = fakeLauncherPin();
  t.mock.method(childProcess, 'spawn', () => child);
  setTimeout(() => child.emit('error', spawnError));
  /** @type {string[]} */
  const events = [];
  await assert.rejects(
    runWindowsAppContainer(
      authorizeTier2Launch(pack),
      {
        launcherPath: fakeExe,
        launcherPinPath: fakePin,
        lifecycle: { instanceEpoch: 11, publish: (event) => events.push(String(event.event)) },
      },
      { platform: 'win32', arch: 'x64' },
    ),
    (error) => error === spawnError,
  );
  assert.deepEqual(events, ['tier2_consent_granted']);
  assert.equal(child.killed, false);
});

test('a child error after spawn rejects the launch and emits no process_stopped', async (t) => {
  const approval = approved('win32');
  const pack = createTier2PolicyPack(packInput('win32', approval));
  const child = Object.assign(new EventEmitter(), {
    stdout: new EventEmitter(),
    stderr: new EventEmitter(),
    /** @type {number | null} */
    exitCode: null,
    /** @type {string | null} */
    signalCode: null,
    killed: false,
    kill: () => {
      child.killed = true;
      child.exitCode = 1;
      setTimeout(() => child.emit('close', 1, null));
      return true;
    },
  });
  const { exe: fakeExe, pinPath: fakePin } = fakeLauncherPin();
  t.mock.method(childProcess, 'spawn', () => child);
  setTimeout(() => {
    child.emit('spawn');
    setTimeout(() => child.emit('error', new Error('child exploded')));
  });
  /** @type {string[]} */
  const events = [];
  await assert.rejects(
    runWindowsAppContainer(
      authorizeTier2Launch(pack),
      {
        launcherPath: fakeExe,
        launcherPinPath: fakePin,
        lifecycle: { instanceEpoch: 12, publish: (event) => events.push(String(event.event)) },
      },
      { platform: 'win32', arch: 'x64' },
    ),
    /child exploded/,
  );
  assert.deepEqual(events, ['tier2_consent_granted', 'tier2_process_started']);
});

test('a publisher failure at process_stopped fails closed', async (t) => {
  const approval = approved('win32');
  const pack = createTier2PolicyPack(packInput('win32', approval));
  const { exe: fakeExe, pinPath: fakePin } = fakeLauncherPin();
  const child = fakeLauncherChild(0);
  t.mock.method(childProcess, 'spawn', () => child);
  /** @type {string[]} */
  const events = [];
  await assert.rejects(
    runWindowsAppContainer(
      authorizeTier2Launch(pack),
      {
        launcherPath: fakeExe,
        launcherPinPath: fakePin,
        lifecycle: {
          instanceEpoch: 13,
          publish: (event) => {
            events.push(String(event.event));
            if (event.event === 'tier2_process_stopped') {
              throw new Error('stop publisher failed');
            }
          },
        },
      },
      { platform: 'win32', arch: 'x64' },
    ),
    /stop publisher failed/,
  );
  assert.deepEqual(events, [
    'tier2_consent_granted',
    'tier2_process_started',
    'tier2_process_stopped',
  ]);
});
