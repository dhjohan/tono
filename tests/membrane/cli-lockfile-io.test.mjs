/**
 * Lockfile durability IO coverage (Phase G review remediation;
 * `docs/tier2-os-sandbox-spec.md` §7 approval replacement).
 *
 * The ordering tests inject a recording filesystem double so the durability
 * sequence — swap-target fsync before the rename, parent-directory fsync after
 * the rename on POSIX — is verified deterministically on every platform. The
 * mutex tests use the real filesystem with an injected retry budget. These are
 * local durability tests: they prove the replacement ordering and the
 * fail-closed mutex, not crash recovery on a real device.
 */

import assert from 'node:assert/strict';
import {
  closeSync,
  existsSync,
  linkSync,
  mkdtempSync,
  openSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

import {
  realLockfileIo,
  withApprovalLock,
  writeLockfileAtomically,
} from '../../scripts/cli/lockfile-io.mjs';

/**
 * Build a recording double over the real filesystem. Every mutating call is
 * delegated so the final lockfile state is real and observable; `fsyncSync`
 * is recorded but not delegated, because a directory-handle fsync is not a
 * supported operation on every platform and the ordering proof does not need
 * the syscall to succeed.
 *
 * @param {Array<['mkdtemp', string] | ['open', string, string] | ['write', number, string] | ['fsync', number, string] | ['close', number] | ['rename', string, string] | ['rm', string]>} calls
 * @param {Map<number, string>} openPaths
 * @returns {import('../../scripts/cli/lockfile-io.mjs').LockfileIo}
 */
function recordingIo(calls, openPaths) {
  return {
    mkdtempSync: (prefix) => {
      const path = realLockfileIo.mkdtempSync(prefix);
      calls.push(['mkdtemp', path]);
      return path;
    },
    openSync: (path, flags, mode) => {
      const descriptor = realLockfileIo.openSync(path, flags, mode);
      openPaths.set(descriptor, path);
      calls.push(['open', path, flags]);
      return descriptor;
    },
    writeFileSync: (descriptor, data) => {
      calls.push(['write', descriptor, data]);
      realLockfileIo.writeFileSync(descriptor, data);
    },
    fsyncSync: (descriptor) => {
      calls.push(['fsync', descriptor, openPaths.get(descriptor) ?? 'unknown']);
    },
    closeSync: (descriptor) => {
      calls.push(['close', descriptor]);
      // The OS may reuse a descriptor number after close, so the fd-to-path
      // mapping tracks only currently open descriptors.
      openPaths.delete(descriptor);
      realLockfileIo.closeSync(descriptor);
    },
    renameSync: (from, to) => {
      calls.push(['rename', from, to]);
      realLockfileIo.renameSync(from, to);
    },
    rmSync: (path, options) => {
      calls.push(['rm', path]);
      realLockfileIo.rmSync(path, options);
    },
  };
}

test('the atomic replacement fsyncs the swap target before the rename and the directory after it', () => {
  const directory = mkdtempSync(join(tmpdir(), 'tono-lockio-linux-'));
  try {
    const lockPath = join(directory, 'membrane.lock');
    /** @type {Parameters<typeof recordingIo>[0]} */
    const calls = [];
    /** @type {Map<number, string>} */
    const openPaths = new Map();
    writeLockfileAtomically(lockPath, 'lockfile-text-v1\n', {
      io: recordingIo(calls, openPaths),
      platform: 'linux',
    });

    // The replacement is real and exact on disk.
    assert.equal(readFileSync(lockPath, 'utf8'), 'lockfile-text-v1\n');
    assert.deepEqual(
      readdirSync(directory).filter((name) => name.startsWith('.membrane-lock-')),
      [],
      'no temporary directory may outlive the replacement',
    );

    const renameIndex = calls.findIndex((call) => call[0] === 'rename');
    assert.ok(renameIndex >= 0, 'the replacement must rename into place');

    // The swap-target file is written and fsynced before the rename.
    const writeIndex = calls.findIndex((call) => call[0] === 'write');
    assert.ok(writeIndex >= 0 && writeIndex < renameIndex);
    const swapTargetFsync = calls.find(
      (call) =>
        call[0] === 'fsync' &&
        call[2] !== directory &&
        String(call[2]).endsWith('replacement.lock'),
    );
    assert.ok(swapTargetFsync !== undefined, 'the swap-target file must be fsynced');
    assert.ok(
      calls.indexOf(swapTargetFsync) < renameIndex,
      'the swap-target fsync must precede the rename',
    );

    // The containing directory is opened, fsynced, and closed after the rename.
    const directoryOpenIndex = calls.findIndex(
      (call) => call[0] === 'open' && call[1] === directory,
    );
    assert.ok(directoryOpenIndex > renameIndex, 'the directory must be opened after the rename');
    const directoryFsync = calls.find((call) => call[0] === 'fsync' && call[2] === directory);
    assert.ok(directoryFsync !== undefined, 'the directory must be fsynced');
    assert.ok(
      calls.indexOf(directoryFsync) > renameIndex,
      'the directory fsync must follow the rename',
    );
    // Every opened descriptor is closed (descriptor numbers may be reused by
    // the OS, so this is a sequence invariant, not a per-number count).
    assert.equal(
      calls.filter((call) => call[0] === 'close').length,
      calls.filter((call) => call[0] === 'open').length,
      'every opened descriptor must be closed',
    );
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test('the atomic replacement skips the directory fsync on win32 as a recorded platform limitation', () => {
  const directory = mkdtempSync(join(tmpdir(), 'tono-lockio-win32-'));
  try {
    const lockPath = join(directory, 'membrane.lock');
    /** @type {Parameters<typeof recordingIo>[0]} */
    const calls = [];
    /** @type {Map<number, string>} */
    const openPaths = new Map();
    writeLockfileAtomically(lockPath, 'lockfile-text-v2\n', {
      io: recordingIo(calls, openPaths),
      platform: 'win32',
    });
    assert.equal(readFileSync(lockPath, 'utf8'), 'lockfile-text-v2\n');

    // No directory open/fsync at all: the win32 branch records the limitation
    // instead of attempting an unsupported syscall.
    assert.equal(
      calls.some((call) => call[0] === 'open' && call[1] === directory),
      false,
      'win32 must not open the containing directory',
    );
    assert.equal(
      calls.some((call) => call[0] === 'fsync' && call[2] === directory),
      false,
      'win32 must not fsync the containing directory',
    );
    // The swap-target fsync still precedes the rename.
    const renameIndex = calls.findIndex((call) => call[0] === 'rename');
    const swapTargetFsync = calls.findIndex(
      (call) => call[0] === 'fsync' && String(call[2]).endsWith('replacement.lock'),
    );
    assert.ok(swapTargetFsync >= 0 && swapTargetFsync < renameIndex);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test('a pre-positioned hardlink at the approval mutex fails closed and is never overwritten', () => {
  const directory = mkdtempSync(join(tmpdir(), 'tono-lockio-mutex-'));
  try {
    const lockPath = join(directory, 'membrane.lock');
    const mutexPath = `${lockPath}.approval-mutex`;
    const canaryPath = join(directory, 'canary.txt');
    writeFileSync(canaryPath, 'canary-content-must-survive');
    // The mutex path is pre-positioned as a hardlink to unrelated content. A
    // failing approval must not follow, truncate, or remove it.
    linkSync(canaryPath, mutexPath);

    assert.throws(
      () => withApprovalLock(lockPath, () => 'must-not-run', { attempts: 5, delayMs: 1 }),
      /timed out waiting for the approval mutex/,
    );
    assert.equal(readFileSync(canaryPath, 'utf8'), 'canary-content-must-survive');
    assert.equal(readFileSync(mutexPath, 'utf8'), 'canary-content-must-survive');
    assert.ok(existsSync(mutexPath), 'the pre-positioned mutex path must survive the failure');
    assert.equal(existsSync(lockPath), false, 'a failed approval writes no lockfile');
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test('a held approval mutex blocks entry and its release admits the operation exactly once', () => {
  const directory = mkdtempSync(join(tmpdir(), 'tono-lockio-serial-'));
  try {
    const lockPath = join(directory, 'membrane.lock');
    const mutexPath = `${lockPath}.approval-mutex`;

    // Hold the mutex from outside the CLI, as a concurrent approval process
    // would: entry fails closed within the injected budget.
    const holderDescriptor = openSync(mutexPath, 'wx', 0o600);
    assert.throws(
      () => withApprovalLock(lockPath, () => 'must-not-run', { attempts: 5, delayMs: 1 }),
      /timed out waiting for the approval mutex/,
    );
    closeSync(holderDescriptor);
    rmSync(mutexPath, { force: true });

    // Released: the operation runs, and the mutex is removed afterwards.
    const result = withApprovalLock(lockPath, () => 'ran');
    assert.equal(result, 'ran');
    assert.equal(existsSync(mutexPath), false, 'the mutex must be released after the operation');
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});
