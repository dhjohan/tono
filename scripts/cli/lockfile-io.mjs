/**
 * Lockfile durability IO for the `membrane` CLI (Phase G review remediation).
 *
 * These primitives own the crash-consistent replacement of the approval
 * lockfile and the cross-process approval mutex. The approval core in
 * `src/membrane/cli/approval.mjs` stays pure text/bytes in, text out; file IO
 * lives here, beside the CLI entry that consumes it.
 *
 * Durability recipe for one replacement:
 *
 * 1. create a unique wrapper-owned temporary directory next to the lock path,
 * 2. write the replacement and fsync the swap-target file,
 * 3. atomically rename it into place,
 * 4. fsync the containing directory so the rename itself survives a crash
 *    (POSIX only; see `fsyncParentDirectory`).
 *
 * A failure at any step propagates: the approval fails closed and never
 * reports a lockfile that was not durably replaced.
 */

import {
  closeSync,
  fsyncSync,
  mkdtempSync,
  openSync,
  renameSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { dirname, join } from 'node:path';

/**
 * The minimal filesystem surface the durability primitives use. Production
 * binds the real `node:fs` implementations; tests may inject a recording
 * double to verify call ordering deterministically on every platform.
 *
 * @typedef {Object} LockfileIo
 * @property {(prefix: string) => string} mkdtempSync
 * @property {(path: string, flags: string, mode?: number) => number} openSync
 * @property {(fd: number, data: string) => void} writeFileSync writes UTF-8 text
 * @property {(fd: number) => void} fsyncSync
 * @property {(fd: number) => void} closeSync
 * @property {(from: string, to: string) => void} renameSync
 * @property {(path: string, options: { recursive: boolean, force: boolean }) => void} rmSync
 */

/** @type {LockfileIo} */
export const realLockfileIo = Object.freeze({
  mkdtempSync: (prefix) => mkdtempSync(prefix),
  openSync: (path, flags, mode) => openSync(path, flags, mode),
  writeFileSync: (fd, data) => writeFileSync(fd, data, 'utf8'),
  fsyncSync: (fd) => fsyncSync(fd),
  closeSync: (fd) => closeSync(fd),
  renameSync: (from, to) => renameSync(from, to),
  rmSync: (path, options) => rmSync(path, options),
});

/**
 * Persist a directory entry change by fsyncing the containing directory.
 *
 * Directory fsync is a POSIX durability step: it is what makes the rename of
 * the replacement into place survive a power loss after the file content is
 * already durable. Windows has no directory-fsync semantic — `FlushFileBuffers`
 * on a directory handle fails with `EPERM` (verified on the retained Windows
 * target) — so on win32 the rename's durability rests on the filesystem's
 * metadata journaling. That is a recorded platform limitation, not a swallowed
 * error: on every other platform any fsync failure propagates and fails the
 * approval closed.
 *
 * @param {string} directoryPath
 * @param {LockfileIo} io
 * @param {string} platform `process.platform` of the running CLI
 * @returns {void}
 */
export function fsyncParentDirectory(directoryPath, io, platform) {
  if (platform === 'win32') {
    return;
  }
  const directoryDescriptor = io.openSync(directoryPath, 'r');
  try {
    io.fsyncSync(directoryDescriptor);
  } finally {
    io.closeSync(directoryDescriptor);
  }
}

/**
 * Write lockfile text atomically next to its target: a crash mid-write must
 * never leave a truncated approval artifact behind, and a crash after the
 * rename must not lose the rename itself. The swap-target file is fsynced
 * before the rename; the containing directory is fsynced after it on POSIX
 * platforms (see `fsyncParentDirectory`).
 *
 * @param {string} lockPath
 * @param {string} lockfileText
 * @param {{ io?: LockfileIo, platform?: string }} [options]
 * @returns {void}
 */
export function writeLockfileAtomically(lockPath, lockfileText, options = {}) {
  const io = options.io ?? realLockfileIo;
  const platform = options.platform ?? process.platform;
  const temporaryDirectory = io.mkdtempSync(join(dirname(lockPath), '.membrane-lock-'));
  const temporaryPath = join(temporaryDirectory, 'replacement.lock');
  let descriptor = -1;
  try {
    descriptor = io.openSync(temporaryPath, 'wx', 0o600);
    io.writeFileSync(descriptor, lockfileText);
    io.fsyncSync(descriptor);
    io.closeSync(descriptor);
    descriptor = -1;
    io.renameSync(temporaryPath, lockPath);
    fsyncParentDirectory(dirname(lockPath), io, platform);
  } finally {
    if (descriptor >= 0) {
      io.closeSync(descriptor);
    }
    io.rmSync(temporaryDirectory, { recursive: true, force: true });
  }
}

/**
 * Serialize read/approve/replace across CLI processes. A pre-existing mutex or
 * replacement path fails closed and is never followed or overwritten.
 *
 * @template T
 * @param {string} lockPath
 * @param {() => T} operation
 * @param {{ attempts?: number, delayMs?: number }} [waitBudget] retry budget;
 *   the production default is 1000 attempts x 10ms. Tests may inject a smaller
 *   budget to verify the fail-closed mechanism deterministically.
 * @returns {T}
 */
export function withApprovalLock(lockPath, operation, waitBudget = {}) {
  const attempts = waitBudget.attempts ?? 1000;
  const delayMs = waitBudget.delayMs ?? 10;
  const mutexPath = `${lockPath}.approval-mutex`;
  const sleepArray = new Int32Array(new globalThis.SharedArrayBuffer(4));
  let descriptor = -1;
  for (let attempt = 0; attempt < attempts; attempt += 1) {
    try {
      descriptor = openSync(mutexPath, 'wx', 0o600);
      break;
    } catch (error) {
      if (!(error instanceof Error && 'code' in error && error.code === 'EEXIST')) {
        throw error;
      }
      globalThis.Atomics.wait(sleepArray, 0, 0, delayMs);
    }
  }
  if (descriptor < 0) {
    throw new Error('timed out waiting for the approval mutex');
  }
  try {
    return operation();
  } finally {
    closeSync(descriptor);
    rmSync(mutexPath, { force: true });
  }
}
