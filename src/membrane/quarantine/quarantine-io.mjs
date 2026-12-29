/**
 * Quarantine store durability IO for the `membrane` CLI and the Tier 2 launch
 * gate (`docs/trace-quarantine-cli-spec.md` §3.3, ADR 0007).
 *
 * These primitives own the crash-consistent replacement of the quarantine store
 * and the cross-process replacement mutex. The pure store core in
 * `quarantine-store.mjs` stays text/bytes in, text out; this module owns file
 * access beside the CLI entry and the Tier 2 launchers that consume the store.
 *
 * Durability recipe for one replacement, mirroring the approval lockfile
 * replacement (`docs/tier2-os-sandbox-spec.md` §7):
 *
 * 1. create a unique wrapper-owned temporary directory next to the store path,
 * 2. write the replacement and fsync the swap-target file,
 * 3. atomically rename it into place,
 * 4. fsync the containing directory so the rename itself survives a crash
 *    (POSIX only; see `fsyncParentDirectory`).
 *
 * A failure at any step propagates: the command fails closed and never reports a
 * store that was not durably replaced. A pre-positioned mutex (including a
 * symlink) is never followed, truncated, or removed by the failing process.
 */

import { randomBytes } from 'node:crypto';
import {
  closeSync,
  fsyncSync,
  linkSync,
  lstatSync,
  mkdtempSync,
  openSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { basename, dirname, join, resolve } from 'node:path';

import { parseStrictJson } from '../json/strict-json.mjs';
import { schemaFail, SchemaError } from '../schema-error.mjs';

/** Internal mutex schema; not part of the operator-facing store schema. */
export const QUARANTINE_MUTEX_SCHEMA = 'membrane.quarantine-mutex.v1';

const MUTEX_KEYS = new Set(['schema', 'ownerId', 'pid', 'acquiredAtUtc']);
const MUTEX_OWNER_ID_PATTERN = /^[0-9a-f]{32}$/;
const MUTEX_ISO_PATTERN =
  /^\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:[Zz]|[+-]\d{2}:\d{2})$/;

/**
 * @typedef {Object} QuarantineIo
 * @property {(prefix: string) => string} mkdtempSync
 * @property {(path: string, flags: string, mode?: number) => number} openSync
 * @property {(fd: number, data: string) => void} writeFileSync writes UTF-8 text
 * @property {(fd: number) => void} fsyncSync
 * @property {(fd: number) => void} closeSync
 * @property {(from: string, to: string) => void} renameSync
 * @property {(path: string, options: { recursive: boolean, force: boolean }) => void} rmSync
 */

/** @type {QuarantineIo} */
export const realQuarantineIo = Object.freeze({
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
 * Directory fsync is a POSIX durability step. Windows has no directory-fsync
 * semantic (`FlushFileBuffers` on a directory handle fails with `EPERM`, verified
 * on the retained Windows target), so on win32 the rename's durability rests on
 * the filesystem's metadata journaling. That is a recorded platform limitation,
 * not a swallowed error: on every other platform any fsync failure propagates
 * and fails the replacement closed.
 *
 * @param {string} directoryPath
 * @param {QuarantineIo} io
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
 * Write quarantine store text atomically next to its target: a crash mid-write
 * must never leave a truncated store behind, and a crash after the rename must
 * not lose the rename itself. The swap-target file is fsynced before the rename;
 * the containing directory is fsynced after it on POSIX platforms.
 *
 * @param {string} storePath
 * @param {string} storeText
 * @param {{ io?: QuarantineIo, platform?: string }} [options]
 * @returns {void}
 */
export function writeQuarantineAtomically(storePath, storeText, options = {}) {
  const io = options.io ?? realQuarantineIo;
  const platform = options.platform ?? process.platform;
  const temporaryDirectory = io.mkdtempSync(join(dirname(storePath), '.membrane-quarantine-'));
  const temporaryPath = join(temporaryDirectory, 'quarantine.json');
  let descriptor = -1;
  try {
    descriptor = io.openSync(temporaryPath, 'wx', 0o600);
    io.writeFileSync(descriptor, storeText);
    io.fsyncSync(descriptor);
    io.closeSync(descriptor);
    descriptor = -1;
    io.renameSync(temporaryPath, storePath);
    fsyncParentDirectory(dirname(storePath), io, platform);
  } finally {
    if (descriptor >= 0) {
      io.closeSync(descriptor);
    }
    io.rmSync(temporaryDirectory, { recursive: true, force: true });
  }
}

/**
 * Resolve the store path for locking and replacement. A symlink or non-regular
 * store is refused rather than followed; a missing store resolves through its
 * real parent directory so two spellings of the same not-yet-created store share
 * one mutex. A missing parent is an integrity mismatch: a configured store whose
 * directory is unavailable must fail closed, not silently become an empty set.
 *
 * @param {string} storePath
 * @returns {string}
 */
export function resolveQuarantineStorePath(storePath) {
  const absolute = resolve(storePath);
  let stat;
  try {
    stat = lstatSync(absolute);
  } catch (error) {
    if (!(error instanceof Error && 'code' in error && error.code === 'ENOENT')) {
      throw error;
    }
    let parentRealPath;
    try {
      parentRealPath = realpathSync.native(dirname(absolute));
    } catch (parentError) {
      if (parentError instanceof Error && 'code' in parentError && parentError.code === 'ENOENT') {
        throw new SchemaError(
          'E_INTEGRITY_MISMATCH',
          'lockfile',
          'quarantine store parent directory must exist',
          'missing parent directory',
        );
      }
      throw parentError;
    }
    return join(parentRealPath, basename(absolute));
  }
  if (stat.isSymbolicLink()) {
    throw schemaFail(
      'lockfile',
      'quarantine store',
      'must not be a symbolic link',
      'symbolic link',
    );
  }
  if (!stat.isFile()) {
    throw schemaFail(
      'lockfile',
      'quarantine store',
      'must be a regular file',
      'not a regular file',
    );
  }
  return realpathSync.native(absolute);
}

/**
 * Read the quarantine store text, or `null` when the store is absent in an
 * existing parent directory. A symlink, non-regular file, unreadable file, or
 * missing parent directory refuses closed with `E_SCHEMA_INVALID` at stage
 * `lockfile`; an empty file is malformed, not an empty store.
 *
 * @param {string} storePath
 * @returns {string | null}
 */
export function readQuarantineStoreTextOrNull(storePath) {
  const absolute = resolve(storePath);
  let stat;
  try {
    stat = lstatSync(absolute);
  } catch (error) {
    if (!(error instanceof Error && 'code' in error && error.code === 'ENOENT')) {
      throw new SchemaError(
        'E_SCHEMA_INVALID',
        'lockfile',
        'quarantine store must be readable',
        'path cannot be inspected',
      );
    }
    let parentExists = true;
    try {
      lstatSync(dirname(absolute));
    } catch (parentError) {
      if (parentError instanceof Error && 'code' in parentError && parentError.code === 'ENOENT') {
        parentExists = false;
      } else {
        throw new SchemaError(
          'E_SCHEMA_INVALID',
          'lockfile',
          'quarantine store must be readable',
          'path cannot be inspected',
        );
      }
    }
    if (!parentExists) {
      throw new SchemaError(
        'E_SCHEMA_INVALID',
        'lockfile',
        'quarantine store parent directory must exist',
        'missing parent directory',
      );
    }
    return null;
  }
  if (stat.isSymbolicLink()) {
    throw schemaFail(
      'lockfile',
      'quarantine store',
      'must not be a symbolic link',
      'symbolic link',
    );
  }
  if (!stat.isFile()) {
    throw schemaFail(
      'lockfile',
      'quarantine store',
      'must be a regular file',
      'not a regular file',
    );
  }
  try {
    return readFileSync(absolute, 'utf8');
  } catch {
    throw new SchemaError(
      'E_SCHEMA_INVALID',
      'lockfile',
      'quarantine store must be readable',
      'read failed',
    );
  }
}

/**
 * @returns {string}
 */
function createMutexPayload() {
  return JSON.stringify({
    schema: QUARANTINE_MUTEX_SCHEMA,
    ownerId: randomBytes(16).toString('hex'),
    pid: process.pid,
    acquiredAtUtc: new Date().toISOString(),
  });
}

/**
 * @param {unknown} value
 * @returns {boolean}
 */
function isValidMutexRecord(value) {
  if (typeof value !== 'string' || value.length === 0 || value.length > 4096) {
    return false;
  }
  let record;
  try {
    record = parseStrictJson(value, 'lockfile');
  } catch {
    return false;
  }
  if (typeof record !== 'object' || record === null || Array.isArray(record)) {
    return false;
  }
  const keys = Object.keys(record);
  if (keys.length !== MUTEX_KEYS.size || !MUTEX_KEYS.has(/** @type {string} */ (keys[0]))) {
    return false;
  }
  for (const key of keys) {
    if (!MUTEX_KEYS.has(key)) {
      return false;
    }
  }
  return (
    record.schema === QUARANTINE_MUTEX_SCHEMA &&
    typeof record.ownerId === 'string' &&
    MUTEX_OWNER_ID_PATTERN.test(record.ownerId) &&
    typeof record.pid === 'number' &&
    Number.isInteger(record.pid) &&
    record.pid > 0 &&
    typeof record.acquiredAtUtc === 'string' &&
    MUTEX_ISO_PATTERN.test(record.acquiredAtUtc)
  );
}

/**
 * Inspect a pre-positioned mutex path. Returns the owner payload when it is a
 * regular file carrying a live owner record, `null` when the path disappeared
 * between the failed link attempt and the inspection, and throws a structured
 * `E_SCHEMA_INVALID` at stage `lockfile` for a symlink, non-regular file,
 * unreadable file, or malformed/pre-positioned record. The path is never
 * followed, truncated, or removed here.
 *
 * @param {string} mutexPath
 * @returns {string | null}
 */
function inspectMutexPath(mutexPath) {
  let stat;
  try {
    stat = lstatSync(mutexPath);
  } catch (error) {
    if (!(error instanceof Error && 'code' in error && error.code === 'ENOENT')) {
      throw error;
    }
    return null;
  }
  if (stat.isSymbolicLink()) {
    throw schemaFail(
      'lockfile',
      'quarantine mutex',
      'must not be a symbolic link',
      'symbolic link',
    );
  }
  if (!stat.isFile()) {
    throw schemaFail(
      'lockfile',
      'quarantine mutex',
      'must be a regular file',
      'not a regular file',
    );
  }
  let text;
  try {
    text = readFileSync(mutexPath, 'utf8');
  } catch {
    throw new SchemaError(
      'E_SCHEMA_INVALID',
      'lockfile',
      'quarantine mutex must be readable',
      'read failed',
    );
  }
  if (!isValidMutexRecord(text)) {
    throw schemaFail(
      'lockfile',
      'quarantine mutex',
      'must be an active owner record, not a pre-positioned or malformed mutex',
      'pre-positioned or malformed quarantine mutex',
    );
  }
  return text;
}

/**
 * @param {string} mutexPath
 * @returns {string | null}
 */
function readMutexTextOrNull(mutexPath) {
  try {
    return readFileSync(mutexPath, 'utf8');
  } catch {
    return null;
  }
}

/**
 * Serialize read/modify/write per resolved quarantine store path. The mutex is
 * published with a hard link so it never appears empty or partially written; a
 * pre-positioned symlink or malformed regular file fails closed before the
 * operation runs. The failing process never removes a mutex it did not create.
 *
 * @template T
 * @param {string} storePath
 * @param {() => T} operation
 * @param {{ attempts?: number, delayMs?: number }} [waitBudget]
 * @returns {T}
 */
export function withQuarantineLock(storePath, operation, waitBudget = {}) {
  const attempts = waitBudget.attempts ?? 1000;
  const delayMs = waitBudget.delayMs ?? 10;
  const resolvedStorePath = resolveQuarantineStorePath(storePath);
  const mutexPath = `${resolvedStorePath}.quarantine-mutex`;
  const payload = createMutexPayload();
  const sleepArray = new Int32Array(new globalThis.SharedArrayBuffer(4));

  for (let attempt = 0; attempt < attempts; attempt += 1) {
    const temporaryPath = `${mutexPath}.${randomBytes(8).toString('hex')}.tmp`;
    const descriptor = openSync(temporaryPath, 'wx', 0o600);
    let linked = false;
    try {
      try {
        writeFileSync(descriptor, payload, 'utf8');
        fsyncSync(descriptor);
      } finally {
        closeSync(descriptor);
      }
      try {
        linkSync(temporaryPath, mutexPath);
        linked = true;
      } catch (error) {
        if (!(error instanceof Error && 'code' in error && error.code === 'EEXIST')) {
          throw error;
        }
      }
    } finally {
      // This descriptor was created with 'wx', so the temporary path is always
      // this process's own file: remove it on every exit path (write/fsync
      // error, link error, EEXIST, and success alike). On success this
      // unlinks the extra hard link so the mutex keeps link count 1 and no
      // *.tmp file leaks beside the store.
      rmSync(temporaryPath, { force: true });
    }
    if (!linked) {
      // The path exists: it is either a live holder or a pre-positioned
      // poison. Inspect before waiting, and never remove a path we do not own.
      // A disappear-race with the releasing holder is retried, not failed.
      if (inspectMutexPath(mutexPath) === null) {
        continue;
      }
      globalThis.Atomics.wait(sleepArray, 0, 0, delayMs);
      continue;
    }
    try {
      return operation();
    } finally {
      // Release only our own payload. If the path was replaced underneath us,
      // leave it alone rather than removing someone else's mutex.
      if (readMutexTextOrNull(mutexPath) === payload) {
        rmSync(mutexPath, { force: true });
      }
    }
  }

  throw new SchemaError(
    'E_SCHEMA_INVALID',
    'lockfile',
    'quarantine mutex must not be pre-positioned or stale',
    'timed out waiting for the quarantine mutex',
  );
}
