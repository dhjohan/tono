/**
 * Wrapper-owned Tier 2 launch staging. Only branded one-use authorizations can
 * materialize a guest root; callers never supply a guest directory. Every file
 * is copied from the approved in-memory closure into a fresh private directory
 * with exclusive creation, eliminating caller-path symlinks/reparse points and
 * launch-time substitution from the supported wrapper path.
 */

import { lstatSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, isAbsolute, join } from 'node:path';

import { consumeTier2LaunchAuthorization } from '../host/tier2-policy-pack.mjs';
import { policyFail } from '../schema-error.mjs';

/**
 * @typedef {Object} StagedTier2Launch
 * @property {string} rootDir
 * @property {string} guestDir
 * @property {string} writableDir
 * @property {string} entryPath absolute staged entry path
 * @property {string} relativeEntryPath closure-relative POSIX entry path
 * @property {import('../host/tier2-policy-pack.mjs').Tier2LaunchAuthorization} authorization
 * @property {() => void} cleanup idempotent root disposal
 */

/**
 * Resolve the wrapper's runtime executable without following a caller-provided
 * guest path. The real canonical path is passed explicitly to the backend.
 *
 * @param {string} executable
 * @returns {string}
 */
export function canonicalTier2Runtime(executable) {
  const canonical = realpathSync.native(executable);
  if (!lstatSync(canonical).isFile()) {
    throw new Error('Tier 2 runtime executable must be a regular file');
  }
  return canonical;
}

/**
 * Require the wrapper-owned quarantine store path handed to an integrated
 * Tier 2 launch. The quarantine admission gate is mandatory on every launch:
 * a missing, empty, non-string, or relative path fails closed with
 * `E_SCHEMA_INVALID` at stage `policy` before the store is read, the
 * authorization is consumed, backend staging happens, or any spawn occurs.
 *
 * @param {unknown} value
 * @returns {string}
 */
export function requireQuarantinePath(value) {
  if (typeof value !== 'string' || value.length === 0 || !isAbsolute(value)) {
    throw policyFail('tier2 quarantine path', 'must be an absolute wrapper-owned path', value);
  }
  return value;
}

/**
 * @param {unknown} authorization
 * @param {'linux' | 'win32'} platform
 * @returns {StagedTier2Launch}
 */
export function stageTier2Launch(authorization, platform) {
  const consumed = consumeTier2LaunchAuthorization(authorization, platform);
  const rootDir = mkdtempSync(join(tmpdir(), 'tono-tier2-launch-'));
  let cleaned = false;
  const cleanup = () => {
    if (!cleaned) {
      cleaned = true;
      rmSync(rootDir, { recursive: true, force: true });
    }
  };
  try {
    const guestDir = join(rootDir, 'guest');
    const writableDir = join(rootDir, 'writable');
    mkdirSync(guestDir, { mode: 0o700 });
    mkdirSync(writableDir, { mode: 0o700 });
    for (const [relativePath, bytes] of consumed.artifactBytes) {
      const segments = relativePath.split('/');
      const destination = join(guestDir, ...segments);
      mkdirSync(dirname(destination), { recursive: true, mode: 0o700 });
      writeFileSync(destination, bytes, {
        flag: 'wx',
        mode: relativePath.endsWith('.node') ? 0o700 : 0o600,
      });
    }
    const relativeEntryPath = consumed.authorization.entryPath;
    const entryPath = join(guestDir, ...relativeEntryPath.split('/'));
    if (!lstatSync(entryPath).isFile()) {
      throw new Error('approved Tier 2 entry did not stage as a regular file');
    }
    return {
      rootDir: realpathSync.native(rootDir),
      guestDir: realpathSync.native(guestDir),
      writableDir: realpathSync.native(writableDir),
      entryPath: realpathSync.native(entryPath),
      relativeEntryPath,
      authorization: consumed.authorization,
      cleanup,
    };
  } catch (error) {
    cleanup();
    throw error;
  }
}

// Environment names that commonly carry credentials or host identity. The
// Windows launcher rejects these in `--env` as well; the wrapper refuses them
// before any spawn on either platform so a mistake fails closed before the OS
// ever sees the value.
const DENIED_NAME_PARTS = Object.freeze([
  'SECRET',
  'TOKEN',
  'PASSWORD',
  'PASSWD',
  'CREDENTIAL',
  'AUTH',
  'COOKIE',
  'SESSION',
  'PRIVATE',
  'API_KEY',
  'APIKEY',
  'ACCESS_KEY',
  'HOST',
  'USER',
  'PROFILE',
  'HOME',
  'APPDATA',
  'SYSTEMROOT',
  'WINDIR',
  'PATH',
  'TEMP',
  'TMP',
]);

const ENVIRONMENT_KEY_PATTERN = /^TIER2_[A-Z0-9_]{1,40}$/;

/**
 * Detect C0 controls, DEL, and C1 controls without a control-character regular
 * expression, which the lint configuration forbids. Mirrors the Rust launcher's
 * `is_control`.
 *
 * @param {string} text
 * @returns {boolean}
 */
function hasControlCharacters(text) {
  for (let index = 0; index < text.length; index += 1) {
    const code = text.charCodeAt(index);
    if (code <= 0x1f || (code >= 0x7f && code <= 0x9f)) {
      return true;
    }
  }
  return false;
}

/**
 * Validate explicit wrapper-supplied probe/launch environment entries. No host
 * environment is enumerated or inherited by either Tier 2 adapter.
 *
 * @param {unknown} value
 * @returns {Record<string, string>}
 */
export function readTier2Environment(value) {
  if (value === undefined) {
    return {};
  }
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw new Error('Tier 2 environment must be a plain wrapper-owned record');
  }
  const entries = Object.entries(value);
  if (entries.length > 8) {
    throw new Error('Tier 2 environment is limited to eight explicit entries');
  }
  /** @type {Record<string, string>} */
  const result = {};
  for (const [key, item] of entries) {
    if (!ENVIRONMENT_KEY_PATTERN.test(key)) {
      throw new Error(`Tier 2 environment key is not wrapper-allowlisted: ${key}`);
    }
    if (DENIED_NAME_PARTS.some((part) => key.includes(part))) {
      throw new Error(`Tier 2 environment key is not allowed: ${key}`);
    }
    if (typeof item !== 'string' || item.length > 4096 || hasControlCharacters(item)) {
      throw new Error(`Tier 2 environment value is invalid for ${key}`);
    }
    result[key] = item;
  }
  return result;
}
