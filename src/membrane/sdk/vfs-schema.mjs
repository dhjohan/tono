/**
 * Guest SDK virtual filesystem payload schemas (`docs/guest-sdk-core.md` §5).
 *
 * Pure payload validation: no disk IO, no host objects, no path normalization. Every
 * validator takes plain data, returns a deeply frozen clone, never mutates or freezes
 * the caller's input, and fails with a structured `SchemaError` at stage `sdk`. Scope
 * approval is a durable policy decision and fails with the frozen wire code instead.
 */

import { deepFreeze } from '../manifest/canonical-json.mjs';
import { sdkFail } from '../schema-error.mjs';
import { isWindowsDeviceSegment } from '../windows-paths.mjs';
import { wireDenial } from './errors.mjs';
import { isPlainObject, readSdkPayloadObject } from './json-payload.mjs';

/**
 * @typedef {Object} ValidatedVfsOperation
 * @property {string} op
 * @property {string} scope
 * @property {string} path
 * @property {number} instanceEpoch
 */

export const VFS_OPERATIONS = Object.freeze(['readFile', 'writeFile', 'stat', 'mkdir', 'delete']);

const VFS_OPERATION_SET = new Set(VFS_OPERATIONS);
const VFS_SCOPE_TOKENS = Object.freeze(['$WORKSPACE', '$STATE']);
const VFS_SCOPE_SET = new Set(VFS_SCOPE_TOKENS);
const VFS_OPERATION_KEYS = new Set(['op', 'scope', 'path', 'instanceEpoch']);
const READ_OPERATIONS = new Set(['readFile', 'stat']);
const WRITE_OPERATIONS = new Set(['writeFile', 'mkdir', 'delete']);
// Operations whose target could clobber the mounted plugin entry file.
const ENTRY_OVERWRITING_OPERATIONS = new Set(['writeFile', 'delete']);
const ENTRY_EXTENSION_PATTERN = /\.(?:mjs|cjs)$/i;
const DRIVE_SEGMENT_PATTERN = /^[A-Za-z]:$/;

/**
 * @param {Record<string, unknown>} record
 * @param {Set<string>} allowedKeys
 * @param {string} field
 */
function checkClosedKeys(record, allowedKeys, field) {
  for (const key of Object.keys(record)) {
    if (!allowedKeys.has(key)) {
      throw sdkFail(`${field}.${key}`, 'is not a permitted field', key);
    }
  }
}

/**
 * @param {Record<string, unknown>} record
 * @param {Set<string>} requiredKeys
 * @param {string} field
 */
function checkRequiredKeys(record, requiredKeys, field) {
  for (const key of requiredKeys) {
    if (!(key in record)) {
      throw sdkFail(`${field}.${key}`, 'is required', undefined);
    }
  }
}

/**
 * Detect C0 control characters without a control-character regular expression, which the
 * lint configuration forbids.
 *
 * @param {string} value
 * @returns {boolean}
 */
function hasControlCharacters(value) {
  for (let index = 0; index < value.length; index += 1) {
    if (value.charCodeAt(index) <= 0x1f) {
      return true;
    }
  }
  return false;
}

/**
 * @param {unknown} value
 * @param {string} field
 * @returns {number}
 */
function readPositiveInteger(value, field) {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < 1) {
    throw sdkFail(field, 'must be a positive integer', value);
  }
  return value;
}

/**
 * @param {unknown} value
 * @returns {string}
 */
function readVfsOperation(value) {
  if (typeof value !== 'string' || !VFS_OPERATION_SET.has(value)) {
    throw sdkFail('op', `must be one of: ${VFS_OPERATIONS.join(', ')}`, value);
  }
  return value;
}

/**
 * @param {unknown} value
 * @returns {string}
 */
function readVfsScope(value) {
  if (typeof value !== 'string' || !VFS_SCOPE_SET.has(value)) {
    throw sdkFail('scope', `must be one of: ${VFS_SCOPE_TOKENS.join(', ')}`, value);
  }
  return value;
}

/**
 * Validate one relative POSIX VFS path with the manifest entry segment rules: no empty,
 * current, or parent segments, no absolute, backslash, UNC, or drive-letter form, and no
 * control characters. Leading `./` is rejected as a current segment, never normalized.
 *
 * @param {unknown} value
 * @param {string} field
 * @returns {string}
 */
function readVfsPath(value, field) {
  if (typeof value !== 'string' || value.length === 0) {
    throw sdkFail(field, 'must be a non-empty relative POSIX path', value);
  }
  if (hasControlCharacters(value)) {
    throw sdkFail(field, 'must not contain control characters', value);
  }
  if (value.includes('\\')) {
    throw sdkFail(field, 'must not contain backslashes', value);
  }
  if (value.startsWith('/')) {
    throw sdkFail(field, 'must be a relative path, not an absolute path', value);
  }
  const segments = value.split('/');
  if (DRIVE_SEGMENT_PATTERN.test(segments[0])) {
    throw sdkFail(field, 'must be a relative POSIX path, not a Windows drive path', value);
  }
  for (const segment of segments) {
    if (segment === '' || segment === '.' || segment === '..') {
      throw sdkFail(field, 'must not contain empty, current, or parent segments', value);
    }
    if (segment.includes(':') || segment.endsWith('.') || segment.endsWith(' ')) {
      throw sdkFail(
        field,
        'must not contain Windows drive, alternate-data-stream, trailing-dot, or trailing-space segments',
        value,
      );
    }
    if (isWindowsDeviceSegment(segment)) {
      throw sdkFail(field, 'must not contain a Windows device-name segment', value);
    }
  }
  return value;
}

/**
 * Refuse entry-shaped targets for the operations that could clobber the mounted plugin
 * entry. This validator cannot see the mounted manifest, and a manifest entry always
 * ends in `.mjs` or `.cjs`, so every entry-shaped path is refused for those operations:
 * no self-overwrite, failed closed. Reading an entry-shaped path stays valid.
 *
 * @param {string} path
 * @param {string} op
 */
function assertNotEntryShape(path, op) {
  if (ENTRY_EXTENSION_PATTERN.test(path)) {
    throw sdkFail(
      'path',
      `must not target an entry-shaped path for ${op} (no self-overwrite)`,
      path,
    );
  }
}

/**
 * Validate one VFS operation payload. Returns a deeply frozen clone in canonical field
 * order; the path is validated, never normalized, and no disk IO occurs.
 *
 * @param {unknown} value
 * @returns {ValidatedVfsOperation}
 */
export function validateVfsOperation(value) {
  const payload = readSdkPayloadObject(value, 'vfs operation');
  checkClosedKeys(payload, VFS_OPERATION_KEYS, 'vfs operation');
  checkRequiredKeys(payload, VFS_OPERATION_KEYS, 'vfs operation');

  const op = readVfsOperation(payload.op);
  const scope = readVfsScope(payload.scope);
  const path = readVfsPath(payload.path, 'path');
  if (ENTRY_OVERWRITING_OPERATIONS.has(op)) {
    assertNotEntryShape(path, op);
  }
  const instanceEpoch = readPositiveInteger(payload.instanceEpoch, 'instanceEpoch');

  /** @type {ValidatedVfsOperation} */
  const operation = { op, scope, path, instanceEpoch };
  return /** @type {ValidatedVfsOperation} */ (deepFreeze(operation));
}

/**
 * Read one scope grant array out of the manifest `fs` group. A malformed or absent group
 * grants nothing: the return value is `null` and the caller must deny.
 *
 * @param {unknown} manifestFs
 * @param {string} grantKey
 * @returns {string[] | null}
 */
function readScopeGrants(manifestFs, grantKey) {
  if (!isPlainObject(manifestFs)) {
    return null;
  }
  const list = manifestFs[grantKey];
  if (!Array.isArray(list)) {
    return null;
  }
  /** @type {string[]} */
  const scopes = [];
  for (const item of list) {
    if (typeof item !== 'string') {
      return null;
    }
    scopes.push(item);
  }
  return scopes;
}

/**
 * Check one VFS scope against the approved manifest `fs` group. Reading operations
 * (`readFile`, `stat`) require the scope inside `fs.read`; mutating operations
 * (`writeFile`, `mkdir`, `delete`) require it inside `fs.write`. A scope outside the
 * approved arrays is a durable `E_CAP_DENIED` denial, never a validation error.
 *
 * @param {string} scope
 * @param {string} operation
 * @param {unknown} manifestFs
 * @returns {void}
 */
export function assertVfsScopeAllowed(scope, operation, manifestFs) {
  const grantKey = READ_OPERATIONS.has(operation)
    ? 'read'
    : WRITE_OPERATIONS.has(operation)
      ? 'write'
      : null;
  if (grantKey === null) {
    throw wireDenial('E_CAP_DENIED', 'fs', 'operation is not a known VFS operation', operation);
  }
  const grants = readScopeGrants(manifestFs, grantKey);
  if (grants === null || !grants.includes(scope)) {
    throw wireDenial(
      'E_CAP_DENIED',
      'fs',
      `scope is not approved for ${grantKey} via ${operation}`,
      scope,
    );
  }
}
