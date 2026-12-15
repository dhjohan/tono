import { createHash } from 'node:crypto';

import { schemaFail, SchemaError } from '../schema-error.mjs';

/**
 * @typedef {'manifest' | 'lockfile' | 'rpc'} CanonicalStage
 * @typedef {string | Uint8Array} DigestInput
 */

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const MAX_DEPTH = 32;
// Valid array indices are 0 .. 2**32 - 2; 2**32 - 1 is the `length` sentinel, not an index.
const MAX_ARRAY_INDEX = 2 ** 32 - 1;

/**
 * @param {unknown} value
 * @returns {value is Record<string, unknown>}
 */
/**
 * Whether `value` is a plain object with `Object.prototype` as its prototype. The
 * structural form of the boundary rule that no host object crosses: class instances,
 * `Map`, `Set`, `Buffer`, sockets, streams, timers, and `Object.create(null)` values are
 * all rejected by this predicate. Shared by every layer that reads a container at a
 * trust boundary (`rpc` frames and payloads, manifest and lockfile data, SDK payloads).
 *
 * @param {unknown} value
 * @returns {value is Record<string, unknown>}
 */
export function isPlainObject(value) {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return false;
  }
  return Object.getPrototypeOf(value) === Object.prototype;
}

/**
 * @param {unknown} value
 * @returns {boolean}
 */
function isArray(value) {
  return Array.isArray(value);
}

/**
 * A canonical array index is the shortest decimal spelling of an integer in
 * `0 .. 2**32 - 2`, so keys like `01`, `1e3`, `-1`, or `4294967295` are not indices.
 *
 * @param {string} key
 * @returns {boolean}
 */
function isCanonicalArrayIndex(key) {
  if (key.length === 0) {
    return false;
  }
  const index = Number(key);
  return Number.isInteger(index) && index >= 0 && index < MAX_ARRAY_INDEX && String(index) === key;
}

/**
 * C0 control characters are U+0000 through U+001F. Checked by char code, not by regex.
 *
 * @param {string} key
 * @returns {boolean}
 */
function hasC0ControlCharacter(key) {
  for (let index = 0; index < key.length; index += 1) {
    if (key.charCodeAt(index) <= 0x1f) {
      return true;
    }
  }
  return false;
}

/**
 * @param {string} value
 * @returns {boolean}
 */
function hasUnpairedSurrogate(value) {
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = value.charCodeAt(index + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) {
        return true;
      }
      index += 1;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return true;
    }
  }
  return false;
}

/**
 * @param {unknown[]} value
 * @param {CanonicalStage} stage
 * @param {string} field
 * @param {number} depth
 */
function assertPlainArray(value, stage, field, depth) {
  if (Object.getPrototypeOf(value) !== Array.prototype) {
    throw schemaFail(
      stage,
      field,
      'must be a plain array with Array.prototype as its prototype',
      value,
    );
  }
  let indexCount = 0;
  for (const key of Reflect.ownKeys(value)) {
    if (key === 'length') {
      continue;
    }
    if (typeof key === 'symbol') {
      throw schemaFail(stage, field, 'must not contain symbol-keyed properties', key);
    }
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (descriptor === undefined) {
      throw schemaFail(stage, field, 'own property must have a descriptor', key);
    }
    if (descriptor.get !== undefined || descriptor.set !== undefined) {
      throw schemaFail(
        stage,
        field,
        `property ${JSON.stringify(key)} must be a data property, not an accessor`,
        key,
      );
    }
    if (!descriptor.enumerable) {
      throw schemaFail(stage, field, `property ${JSON.stringify(key)} must be enumerable`, key);
    }
    if (!isCanonicalArrayIndex(key)) {
      throw schemaFail(
        stage,
        field,
        `must not have the non-index own property ${JSON.stringify(key)}`,
        key,
      );
    }
    indexCount += 1;
  }
  if (indexCount !== value.length) {
    throw schemaFail(
      stage,
      field,
      `must be a dense array of ${value.length} elements`,
      `${indexCount} index properties present`,
    );
  }
  for (let index = 0; index < value.length; index += 1) {
    assertJsonSafeValue(value[index], stage, `${field}[${index}]`, depth + 1);
  }
}

/**
 * @param {Record<string, unknown>} record
 * @param {CanonicalStage} stage
 * @param {string} field
 * @param {number} depth
 */
function assertPlainObject(record, stage, field, depth) {
  for (const key of Reflect.ownKeys(record)) {
    if (typeof key === 'symbol') {
      throw schemaFail(stage, field, 'must not contain symbol-keyed properties', key);
    }
    const descriptor = Object.getOwnPropertyDescriptor(record, key);
    if (descriptor === undefined) {
      throw schemaFail(stage, field, 'own property must have a descriptor', key);
    }
    if (descriptor.get !== undefined || descriptor.set !== undefined) {
      throw schemaFail(
        stage,
        field,
        `property ${JSON.stringify(key)} must be a data property, not an accessor`,
        key,
      );
    }
    if (!descriptor.enumerable) {
      throw schemaFail(stage, field, `property ${JSON.stringify(key)} must be enumerable`, key);
    }
    if (FORBIDDEN_KEYS.has(key)) {
      throw schemaFail(stage, field, `must not contain the key ${key}`, key);
    }
    if (hasC0ControlCharacter(key)) {
      throw schemaFail(
        stage,
        field,
        `key ${JSON.stringify(key)} must not contain C0 control characters`,
        key,
      );
    }
    if (hasUnpairedSurrogate(key)) {
      throw schemaFail(stage, field, 'keys must not contain unpaired surrogates', key);
    }
  }
  for (const key of Object.keys(record)) {
    assertJsonSafeValue(record[key], stage, `${field}.${key}`, depth + 1);
  }
}

/**
 * @param {unknown} value
 * @param {CanonicalStage} stage
 * @param {string} field
 * @param {number} depth
 */
function assertJsonSafeValue(value, stage, field, depth) {
  if (depth > MAX_DEPTH) {
    throw new SchemaError(
      'E_SCHEMA_INVALID',
      stage,
      `${field} nesting depth must be <= ${MAX_DEPTH}`,
      `deeper than ${MAX_DEPTH}`,
    );
  }
  if (value === null) {
    return;
  }
  switch (typeof value) {
    case 'boolean':
      return;
    case 'string':
      if (hasUnpairedSurrogate(value)) {
        throw schemaFail(stage, field, 'strings must not contain unpaired surrogates', value);
      }
      return;
    case 'number': {
      if (!Number.isFinite(value)) {
        throw schemaFail(stage, field, 'numbers must be finite', value);
      }
      return;
    }
    case 'undefined':
    case 'function':
    case 'symbol':
    case 'bigint': {
      throw schemaFail(stage, field, 'must be a JSON-safe value', value);
    }
    default:
      break;
  }
  if (isArray(value)) {
    assertPlainArray(/** @type {unknown[]} */ (value), stage, field, depth);
    return;
  }
  if (isPlainObject(value)) {
    assertPlainObject(value, stage, field, depth);
    return;
  }
  throw schemaFail(stage, field, 'must be a plain object or array', value);
}

/**
 * Reject any value that cannot cross the boundary as plain JSON data: functions, symbols,
 * undefined, bigint, non-finite numbers, non-plain prototypes, forbidden prototype keys,
 * C0 control characters in keys, sparse arrays, arrays with extra own properties, accessor
 * properties, non-enumerable own properties, and nesting deeper than 32 levels. Frozen,
 * sealed, and non-writable enumerable data properties are allowed. Applied recursively.
 * Throws a structured `E_SCHEMA_INVALID`.
 *
 * @param {unknown} value
 * @param {CanonicalStage} stage
 */
export function assertJsonSafe(value, stage) {
  assertJsonSafeValue(value, stage, 'value', 1);
}

/**
 * Compare two strings by UTF-16 code unit order.
 *
 * @param {string} a
 * @param {string} b
 * @returns {number}
 */
function compareUtf16CodeUnits(a, b) {
  if (a < b) {
    return -1;
  }
  if (a > b) {
    return 1;
  }
  return 0;
}

/**
 * Serialize one pre-validated JSON-safe value to canonical bytes. Object members are
 * emitted directly from keys sorted by UTF-16 code unit; no intermediate JavaScript
 * object is rebuilt, so integer-index-like keys keep string ordering instead of falling
 * into JavaScript numeric property order.
 *
 * @param {unknown} value
 * @returns {string}
 */
function serializeCanonical(value) {
  if (value === null) {
    return 'null';
  }
  if (typeof value === 'boolean') {
    return value ? 'true' : 'false';
  }
  if (typeof value === 'number') {
    // Pre-validated finite number; JSON.stringify(-0) is '0' and large magnitudes use
    // exponent form, both deterministic.
    return JSON.stringify(value);
  }
  if (typeof value === 'string') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    /** @type {string[]} */
    const parts = [];
    for (let index = 0; index < value.length; index += 1) {
      parts.push(serializeCanonical(value[index]));
    }
    return `[${parts.join(',')}]`;
  }
  const record = /** @type {Record<string, unknown>} */ (value);
  const keys = Object.keys(record).sort(compareUtf16CodeUnits);
  /** @type {string[]} */
  const parts = [];
  for (const key of keys) {
    parts.push(`${JSON.stringify(key)}:${serializeCanonical(record[key])}`);
  }
  return `{${parts.join(',')}}`;
}

/**
 * Serialize a JSON-safe value to canonical bytes: object keys sorted ascending (UTF-16
 * code unit order), no whitespace. Deterministic across key insertion order and across
 * JavaScript integer-key property ordering. The value is checked first, so no non-JSON
 * value can be serialized.
 *
 * @param {unknown} value
 * @param {CanonicalStage} [stage]
 * @returns {string}
 */
export function canonicalJsonStringify(value, stage = 'manifest') {
  assertJsonSafe(value, stage);
  return serializeCanonical(value);
}

/**
 * @param {unknown} value
 * @returns {unknown}
 */
function cloneValue(value) {
  if (Array.isArray(value)) {
    const copy = new Array(value.length);
    for (let index = 0; index < value.length; index += 1) {
      copy[index] = cloneValue(value[index]);
    }
    return copy;
  }
  if (isPlainObject(value)) {
    const copy = {};
    for (const key of Object.keys(value)) {
      // defineProperty instead of raw assignment so a key can never trigger the
      // `__proto__` setter on the fresh object.
      Object.defineProperty(copy, key, {
        value: cloneValue(value[key]),
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
    return copy;
  }
  return value;
}

/**
 * Deep clone a JSON-safe value into fresh plain objects and arrays. The input is checked
 * with `assertJsonSafe` first, so invalid values throw the same structured
 * `E_SCHEMA_INVALID` failures. Mutating the returned clone never changes the source.
 *
 * @param {unknown} value
 * @param {CanonicalStage} [stage]
 * @returns {unknown}
 */
export function cloneJsonValue(value, stage = 'manifest') {
  assertJsonSafe(value, stage);
  return cloneValue(value);
}

/**
 * Deeply freeze a JSON-shaped value. Arrays and plain objects are frozen recursively;
 * scalars pass through unchanged.
 *
 * @param {unknown} value
 * @returns {unknown}
 */
export function deepFreeze(value) {
  if (Array.isArray(value)) {
    value.forEach((item) => deepFreeze(item));
    return Object.freeze(value);
  }
  if (isPlainObject(value)) {
    /** @type {Record<string, unknown>} */
    const record = value;
    for (const key of Object.keys(record)) {
      deepFreeze(record[key]);
    }
    return Object.freeze(value);
  }
  return value;
}

/**
 * Lowercase SHA-256 hex digest of a string or byte input.
 *
 * @param {DigestInput} input
 * @returns {string}
 */
export function computeDigest(input) {
  if (typeof input !== 'string' && !(input instanceof Uint8Array)) {
    throw new TypeError('digest input must be a string or a Uint8Array');
  }
  return createHash('sha256').update(input).digest('hex');
}
