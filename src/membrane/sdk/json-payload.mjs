/**
 * Shared SDK plain-JSON payload ingestion.
 *
 * Every guest SDK validator consumes caller data through this module before it
 * reads a field. The ingestion path is deliberately structural: it rejects
 * accessor properties, hidden properties, symbol-keyed properties, class
 * instances, host objects, functions, sparse arrays, and forbidden prototype
 * keys before any getter can run. Mirrors the canonical-JSON rules with the
 * `sdk` stage.
 */

import { Buffer } from 'node:buffer';

import { SchemaError, sdkFail } from '../schema-error.mjs';

const FORBIDDEN_JSON_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const MAX_JSON_DEPTH = 32;
// Valid array indices are 0 .. 2**32 - 2; 2**32 - 1 is the `length` sentinel.
const MAX_ARRAY_INDEX = 2 ** 32 - 1;

/**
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
 * Validate the structural shape of one object that is not a JSON payload clone.
 * This is the shape guard for session options and the injected transport: the
 * transport carries exactly one allowed function, so this guard checks property
 * descriptors rather than trying to serialize the whole object.
 *
 * @param {unknown} value
 * @param {string} field
 * @returns {void}
 */
export function assertPlainStructuralShape(value, field) {
  if (!isPlainObject(value)) {
    throw sdkFail(field, 'must be a plain object', value);
  }
  for (const key of Reflect.ownKeys(value)) {
    if (typeof key === 'symbol') {
      throw sdkFail(field, 'must not contain symbol-keyed properties', key);
    }
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (descriptor === undefined) {
      throw sdkFail(field, 'own property must have a descriptor', key);
    }
    if (descriptor.get !== undefined || descriptor.set !== undefined) {
      throw sdkFail(field, 'must not contain accessor properties', key);
    }
    if (!descriptor.enumerable) {
      throw sdkFail(field, 'must not contain non-enumerable properties', key);
    }
  }
}

/**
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
 * @param {string} field
 * @param {number} depth
 */
function assertSdkJsonArray(value, field, depth) {
  if (Object.getPrototypeOf(value) !== Array.prototype) {
    throw sdkFail(field, 'must be a plain array with Array.prototype as its prototype', value);
  }
  let indexCount = 0;
  for (const key of Reflect.ownKeys(value)) {
    if (key === 'length') {
      continue;
    }
    if (typeof key === 'symbol') {
      throw sdkFail(field, 'must not contain symbol-keyed properties', key);
    }
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (descriptor === undefined) {
      throw sdkFail(field, 'own property must have a descriptor', key);
    }
    if (descriptor.get !== undefined || descriptor.set !== undefined) {
      throw sdkFail(
        field,
        `property ${stringifySdkKey(key)} must be a data property, not an accessor`,
        key,
      );
    }
    if (!descriptor.enumerable) {
      throw sdkFail(field, `property ${stringifySdkKey(key)} must be enumerable`, key);
    }
    if (!isCanonicalArrayIndex(key)) {
      throw sdkFail(field, `must not have the non-index own property ${stringifySdkKey(key)}`, key);
    }
    indexCount += 1;
  }
  if (indexCount !== value.length) {
    throw sdkFail(
      field,
      `must be a dense array of ${value.length} elements`,
      `${indexCount} index properties present`,
    );
  }
  for (let index = 0; index < value.length; index += 1) {
    assertSdkJsonSafeValue(value[index], `${field}[${index}]`, depth + 1);
  }
}

/**
 * @param {Record<string, unknown>} record
 * @param {string} field
 * @param {number} depth
 */
function assertSdkJsonObject(record, field, depth) {
  for (const key of Reflect.ownKeys(record)) {
    if (typeof key === 'symbol') {
      throw sdkFail(field, 'must not contain symbol-keyed properties', key);
    }
    const descriptor = Object.getOwnPropertyDescriptor(record, key);
    if (descriptor === undefined) {
      throw sdkFail(field, 'own property must have a descriptor', key);
    }
    if (descriptor.get !== undefined || descriptor.set !== undefined) {
      throw sdkFail(
        field,
        `property ${stringifySdkKey(key)} must be a data property, not an accessor`,
        key,
      );
    }
    if (!descriptor.enumerable) {
      throw sdkFail(field, `property ${stringifySdkKey(key)} must be enumerable`, key);
    }
    if (FORBIDDEN_JSON_KEYS.has(key)) {
      throw sdkFail(field, `must not contain the key ${key}`, key);
    }
    if (hasC0ControlCharacter(key)) {
      throw sdkFail(
        field,
        `key ${stringifySdkKey(key)} must not contain C0 control characters`,
        key,
      );
    }
    if (hasUnpairedSurrogate(key)) {
      throw sdkFail(field, 'keys must not contain unpaired surrogates', key);
    }
  }
  for (const key of Object.keys(record)) {
    assertSdkJsonSafeValue(record[key], `${field}.${key}`, depth + 1);
  }
}

/**
 * @param {unknown} value
 * @param {string} field
 * @param {number} depth
 */
function assertSdkJsonSafeValue(value, field, depth) {
  if (depth > MAX_JSON_DEPTH) {
    throw sdkFail(
      field,
      `nesting depth must be <= ${MAX_JSON_DEPTH}`,
      `deeper than ${MAX_JSON_DEPTH}`,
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
        throw sdkFail(field, 'strings must not contain unpaired surrogates', value);
      }
      return;
    case 'number': {
      if (!Number.isFinite(value)) {
        throw sdkFail(field, 'numbers must be finite', value);
      }
      return;
    }
    case 'undefined':
    case 'function':
    case 'symbol':
    case 'bigint': {
      throw sdkFail(field, 'must be a JSON-safe value', value);
    }
    default:
      break;
  }
  if (Array.isArray(value)) {
    assertSdkJsonArray(value, field, depth);
    return;
  }
  if (isPlainObject(value)) {
    assertSdkJsonObject(value, field, depth);
    return;
  }
  throw sdkFail(field, 'must be a plain object or array', value);
}

/**
 * @param {unknown} value
 * @returns {unknown}
 */
function cloneSdkValue(value) {
  if (Array.isArray(value)) {
    const copy = new Array(value.length);
    for (let index = 0; index < value.length; index += 1) {
      copy[index] = cloneSdkValue(value[index]);
    }
    return copy;
  }
  if (isPlainObject(value)) {
    const copy = {};
    for (const key of Object.keys(value)) {
      // defineProperty instead of raw assignment so a key can never trigger the
      // `__proto__` setter on the fresh object.
      Object.defineProperty(copy, key, {
        value: cloneSdkValue(value[key]),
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
 * @param {unknown} value
 * @param {string} field
 * @returns {unknown}
 */
export function cloneSdkJsonValue(value, field) {
  assertSdkJsonSafeValue(value, field, 1);
  return cloneSdkValue(value);
}

/**
 * Serialize one object or array key for diagnostic text. This is the only SDK
 * caller permitted to invoke `JSON.stringify`, so all raw-stringify usage has one
 * auditable home.
 *
 * @param {string | symbol} key
 * @returns {string}
 */
export function stringifySdkKey(key) {
  return JSON.stringify(key);
}

/**
 * Byte length of one UTF-16 JavaScript string when encoded as UTF-8.
 *
 * @param {string} value
 * @returns {number}
 */
export function utf8ByteLength(value) {
  return Buffer.byteLength(value, 'utf8');
}

/**
 * UTF-8 byte length of one JSON-serializable SDK value. The value is strict-clone
 * validated before serialization; no accessor is executed and no non-JSON value
 * is accepted.
 *
 * @param {unknown} value
 * @param {string} field
 * @returns {number}
 */
export function jsonUtf8ByteLength(value, field) {
  const serialized = JSON.stringify(cloneSdkJsonValue(value, field));
  if (serialized === undefined) {
    throw sdkFail(field, 'must be a JSON-serializable value', value);
  }
  return Buffer.byteLength(serialized, 'utf8');
}

/**
 * UTF-8 byte length of one already-validated JSON value's compact serialized
 * form, exactly as the centralized serializer would emit it. Unlike
 * `jsonUtf8ByteLength` this does not clone or re-validate the value: bounded
 * preflight callers have already verified plain JSON safety, and they need the
 * exact per-value contribution (strings escaped, numbers normalized) without
 * building the whole document. This is the only SDK home for per-value
 * serialization outside the full-document measure.
 *
 * @param {unknown} value
 * @returns {number}
 */
export function jsonValueUtf8ByteLength(value) {
  const serialized = JSON.stringify(value);
  if (serialized === undefined) {
    throw new TypeError('jsonValueUtf8ByteLength requires a JSON-serializable value');
  }
  return Buffer.byteLength(serialized, 'utf8');
}

/**
 * Read one SDK payload as an owned plain-object clone. The value must be a plain
 * object, and every nested value must already cross the boundary as plain JSON
 * data. The caller's value is never mutated or frozen by this read.
 *
 * @param {unknown} value
 * @param {string} field
 * @returns {Record<string, unknown>}
 */
export function readSdkPayloadObject(value, field) {
  if (!isPlainObject(value)) {
    throw sdkFail(field, 'must be a plain object', value);
  }
  try {
    return /** @type {Record<string, unknown>} */ (cloneSdkJsonValue(value, field));
  } catch (error) {
    if (error instanceof SchemaError) {
      throw sdkFail(field, 'must contain only plain JSON data', value);
    }
    throw error;
  }
}
