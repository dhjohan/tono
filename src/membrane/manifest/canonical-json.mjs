import { createHash } from 'node:crypto';

import { describeJsonValue, SchemaError } from '../schema-error.mjs';

/**
 * @typedef {'manifest' | 'lockfile' | 'rpc'} CanonicalStage
 * @typedef {string | Uint8Array} DigestInput
 */

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const MAX_DEPTH = 32;

/**
 * @param {unknown} value
 * @returns {value is Record<string, unknown>}
 */
function isPlainObject(value) {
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
    case 'string':
      return;
    case 'number': {
      if (!Number.isFinite(value)) {
        throw new SchemaError(
          'E_SCHEMA_INVALID',
          stage,
          `${field} numbers must be finite`,
          describeJsonValue(value),
        );
      }
      return;
    }
    case 'undefined':
    case 'function':
    case 'symbol':
    case 'bigint': {
      throw new SchemaError(
        'E_SCHEMA_INVALID',
        stage,
        `${field} must be a JSON-safe value`,
        describeJsonValue(value),
      );
    }
    default:
      break;
  }
  if (!isArray(value) && !isPlainObject(value)) {
    throw new SchemaError(
      'E_SCHEMA_INVALID',
      stage,
      `${field} must be a plain object or array`,
      describeJsonValue(value),
    );
  }
  const record = /** @type {Record<string, unknown>} */ (value);
  for (const key of Object.keys(record)) {
    if (FORBIDDEN_KEYS.has(key)) {
      throw new SchemaError(
        'E_SCHEMA_INVALID',
        stage,
        `${field} must not contain the key ${key}`,
        key,
      );
    }
    assertJsonSafeValue(record[key], stage, `${field}.${key}`, depth + 1);
  }
}

/**
 * Reject any value that cannot cross the boundary as plain JSON data: functions, symbols,
 * undefined, bigint, non-finite numbers, forbidden prototype keys, and host objects with
 * non-plain prototypes. Applied recursively. Throws a structured `E_SCHEMA_INVALID`.
 *
 * @param {unknown} value
 * @param {CanonicalStage} stage
 */
export function assertJsonSafe(value, stage) {
  assertJsonSafeValue(value, stage, 'value', 1);
}

/**
 * @param {unknown} value
 * @param {number} depth
 * @returns {unknown}
 */
function rebuild(value, depth) {
  if (Array.isArray(value)) {
    return value.map((item) => rebuild(item, depth + 1));
  }
  if (isPlainObject(value)) {
    /** @type {Record<string, unknown>} */
    const sorted = {};
    for (const key of Object.keys(value).sort()) {
      sorted[key] = rebuild(value[key], depth + 1);
    }
    return sorted;
  }
  return value;
}

/**
 * Serialize a JSON-safe value to canonical bytes: object keys sorted ascending (UTF-16
 * code unit order), no whitespace. Deterministic across key insertion order. The value is
 * checked first, so no non-JSON value can be serialized.
 *
 * @param {unknown} value
 * @param {CanonicalStage} [stage]
 * @returns {string}
 */
export function canonicalJsonStringify(value, stage = 'manifest') {
  assertJsonSafe(value, stage);
  return JSON.stringify(rebuild(value, 1));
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
