/**
 * Guest SDK key-value storage payload schemas (`docs/guest-sdk-core.md` §6).
 *
 * Pure payload validation: no storage IO and no per-plugin state. Every validator takes
 * plain data, returns a deeply frozen clone, never mutates or freezes the caller's
 * input, and fails with a structured `SchemaError` at stage `sdk`. Budget accounting is
 * a transient `E_RATE_LIMITED` failure, not a denial; keys are scoped by
 * `pluginId` + `instanceEpoch` by the caller.
 */

import { deepFreeze } from '../manifest/canonical-json.mjs';
import { sdkFail } from '../schema-error.mjs';
import { cloneSdkJsonValue } from './fetch-proxy.mjs';
import { wireDenial } from './errors.mjs';

/**
 * @typedef {Object} ValidatedKvOperation
 * @property {string} op
 * @property {string} [key]
 * @property {unknown} [value]
 * @property {string} [prefix]
 * @property {number} instanceEpoch
 */

export const KV_OPERATIONS = Object.freeze(['get', 'set', 'delete', 'list']);

const KV_OPERATION_SET = new Set(KV_OPERATIONS);
const KV_KEY_PATTERN = /^[a-z0-9][a-z0-9._-]{0,127}$/;
const KV_OPERATION_KEYS = new Set(['op', 'key', 'value', 'prefix', 'instanceEpoch']);
/** @type {Map<string, Set<string>>} */
const KV_PER_OPERATION_KEYS = new Map([
  ['get', new Set(['op', 'key', 'instanceEpoch'])],
  ['set', new Set(['op', 'key', 'value', 'instanceEpoch'])],
  ['delete', new Set(['op', 'key', 'instanceEpoch'])],
  ['list', new Set(['op', 'prefix', 'instanceEpoch'])],
]);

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
function readKvOperation(value) {
  if (typeof value !== 'string' || !KV_OPERATION_SET.has(value)) {
    throw sdkFail('op', `must be one of: ${KV_OPERATIONS.join(', ')}`, value);
  }
  return value;
}

/**
 * @param {unknown} value
 * @param {string} field
 * @returns {string}
 */
function readKvKey(value, field) {
  if (typeof value !== 'string' || !KV_KEY_PATTERN.test(value)) {
    throw sdkFail(field, 'must match the lowercase kv key grammar', value);
  }
  return value;
}

/**
 * Validate one KV operation payload. `get`, `set`, and `delete` require a `key`; `set`
 * requires a JSON-safe `value` (functions and class instances never cross the boundary);
 * `list` takes an optional `prefix` with the same key grammar. Per-operation field sets
 * are closed. Returns a deeply frozen clone in canonical field order; no storage IO
 * occurs and no per-plugin state is touched.
 *
 * @param {unknown} value
 * @returns {ValidatedKvOperation}
 */
export function validateKvOperation(value) {
  if (!isPlainObject(value)) {
    throw sdkFail('kv operation', 'must be a plain object', value);
  }
  checkClosedKeys(value, KV_OPERATION_KEYS, 'kv operation');
  checkRequiredKeys(value, new Set(['op', 'instanceEpoch']), 'kv operation');

  const op = readKvOperation(value.op);
  const perOperationKeys = /** @type {Set<string>} */ (KV_PER_OPERATION_KEYS.get(op));
  checkClosedKeys(value, perOperationKeys, 'kv operation');
  /** @type {Set<string>} */
  const requiredKeys = new Set();
  for (const key of perOperationKeys) {
    if (key !== 'prefix') {
      requiredKeys.add(key);
    }
  }
  checkRequiredKeys(value, requiredKeys, 'kv operation');

  /** @type {Record<string, unknown>} */
  const operation = { op };
  if ('key' in value) {
    operation.key = readKvKey(value.key, 'key');
  }
  if ('value' in value) {
    operation.value = deepFreeze(cloneSdkJsonValue(value.value, 'value'));
  }
  if ('prefix' in value) {
    operation.prefix = readKvKey(value.prefix, 'prefix');
  }
  operation.instanceEpoch = readPositiveInteger(value.instanceEpoch, 'instanceEpoch');
  return /** @type {ValidatedKvOperation} */ (deepFreeze(operation));
}

/**
 * Check one serialized value against the remaining per-instance byte budget. An
 * over-budget write is an `E_RATE_LIMITED` budget failure (transient), not a durable
 * denial. The size measure is the JSON serialization length, matching the kv budget
 * accounting of this phase. Non-serializable values (undefined, functions, symbols,
 * bigint, cyclic structures) are validator failures, not budget failures.
 *
 * @param {number} currentBytes
 * @param {unknown} value
 * @param {number} maxBytes
 * @returns {void}
 */
export function assertKvBudgetAllowed(currentBytes, value, maxBytes) {
  if (typeof currentBytes !== 'number' || !Number.isInteger(currentBytes) || currentBytes < 0) {
    throw sdkFail('currentBytes', 'must be a non-negative integer byte count', currentBytes);
  }
  if (typeof maxBytes !== 'number' || !Number.isInteger(maxBytes) || maxBytes < 1) {
    throw sdkFail('maxBytes', 'must be a positive integer byte bound', maxBytes);
  }
  /** @type {string | undefined} */
  let serialized;
  try {
    serialized = JSON.stringify(value);
  } catch {
    // Cyclic and bigint values throw during serialization: they cannot cross the
    // boundary, so they are validator failures, never quota accounting.
    throw sdkFail('value', 'must be a JSON-safe value', value);
  }
  if (serialized === undefined) {
    throw sdkFail('value', 'must be a JSON-safe value', value);
  }
  const serializedSize = serialized.length;
  if (currentBytes + serializedSize > maxBytes) {
    throw wireDenial(
      'E_RATE_LIMITED',
      'kv.maxBytes',
      'budget exceeded by the serialized write size',
      `current ${currentBytes} + write ${serializedSize} > bound ${maxBytes}`,
    );
  }
}
