/**
 * Guest SDK `tool.register` batch payload schemas (`docs/guest-sdk-core.md` §3).
 *
 * Validators take plain data, return deeply frozen clones, never mutate or freeze the
 * caller's input, and fail with a structured `SchemaError` at stage `sdk` via `sdkFail`.
 * Registration commits are atomic all-or-nothing; reserved names and names outside the
 * manifest `tools.register` allowlist are wire-code denials, not validation failures.
 * Tool execution and host-side registration stay outside this module.
 */

import { cloneJsonValue, deepFreeze } from '../manifest/canonical-json.mjs';
import { SchemaError, sdkFail } from '../schema-error.mjs';
import { wireDenial } from './errors.mjs';

/**
 * @typedef {Object} ToolRegistration
 * @property {string} name
 * @property {string} description
 * @property {Record<string, unknown>} parameters
 * @property {string} pluginId
 * @property {number} instanceEpoch
 * @typedef {Object} ToolRegistrationBatchOptions
 * @property {string[]} allowedNames
 */

/**
 * The manifest tool-name grammar (`docs/guest-sdk-core.md` §3): `^[a-z][a-z0-9_]{0,63}$`.
 */
export const TOOL_NAME_PATTERN = /^[a-z][a-z0-9_]{0,63}$/;

/**
 * Reserved, host-owned tool names. Registering one is a durable wire-code denial
 * (`E_RESERVED_TOOL`), not a validation failure.
 */
export const RESERVED_TOOL_NAMES = Object.freeze(['host', 'membrane', 'system', 'admin']);

const RESERVED_TOOL_NAME_SET = new Set(RESERVED_TOOL_NAMES);
const PARAMS_KEYS = new Set(['registrations']);
const REGISTRATION_KEYS = new Set([
  'name',
  'description',
  'parameters',
  'pluginId',
  'instanceEpoch',
]);
const OPTIONS_KEYS = new Set(['allowedNames']);
const IDENTIFIER_PATTERN = /^[a-z][a-z0-9-]{0,62}$/;
const MAX_DESCRIPTION_LENGTH = 1024;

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
 * Read one SDK payload as an owned plain-object clone with `cloneJsonValue` semantics:
 * functions, class instances, accessor properties, and forbidden keys are rejected
 * anywhere in the payload. Every failure is an `sdkFail` at stage `sdk`.
 *
 * @param {unknown} value
 * @param {string} field
 * @returns {Record<string, unknown>}
 */
function readPayloadObject(value, field) {
  if (!isPlainObject(value)) {
    throw sdkFail(field, 'must be a plain object', value);
  }
  try {
    return /** @type {Record<string, unknown>} */ (cloneJsonValue(value, 'rpc'));
  } catch (error) {
    if (error instanceof SchemaError) {
      throw sdkFail(field, 'must contain only plain JSON data', value);
    }
    throw error;
  }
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
 * @param {number} maxLength
 * @returns {string}
 */
function readBoundedSingleLineString(value, field, maxLength) {
  if (typeof value !== 'string' || value.length < 1 || value.length > maxLength) {
    throw sdkFail(field, `must be a single-line string of 1-${maxLength} characters`, value);
  }
  if (/[\r\n]/.test(value)) {
    throw sdkFail(field, 'must not contain line breaks', value);
  }
  return value;
}

/**
 * Manifest identifier grammar for `pluginId`.
 *
 * @param {unknown} value
 * @param {string} field
 * @returns {string}
 */
function validatePluginId(value, field) {
  if (typeof value !== 'string' || !IDENTIFIER_PATTERN.test(value)) {
    throw sdkFail(field, 'must be a lowercase ASCII identifier of 1-63 characters', value);
  }
  if (value.endsWith('-')) {
    throw sdkFail(field, 'must not end with a hyphen', value);
  }
  return value;
}

/**
 * @param {unknown} value
 * @param {string} field
 * @returns {number}
 */
function validateInstanceEpoch(value, field) {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < 1) {
    throw sdkFail(field, 'must be a positive integer', value);
  }
  return value;
}

/**
 * Read the batch options: a closed `{ allowedNames }` object, where `allowedNames` is the
 * manifest `capabilities.tools.register` allowlist. Returns the allowlist as a set.
 *
 * @param {unknown} options
 * @returns {Set<string>}
 */
function readAllowedNames(options) {
  const field = 'tool register options';
  const record = readPayloadObject(options, field);
  checkClosedKeys(record, OPTIONS_KEYS, field);
  checkRequiredKeys(record, OPTIONS_KEYS, field);
  const allowedNames = record.allowedNames;
  if (!Array.isArray(allowedNames)) {
    throw sdkFail(`${field}.allowedNames`, 'must be an array of tool names', allowedNames);
  }
  /** @type {Set<string>} */
  const allowed = new Set();
  for (const name of allowedNames) {
    if (typeof name !== 'string' || !TOOL_NAME_PATTERN.test(name)) {
      throw sdkFail(`${field}.allowedNames entry`, 'must be a lowercase tool name', name);
    }
    allowed.add(name);
  }
  return allowed;
}

/**
 * Validate one registration entry of a `tool.register` batch. The whole entry is cloned
 * with `cloneJsonValue` semantics first, so `parameters` and every nested value must be
 * plain JSON data: functions, class instances, and non-plain values are rejected. A
 * reserved name is a wire-code `E_RESERVED_TOOL` denial; a name outside the manifest
 * allowlist is a wire-code `E_CAP_DENIED` denial; every other invalidity is `sdkFail`.
 *
 * @param {unknown} value
 * @param {string} field
 * @param {Set<string>} seenNames
 * @param {Set<string>} allowedNames
 * @returns {ToolRegistration}
 */
function validateRegistration(value, field, seenNames, allowedNames) {
  const entry = readPayloadObject(value, field);
  checkClosedKeys(entry, REGISTRATION_KEYS, field);
  checkRequiredKeys(entry, REGISTRATION_KEYS, field);
  const name = entry.name;
  if (typeof name !== 'string' || !TOOL_NAME_PATTERN.test(name)) {
    throw sdkFail(`${field}.name`, 'must be a lowercase tool name (^[a-z][a-z0-9_]{0,63}$)', name);
  }
  if (RESERVED_TOOL_NAME_SET.has(name)) {
    throw wireDenial(
      'E_RESERVED_TOOL',
      `${field}.name`,
      'is a reserved tool name and is denied',
      name,
    );
  }
  if (!allowedNames.has(name)) {
    throw wireDenial(
      'E_CAP_DENIED',
      `${field}.name`,
      'is outside the manifest tools.register allowlist and is denied',
      name,
    );
  }
  if (seenNames.has(name)) {
    throw sdkFail(`${field}.name`, 'must be unique within the registration batch', name);
  }
  seenNames.add(name);
  const description = readBoundedSingleLineString(
    entry.description,
    `${field}.description`,
    MAX_DESCRIPTION_LENGTH,
  );
  const parameters = entry.parameters;
  if (!isPlainObject(parameters)) {
    throw sdkFail(
      `${field}.parameters`,
      'must be a plain JSON object (JSON Schema subset)',
      parameters,
    );
  }
  const pluginId = validatePluginId(entry.pluginId, `${field}.pluginId`);
  const instanceEpoch = validateInstanceEpoch(entry.instanceEpoch, `${field}.instanceEpoch`);
  /** @type {ToolRegistration} */
  const registration = { name, description, parameters, pluginId, instanceEpoch };
  return registration;
}

/**
 * Compare tool names by UTF-16 code unit order, so batch commit order is deterministic.
 *
 * @param {ToolRegistration} a
 * @param {ToolRegistration} b
 * @returns {number}
 */
function compareToolNames(a, b) {
  if (a.name < b.name) {
    return -1;
  }
  if (a.name > b.name) {
    return 1;
  }
  return 0;
}

/**
 * Validate one `tool.register` params payload atomically (`docs/guest-sdk-core.md` §3):
 * the whole `registrations` array is validated before anything commits, so a single
 * invalid entry aborts the batch with zero registrations committed — never partial data.
 * Reserved names deny with wire code `E_RESERVED_TOOL`; names outside the manifest
 * `tools.register` allowlist deny with `E_CAP_DENIED`; all other invalidity uses
 * `sdkFail` at stage `sdk`. A valid batch is returned as a deeply frozen array of
 * registrations sorted by name (deterministic commit order); the caller's value is never
 * mutated.
 *
 * @param {unknown} value
 * @param {ToolRegistrationBatchOptions} options
 * @returns {ToolRegistration[]}
 */
export function validateToolRegistrationBatch(value, options) {
  const allowedNames = readAllowedNames(options);
  const field = 'tool register params';
  const params = readPayloadObject(value, field);
  checkClosedKeys(params, PARAMS_KEYS, field);
  checkRequiredKeys(params, PARAMS_KEYS, field);
  const registrations = params.registrations;
  if (!Array.isArray(registrations)) {
    throw sdkFail(
      `${field}.registrations`,
      'must be an array of registration entries',
      registrations,
    );
  }
  /** @type {Set<string>} */
  const seenNames = new Set();
  /** @type {ToolRegistration[]} */
  const validated = [];
  for (let index = 0; index < registrations.length; index += 1) {
    validated.push(
      validateRegistration(
        registrations[index],
        `${field}.registrations[${index}]`,
        seenNames,
        allowedNames,
      ),
    );
  }
  validated.sort(compareToolNames);
  return /** @type {ToolRegistration[]} */ (deepFreeze(validated));
}
