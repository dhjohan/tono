/**
 * Guest SDK `capability.request` payload schemas (`docs/guest-sdk-core.md` §2).
 *
 * Validators take plain data, return deeply frozen clones, never mutate or freeze the
 * caller's input, and fail with a structured `SchemaError` at stage `sdk` via `sdkFail`.
 * Capability approval, policy decisions, and transport stay outside this module: these
 * are payload schemas over the frozen `membrane.v1` method namespace only.
 */

import { isIP } from 'node:net';

import { cloneJsonValue, deepFreeze } from '../manifest/canonical-json.mjs';
import { SchemaError, sdkFail } from '../schema-error.mjs';

/**
 * @typedef {Object} CapabilityRequest
 * @property {string} capability
 * @property {string} target
 * @property {string} pluginId
 * @property {number} instanceEpoch
 * @typedef {Object} CapabilityDecisionResult
 * @property {'granted' | 'denied'} decision
 * @property {string} decisionId
 * @property {string} scope
 * @typedef {Object} CapabilityDenialPayload
 * @property {'E_CAP_DENIED'} code
 * @property {string} decisionId
 * @property {string} scope
 * @typedef {CapabilityDecisionResult | CapabilityDenialPayload} CapabilityDecision
 */

/**
 * The closed capability-group vocabulary of a `capability.request` payload. Frozen:
 * the group set is part of the frozen `membrane.v1` surface.
 */
export const CAPABILITY_GROUPS = Object.freeze([
  'tools',
  'hooks',
  'ui',
  'fs',
  'net',
  'secrets',
  'kv',
  'limits',
]);

const CAPABILITY_GROUP_SET = new Set(CAPABILITY_GROUPS);
const REQUEST_KEYS = new Set(['capability', 'target', 'pluginId', 'instanceEpoch']);
const DECISION_RESULT_KEYS = new Set(['decision', 'decisionId', 'scope']);
const DENIAL_PAYLOAD_KEYS = new Set(['code', 'decisionId', 'scope']);
const DECISION_VALUES = new Set(['granted', 'denied']);
const DECISION_ID_PATTERN = /^dec-[0-9a-f]{16}$/;
const IDENTIFIER_PATTERN = /^[a-z][a-z0-9-]{0,62}$/;
const DNS_HOST_PATTERN =
  /^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?)*$/;
// Canonical decimal port spellings only: no leading zero, no zero value.
const PORT_PATTERN = /^[1-9][0-9]{0,4}$/;
const MAX_TARGET_LENGTH = 512;
const MAX_SCOPE_LENGTH = 512;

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
 * Read one SDK payload as an owned plain-object clone. The value must be a plain object
 * and is deep-cloned with `cloneJsonValue` semantics, so functions, class instances,
 * accessor properties, and forbidden keys are rejected anywhere in the payload. Every
 * failure is an `sdkFail` at stage `sdk`.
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
 * Check whether every dot-separated label of a host consists only of ASCII decimal
 * digits. Such a host is an IP literal in malformed form (for example `256.1.1.1`) or a
 * malformed numeric DNS candidate (for example `999.999.999.999`) and is rejected
 * instead of being interpreted as a numeric-looking DNS name.
 *
 * @param {string} host
 * @returns {boolean}
 */
function isAllDecimalDigitLabels(host) {
  for (const label of host.split('.')) {
    if (label.length === 0) {
      return false;
    }
    for (let index = 0; index < label.length; index += 1) {
      const code = label.charCodeAt(index);
      if (code < 0x30 || code > 0x39) {
        return false;
      }
    }
  }
  return true;
}

/**
 * Validate a lowercase fully qualified DNS host with the same grammar as the manifest
 * `validateDnsHost` checks: IPv4/IPv6 literals and all-decimal-digit labels are rejected.
 * The source string is returned unchanged: no lowercasing, trimming, or other
 * normalization.
 *
 * @param {unknown} value
 * @param {string} field
 * @returns {string}
 */
function validateDnsHost(value, field) {
  if (typeof value !== 'string' || !DNS_HOST_PATTERN.test(value)) {
    throw sdkFail(field, 'must be a lowercase DNS host name', value);
  }
  if (isIP(value) !== 0) {
    throw sdkFail(field, 'must be a DNS host name, not an IP literal', value);
  }
  if (isAllDecimalDigitLabels(value)) {
    throw sdkFail(
      field,
      'must be a DNS host name, not a numeric IP literal in malformed form',
      value,
    );
  }
  if (!value.includes('.')) {
    throw sdkFail(field, 'must be a fully qualified host name containing a dot', value);
  }
  return value;
}

/**
 * Validate a `host:port` egress target for the `net` capability group, reusing the
 * manifest egress grammar: a fully qualified DNS host (never an IP literal) and a
 * canonical decimal port in [1, 65535]. Noncanonical port spellings such as `0443` are
 * rejected rather than normalized. The source text is returned unchanged.
 *
 * @param {unknown} value
 * @param {string} field
 * @returns {string}
 */
function validateEgressTarget(value, field) {
  if (typeof value !== 'string') {
    throw sdkFail(field, 'must be a host:port string', value);
  }
  const separator = value.lastIndexOf(':');
  if (separator <= 0 || separator === value.length - 1) {
    throw sdkFail(field, 'must be in host:port form', value);
  }
  validateDnsHost(value.slice(0, separator), `${field} host`);
  const portText = value.slice(separator + 1);
  if (!PORT_PATTERN.test(portText)) {
    throw sdkFail(field, 'port must be an integer in [1, 65535]', value);
  }
  const port = Number(portText);
  if (port < 1 || port > 65535) {
    throw sdkFail(field, 'port must be an integer in [1, 65535]', value);
  }
  return value;
}

/**
 * Validate the `target` of a capability request. The grammar depends on the capability
 * group: `net` targets are egress `host:port` entries; every other group takes a bounded
 * single-line string.
 *
 * @param {string} capability
 * @param {unknown} value
 * @returns {string}
 */
function validateTarget(capability, value) {
  const field = 'capability request params.target';
  if (capability === 'net') {
    return validateEgressTarget(value, field);
  }
  return readBoundedSingleLineString(value, field, MAX_TARGET_LENGTH);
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
 * Validate one `capability.request` params payload (`docs/guest-sdk-core.md` §2). The key
 * set is closed; `capability` must be one of `CAPABILITY_GROUPS`; the `target` grammar
 * depends on the group (egress `host:port` for `net`); `pluginId` follows the manifest
 * identifier grammar; `instanceEpoch` is a positive integer. Every failure is a
 * structured `sdkFail` at stage `sdk` — never a wire denial. Returns a deeply frozen
 * clone in canonical field order; the caller's value is never mutated.
 *
 * @param {unknown} value
 * @returns {CapabilityRequest}
 */
export function validateCapabilityRequest(value) {
  const field = 'capability request params';
  const params = readPayloadObject(value, field);
  checkClosedKeys(params, REQUEST_KEYS, field);
  checkRequiredKeys(params, REQUEST_KEYS, field);
  const capability = params.capability;
  if (typeof capability !== 'string' || !CAPABILITY_GROUP_SET.has(capability)) {
    throw sdkFail(
      field + '.capability',
      `must be one of: ${CAPABILITY_GROUPS.join(', ')}`,
      capability,
    );
  }
  const target = validateTarget(capability, params.target);
  const pluginId = validatePluginId(params.pluginId, `${field}.pluginId`);
  const instanceEpoch = validateInstanceEpoch(params.instanceEpoch, `${field}.instanceEpoch`);
  /** @type {CapabilityRequest} */
  const request = { capability, target, pluginId, instanceEpoch };
  return /** @type {CapabilityRequest} */ (deepFreeze(request));
}

/**
 * @param {unknown} value
 * @param {string} field
 * @returns {string}
 */
function validateDecisionId(value, field) {
  if (typeof value !== 'string' || !DECISION_ID_PATTERN.test(value)) {
    throw sdkFail(field, 'must match the dec-0..f decision identifier shape', value);
  }
  return value;
}

/**
 * Validate one `capability.request` result (`docs/guest-sdk-core.md` §2): either a
 * decision record `{ decision: 'granted' | 'denied', decisionId, scope }` or an
 * error-payload denial `{ code: 'E_CAP_DENIED', decisionId, scope }`. `decisionId` must
 * match `/^dec-[0-9a-f]{16}$/` and `scope` is a bounded single-line string. Anything else
 * is rejected with `sdkFail` at stage `sdk`. Returns a deeply frozen clone.
 *
 * @param {unknown} value
 * @returns {CapabilityDecision}
 */
export function validateCapabilityDecision(value) {
  const field = 'capability request result';
  const result = readPayloadObject(value, field);
  if ('code' in result) {
    checkClosedKeys(result, DENIAL_PAYLOAD_KEYS, field);
    checkRequiredKeys(result, DENIAL_PAYLOAD_KEYS, field);
    const code = result.code;
    if (code !== 'E_CAP_DENIED') {
      throw sdkFail(`${field}.code`, 'must be exactly "E_CAP_DENIED" on a denial payload', code);
    }
    const decisionId = validateDecisionId(result.decisionId, `${field}.decisionId`);
    const scope = readBoundedSingleLineString(result.scope, `${field}.scope`, MAX_SCOPE_LENGTH);
    /** @type {CapabilityDenialPayload} */
    const denial = { code, decisionId, scope };
    return /** @type {CapabilityDecision} */ (deepFreeze(denial));
  }
  if ('decision' in result) {
    checkClosedKeys(result, DECISION_RESULT_KEYS, field);
    checkRequiredKeys(result, DECISION_RESULT_KEYS, field);
    const decisionValue = result.decision;
    if (typeof decisionValue !== 'string' || !DECISION_VALUES.has(decisionValue)) {
      throw sdkFail(`${field}.decision`, 'must be one of: granted, denied', decisionValue);
    }
    const decisionId = validateDecisionId(result.decisionId, `${field}.decisionId`);
    const scope = readBoundedSingleLineString(result.scope, `${field}.scope`, MAX_SCOPE_LENGTH);
    /** @type {CapabilityDecisionResult} */
    const decisionRecord = {
      decision: /** @type {'granted' | 'denied'} */ (decisionValue),
      decisionId,
      scope,
    };
    return /** @type {CapabilityDecision} */ (deepFreeze(decisionRecord));
  }
  throw sdkFail(
    field,
    'must carry either a decision record or an E_CAP_DENIED denial payload',
    value,
  );
}
