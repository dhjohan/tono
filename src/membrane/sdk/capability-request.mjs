/**
 * Guest SDK `capability.request` payload schemas (`docs/guest-sdk-core.md` §2).
 *
 * Validators take plain data, return deeply frozen clones, never mutate or freeze the
 * caller's input, and fail with a structured `SchemaError` at stage `sdk` via `sdkFail`.
 * Capability approval, policy decisions, and transport stay outside this module: these
 * are payload schemas over the frozen `membrane.v1` method namespace only.
 */

import { deepFreeze } from '../manifest/canonical-json.mjs';
import { sdkFail } from '../schema-error.mjs';
import { readSdkPayloadObject } from './json-payload.mjs';
import { validateSdkEgressTarget } from './sdk-dns-host.mjs';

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
const MAX_TARGET_LENGTH = 512;
const MAX_SCOPE_LENGTH = 512;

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
    return validateSdkEgressTarget(value, field);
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
  const params = readSdkPayloadObject(value, field);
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
  const result = readSdkPayloadObject(value, field);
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
