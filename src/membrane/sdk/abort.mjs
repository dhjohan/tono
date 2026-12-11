/**
 * Guest SDK cancellation event schema (`docs/guest-sdk-core.md` §7).
 *
 * Cancellation is the host-published `rpc.abort` event, not a new wire method. Every
 * validator takes plain data, returns a deeply frozen clone, never mutates or freezes
 * the caller's input, and fails with a structured `SchemaError` at stage `sdk`. Aborting
 * another instance's request is a durable policy denial and fails with the frozen wire
 * code instead.
 */

import { deepFreeze } from '../manifest/canonical-json.mjs';
import { sdkFail } from '../schema-error.mjs';
import { wireDenial } from './errors.mjs';
import { readSdkPayloadObject } from './json-payload.mjs';

/**
 * @typedef {Object} ValidatedAbortEvent
 * @property {string} requestId
 * @property {string} reason
 * @property {number} instanceEpoch
 */

export const ABORT_EVENT_TYPE = 'rpc.abort';

const REQUEST_ID_PATTERN = /^r-[0-9a-f]{16}$/;
const ABORT_EVENT_KEYS = new Set(['requestId', 'reason', 'instanceEpoch']);
const MAX_REASON_LENGTH = 256;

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
 * Validate one `rpc.abort` event data payload. The `requestId` must reference an
 * in-flight request shape; the `reason` is a short single-line string. Returns a deeply
 * frozen clone in canonical field order.
 *
 * @param {unknown} value
 * @returns {ValidatedAbortEvent}
 */
export function validateAbortEvent(value) {
  const payload = readSdkPayloadObject(value, 'abort event');
  checkClosedKeys(payload, ABORT_EVENT_KEYS, 'abort event');
  checkRequiredKeys(payload, ABORT_EVENT_KEYS, 'abort event');

  const requestId = payload.requestId;
  if (typeof requestId !== 'string' || !REQUEST_ID_PATTERN.test(requestId)) {
    throw sdkFail('requestId', 'must match the r-0..f request identifier shape', requestId);
  }
  const reason = payload.reason;
  if (
    typeof reason !== 'string' ||
    reason.length < 1 ||
    reason.length > MAX_REASON_LENGTH ||
    reason.includes('\n') ||
    reason.includes('\r')
  ) {
    throw sdkFail(
      'reason',
      `must be a single-line string of 1-${MAX_REASON_LENGTH} characters`,
      reason,
    );
  }
  const instanceEpoch = readPositiveInteger(payload.instanceEpoch, 'instanceEpoch');

  /** @type {ValidatedAbortEvent} */
  const event = { requestId, reason, instanceEpoch };
  return /** @type {ValidatedAbortEvent} */ (deepFreeze(event));
}

/**
 * Read the matching identity out of one abort event. A malformed event returns `null`
 * and the caller must deny: an event that does not carry its shape can never be proven
 * to reference a pending request.
 *
 * @param {unknown} event
 * @returns {{ requestId: string, instanceEpoch: number } | null}
 */
function readAbortTarget(event) {
  if (!isPlainObject(event)) {
    return null;
  }
  const requestId = event.requestId;
  const instanceEpoch = event.instanceEpoch;
  if (typeof requestId !== 'string' || requestId.length === 0) {
    return null;
  }
  if (typeof instanceEpoch !== 'number' || !Number.isInteger(instanceEpoch) || instanceEpoch < 1) {
    return null;
  }
  return { requestId, instanceEpoch };
}

/**
 * Check one abort event against the pending host-call registry. The event must match
 * exactly one pending request of the same `pluginId` + `instanceEpoch`; zero matches and
 * ambiguous duplicates are both denied, because an abort must identify one in-flight
 * request. Aborting another instance's request is a durable `E_CAP_DENIED` denial, never
 * a validation error, and is never delivered. No IO.
 *
 * @param {unknown} event
 * @param {unknown} pending
 * @returns {void}
 */
export function assertAbortAllowed(event, pending) {
  const target = readAbortTarget(event);
  if (target === null) {
    throw wireDenial('E_CAP_DENIED', 'rpc.abort', 'event must be a shaped abort event', event);
  }
  if (!Array.isArray(pending)) {
    throw wireDenial(
      'E_CAP_DENIED',
      'rpc.abort',
      'pending registry must be an array of pending requests',
      pending,
    );
  }
  let matches = 0;
  for (const entry of pending) {
    if (
      isPlainObject(entry) &&
      entry.requestId === target.requestId &&
      entry.instanceEpoch === target.instanceEpoch
    ) {
      matches += 1;
    }
  }
  if (matches === 0) {
    throw wireDenial(
      'E_CAP_DENIED',
      'rpc.abort',
      'no pending request of the same instance epoch is in flight',
      `${target.requestId} of epoch ${target.instanceEpoch}`,
    );
  }
  if (matches > 1) {
    throw wireDenial(
      'E_CAP_DENIED',
      'rpc.abort',
      'pending registry is ambiguous for the referenced request',
      `${matches} entries match request ${target.requestId} of epoch ${target.instanceEpoch}`,
    );
  }
}
