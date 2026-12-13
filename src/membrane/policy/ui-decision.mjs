/**
 * Host-side UI frame decision records (`docs/guest-sdk-core.md` §9,
 * `docs/declarative-ui-spec.md` §6, `docs/host-policy-spec.md` §2, §7).
 *
 * UI results have their own frozen shape: `{ decision: 'committed' | 'dropped',
 * decisionId, reason? }`. They are deliberately distinct from the policy
 * `{ decision: 'granted' | 'denied', decisionId, scope }` record, so the
 * generic policy validator is never widened to accept UI outcomes. Structural
 * failures are `SchemaError` `E_SCHEMA_INVALID` at stage `policy`; quota drops
 * are UI decisions, not durable capability denials.
 */

import { deepFreeze } from '../manifest/canonical-json.mjs';
import { policyFail, SchemaError } from '../schema-error.mjs';
import { isPlainObject, readSdkPayloadObject } from '../sdk/json-payload.mjs';
import { createPolicyDecisionId } from './decision.mjs';

/**
 * @typedef {'committed' | 'dropped'} UiFrameDecision
 * @typedef {'maxFrameBytes' | 'revision' | 'maxHz'} UiFrameDropReason
 * @typedef {Object} UiFrameDecisionRecord
 * @property {UiFrameDecision} decision
 * @property {string} decisionId
 * @property {string} [reason]
 */

export const UI_FRAME_DECISIONS = Object.freeze(['committed', 'dropped']);
export const UI_FRAME_DROP_REASONS = Object.freeze(['maxFrameBytes', 'revision', 'maxHz']);

const UI_FRAME_DECISION_SET = new Set(UI_FRAME_DECISIONS);
const UI_FRAME_DROP_REASON_SET = new Set(UI_FRAME_DROP_REASONS);
const UI_FRAME_DECISION_KEYS = new Set(['decision', 'decisionId', 'reason']);
const DECISION_ID_PATTERN = /^dec-[0-9a-f]{16}$/;
const MAX_REASON_LENGTH = 256;

/**
 * Read one host-side UI decision payload as an owned plain-JSON clone,
 * re-raising structural failures at stage `policy`. The caller's value is never
 * mutated or frozen.
 *
 * @param {unknown} value
 * @param {string} field
 * @returns {Record<string, unknown>}
 */
function readPayload(value, field) {
  if (!isPlainObject(value)) {
    throw policyFail(field, 'must be a plain object', value);
  }
  try {
    return readSdkPayloadObject(value, field);
  } catch (error) {
    if (error instanceof SchemaError) {
      throw policyFail(field, 'must contain only plain JSON data', value);
    }
    throw error;
  }
}

/**
 * Validate one UI frame decision record. The key set is closed; `decisionId`
 * matches the shared decision-id grammar; an optional `reason` is a bounded
 * single-line string. Any invalidity is a `policyFail` at stage `policy`.
 *
 * @param {unknown} value
 * @returns {UiFrameDecisionRecord}
 */
export function validateUiFrameDecision(value) {
  const field = 'ui frame decision record';
  const record = readPayload(value, field);
  for (const key of Object.keys(record)) {
    if (!UI_FRAME_DECISION_KEYS.has(key)) {
      throw policyFail(`${field}.${key}`, 'is not a permitted field', key);
    }
  }
  if (!Object.prototype.hasOwnProperty.call(record, 'decision')) {
    throw policyFail(`${field}.decision`, 'is required', undefined);
  }
  if (!Object.prototype.hasOwnProperty.call(record, 'decisionId')) {
    throw policyFail(`${field}.decisionId`, 'is required', undefined);
  }
  const decision = record.decision;
  if (typeof decision !== 'string' || !UI_FRAME_DECISION_SET.has(decision)) {
    throw policyFail(`${field}.decision`, 'must be one of: committed, dropped', decision);
  }
  const decisionId = record.decisionId;
  if (typeof decisionId !== 'string' || !DECISION_ID_PATTERN.test(decisionId)) {
    throw policyFail(
      `${field}.decisionId`,
      'must match the dec-0..f decision identifier shape',
      decisionId,
    );
  }
  /** @type {UiFrameDecisionRecord} */
  const validated = {
    decision: /** @type {UiFrameDecision} */ (decision),
    decisionId,
  };
  if (Object.prototype.hasOwnProperty.call(record, 'reason')) {
    const reason = record.reason;
    if (
      typeof reason !== 'string' ||
      reason.length < 1 ||
      reason.length > MAX_REASON_LENGTH ||
      /[\r\n]/.test(reason)
    ) {
      throw policyFail(
        `${field}.reason`,
        `must be a single-line string of 1-${MAX_REASON_LENGTH} characters`,
        reason,
      );
    }
    validated.reason = reason;
  }
  return /** @type {UiFrameDecisionRecord} */ (deepFreeze(validated));
}

/**
 * Create one frozen UI frame decision record with a fresh shared decision
 * identifier.
 *
 * @param {UiFrameDecision} decision
 * @param {string} [reason]
 * @returns {UiFrameDecisionRecord}
 */
export function createUiFrameDecision(decision, reason) {
  return validateUiFrameDecision({
    decision,
    decisionId: createPolicyDecisionId(),
    ...(reason === undefined ? {} : { reason }),
  });
}

/**
 * @param {unknown} value
 * @returns {value is UiFrameDropReason}
 */
export function isUiFrameDropReason(value) {
  return typeof value === 'string' && UI_FRAME_DROP_REASON_SET.has(value);
}
