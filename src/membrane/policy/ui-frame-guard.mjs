/**
 * Host-side UI frame guard (`docs/host-policy-spec.md` §7, `INV-POL-006`,
 * `docs/declarative-ui-spec.md` §3-§7).
 *
 * Frame handling is synchronous and fail-closed. The full declarative tree is
 * validated at stage `ui` first, then the mounted slot approval is checked at
 * stage `policy`, then the byte, revision, and accepted-commit-rate quotas are
 * applied at stage `ui`. An over-limit frame is dropped whole: the result never
 * carries a renderable frame, and the host audit trace contains only the slot,
 * epoch, reason class, and byte count. No raw frame content is retained.
 *
 * Quota accounting is split deliberately. `maxHz` counts accepted commits in a
 * host-supplied rolling 1000ms observation window. Byte, revision, and rate
 * drops increment separate per-slot violation counters and never consume an
 * accepted-commit slot. No clock or renderer exists in this pure layer.
 *
 * Evaluation and quota-state transition are two-phase so a host mediator can
 * journal a decision before any effect: `evaluateCommit` computes the decision
 * without mutating quota state (only the monotonic observation watermark
 * advances, which is an observation, not a decision effect), and the returned
 * evaluation carries a one-shot `apply` that performs the pending transition.
 * A caller that journals must call `apply` only after the journal append
 * succeeds; a failed journal therefore leaves quota state untouched. The byte
 * quota is also measured against the raw input before any clone, so an
 * over-limit frame never pays the full validation cost.
 */

import { deepFreeze } from '../manifest/canonical-json.mjs';
import { policyFail, SchemaError } from '../schema-error.mjs';
import { wireDenial } from '../sdk/errors.mjs';
import { jsonUtf8ByteLength, isPlainObject, readSdkPayloadObject } from '../sdk/json-payload.mjs';
import {
  measureUiFrameInputBytesForHost,
  UI_SLOTS,
  validateUiFrameForHost,
} from '../sdk/ui-frame.mjs';
import { createPolicyDecisionRecord, POLICY_STAGE } from './decision.mjs';
import { createUiFrameDecision } from './ui-decision.mjs';

/**
 * @typedef {import('../sdk/ui-frame.mjs').ValidatedUiFrame} ValidatedUiFrame
 * @typedef {import('./decision.mjs').PolicyDecisionRecord} PolicyDecisionRecord
 * @typedef {import('./ui-decision.mjs').UiFrameDecisionRecord} UiFrameDecisionRecord
 * @typedef {import('./ui-decision.mjs').UiFrameDropReason} UiFrameDropReason
 * @typedef {Object} UiFrameGuardOptions
 * @property {string} pluginId
 * @property {number} instanceEpoch
 * @property {string[]} slots
 * @property {number} maxFrameBytes
 * @property {number} maxHz
 * @typedef {Object} UiFrameTrace
 * @property {'ui_frame_commit' | 'ui_frame_drop'} event
 * @property {string} pluginId
 * @property {number} instanceEpoch
 * @property {string} slot
 * @property {'E_RATE_LIMITED' | null} code
 * @property {'ui' | null} stage
 * @property {UiFrameDropReason | null} reasonClass
 * @property {number} frameBytes
 * @typedef {Object} PolicyDenialMetadata
 * @property {'E_CAP_DENIED'} code
 * @property {string} field
 * @property {string} expectation
 * @property {string} actual
 * @typedef {Object} UiFrameEvaluation
 * @property {PolicyDecisionRecord | UiFrameDecisionRecord} decision
 * @property {ValidatedUiFrame | null} frame the frozen frame to render, or null on a drop/denial
 * @property {UiFrameTrace | null} trace sanitized host audit metadata
 * @property {PolicyDenialMetadata | null} denial set only for an unapproved slot
 * @property {() => void} apply one-shot pending quota-state transition; call exactly once, and
 *   only after the decision has been journaled when the caller journals
 * @typedef {Object} SlotSnapshot
 * @property {string} slot
 * @property {number} lastCommittedRevision
 * @property {number[]} acceptedCommitTimestamps
 * @property {Record<UiFrameDropReason, number>} dropCounts
 * @typedef {Object} UiFrameGuardSnapshot
 * @property {string} pluginId
 * @property {number} instanceEpoch
 * @property {number} maxFrameBytes
 * @property {number} maxHz
 * @property {SlotSnapshot[]} slots
 * @typedef {Object} UiFrameGuard
 * @property {(frame: unknown, observation: unknown) => UiFrameEvaluation} evaluateCommit
 * @property {(frame: unknown, observation: unknown) => UiFrameEvaluation} assertCommit
 * @property {() => UiFrameGuardSnapshot} snapshot
 */

export const UI_RATE_WINDOW_MS = 1000;

const OPTION_KEYS = new Set(['pluginId', 'instanceEpoch', 'slots', 'maxFrameBytes', 'maxHz']);
const OBSERVATION_KEYS = new Set(['nowMs']);
const IDENTIFIER_PATTERN = /^[a-z][a-z0-9-]{0,62}$/;
const UI_SLOT_SET = new Set(UI_SLOTS);
const MAX_FRAME_BYTES = 65536;
const MAX_HZ = 10;

/**
 * @typedef {Object} SlotState
 * @property {number} lastCommittedRevision
 * @property {number[]} acceptedCommitTimestamps
 * @property {Record<UiFrameDropReason, number>} dropCounts
 */

/**
 * Read one host-side plain-JSON payload, re-raising structural failures at
 * stage `policy`. The caller's value is never mutated or frozen.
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
 * @param {Record<string, unknown>} record
 * @param {Set<string>} allowedKeys
 * @param {string} field
 */
function checkClosedKeys(record, allowedKeys, field) {
  for (const key of Object.keys(record)) {
    if (!allowedKeys.has(key)) {
      throw policyFail(`${field}.${key}`, 'is not a permitted field', key);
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
    if (!Object.prototype.hasOwnProperty.call(record, key)) {
      throw policyFail(`${field}.${key}`, 'is required', undefined);
    }
  }
}

/**
 * @param {unknown} value
 * @param {string} field
 * @param {number} min
 * @param {number} max
 * @returns {number}
 */
function readBoundedInteger(value, field, min, max) {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < min || value > max) {
    throw policyFail(field, `must be an integer in [${min}, ${max}]`, value);
  }
  return value;
}

/**
 * @param {unknown} value
 * @param {string} field
 * @returns {string}
 */
function readPluginId(value, field) {
  if (typeof value !== 'string' || !IDENTIFIER_PATTERN.test(value) || value.endsWith('-')) {
    throw policyFail(field, 'must be a lowercase ASCII identifier of 1-63 characters', value);
  }
  return value;
}

/**
 * @param {unknown} value
 * @returns {UiFrameGuardOptions}
 */
function readOptions(value) {
  const field = 'ui frame guard options';
  const record = readPayload(value, field);
  checkClosedKeys(record, OPTION_KEYS, field);
  checkRequiredKeys(record, OPTION_KEYS, field);
  if (!Array.isArray(record.slots)) {
    throw policyFail(`${field}.slots`, 'must be an array of approved slot names', record.slots);
  }
  /** @type {string[]} */
  const slots = [];
  const seen = new Set();
  for (const slot of record.slots) {
    if (typeof slot !== 'string' || !UI_SLOT_SET.has(slot)) {
      throw policyFail(`${field}.slots entry`, `must be one of: ${UI_SLOTS.join(', ')}`, slot);
    }
    if (seen.has(slot)) {
      throw policyFail(`${field}.slots entry`, 'must not repeat a slot', slot);
    }
    seen.add(slot);
    slots.push(slot);
  }
  return {
    pluginId: readPluginId(record.pluginId, `${field}.pluginId`),
    instanceEpoch: readBoundedInteger(
      record.instanceEpoch,
      `${field}.instanceEpoch`,
      1,
      Number.MAX_SAFE_INTEGER,
    ),
    slots,
    maxFrameBytes: readBoundedInteger(
      record.maxFrameBytes,
      `${field}.maxFrameBytes`,
      1,
      MAX_FRAME_BYTES,
    ),
    maxHz: readBoundedInteger(record.maxHz, `${field}.maxHz`, 1, MAX_HZ),
  };
}

/**
 * @param {unknown} value
 * @returns {number}
 */
function readObservation(value) {
  const field = 'ui frame observation';
  const record = readPayload(value, field);
  checkClosedKeys(record, OBSERVATION_KEYS, field);
  checkRequiredKeys(record, OBSERVATION_KEYS, field);
  const nowMs = record.nowMs;
  if (typeof nowMs !== 'number' || !Number.isSafeInteger(nowMs) || nowMs < 0) {
    throw policyFail(`${field}.nowMs`, 'must be a non-negative safe integer', nowMs);
  }
  return nowMs;
}

/**
 * @param {SlotState} state
 * @param {number} nowMs
 * @returns {number[]}
 */
function pruneAcceptedCommits(state, nowMs) {
  return state.acceptedCommitTimestamps.filter(
    (timestamp) => nowMs - timestamp < UI_RATE_WINDOW_MS,
  );
}

/**
 * @returns {SlotState}
 */
function initialState() {
  return {
    lastCommittedRevision: 0,
    acceptedCommitTimestamps: [],
    dropCounts: {
      maxFrameBytes: 0,
      revision: 0,
      maxHz: 0,
    },
  };
}

/**
 * Create one UI frame guard bound to an exact plugin instance epoch and the
 * approved manifest `ui` limits.
 *
 * @param {unknown} options
 * @returns {UiFrameGuard}
 */
export function createUiFrameGuard(options) {
  const config = readOptions(options);
  const approvedSlots = new Set(config.slots);
  /** @type {Map<string, SlotState>} */
  const slotStates = new Map(config.slots.map((slot) => [slot, initialState()]));
  /** @type {number | null} */
  let lastObservationMs = null;

  /**
   * @param {string} slot
   * @returns {SlotState}
   */
  function stateFor(slot) {
    return /** @type {SlotState} */ (slotStates.get(slot));
  }

  /**
   * Attach the one-shot pending transition to an evaluation. `apply` runs
   * exactly once: a second call is a caller-contract violation and fails
   * closed rather than double-counting quota state.
   *
   * @param {Omit<UiFrameEvaluation, 'apply'>} evaluation
   * @param {() => void} transition
   * @returns {UiFrameEvaluation}
   */
  function withTransition(evaluation, transition) {
    let applied = false;
    const apply = () => {
      if (applied) {
        throw new Error('ui frame guard evaluation transition applied more than once');
      }
      applied = true;
      transition();
    };
    return Object.freeze({ ...evaluation, apply });
  }

  /**
   * Read the raw `slot` field of a preflighted frame input. The bounded
   * preflight verified plain enumerable data properties only, so this read
   * never invokes an accessor. Returns null when the field is absent or not a
   * string.
   *
   * @param {unknown} value
   * @returns {string | null}
   */
  function readRawSlot(value) {
    if (value === null || typeof value !== 'object' || Array.isArray(value)) {
      return null;
    }
    const slot = /** @type {Record<string, unknown>} */ (value).slot;
    return typeof slot === 'string' ? slot : null;
  }

  /**
   * @param {string} slot
   * @param {number} frameBytes
   * @param {UiFrameDropReason} reasonClass
   * @param {number} nowMs
   * @returns {UiFrameEvaluation}
   */
  function drop(slot, frameBytes, reasonClass, nowMs) {
    const state = stateFor(slot);
    const trace = /** @type {UiFrameTrace} */ (
      Object.freeze({
        event: 'ui_frame_drop',
        pluginId: config.pluginId,
        instanceEpoch: config.instanceEpoch,
        slot,
        code: 'E_RATE_LIMITED',
        stage: 'ui',
        reasonClass,
        frameBytes,
      })
    );
    return withTransition(
      Object.freeze({
        decision: createUiFrameDecision('dropped', `ui.${reasonClass}`),
        frame: null,
        trace,
        denial: null,
      }),
      () => {
        state.acceptedCommitTimestamps = pruneAcceptedCommits(state, nowMs);
        state.dropCounts[reasonClass] += 1;
      },
    );
  }

  /**
   * @param {string} slot
   * @param {ValidatedUiFrame} frame
   * @param {number} frameBytes
   * @param {number} nowMs
   * @returns {UiFrameEvaluation}
   */
  function commit(slot, frame, frameBytes, nowMs) {
    const state = stateFor(slot);
    const trace = /** @type {UiFrameTrace} */ (
      Object.freeze({
        event: 'ui_frame_commit',
        pluginId: config.pluginId,
        instanceEpoch: config.instanceEpoch,
        slot,
        code: null,
        stage: null,
        reasonClass: null,
        frameBytes,
      })
    );
    return withTransition(
      Object.freeze({
        decision: createUiFrameDecision('committed'),
        frame,
        trace,
        denial: null,
      }),
      () => {
        state.acceptedCommitTimestamps = pruneAcceptedCommits(state, nowMs);
        state.lastCommittedRevision = frame.revision;
        state.acceptedCommitTimestamps = [...state.acceptedCommitTimestamps, nowMs];
      },
    );
  }

  /**
   * Evaluate one UI frame commit without mutating quota state. Structural
   * failures throw `SchemaError` `E_SCHEMA_INVALID` at stage `ui`; an
   * unapproved slot returns one denied policy decision; quota violations
   * return a dropped UI decision and never carry a renderable frame. The
   * returned evaluation carries the pending quota-state transition as a
   * one-shot `apply`: a journaling caller must append the decision before
   * calling it, so a failed journal leaves quota state untouched. The frame
   * byte quota is measured against the raw input (object keys included)
   * before any clone, so an over-limit frame with an approved slot drops
   * without paying the full validation cost.
   *
   * @param {unknown} frameInput
   * @param {unknown} observationInput
   * @returns {UiFrameEvaluation}
   */
  function evaluateCommit(frameInput, observationInput) {
    // Bounded structural preflight plus the exact serialized byte measurement
    // (object keys included) before any clone or grammar validation.
    const measuredBytes = measureUiFrameInputBytesForHost(frameInput);
    const nowMs = readObservation(observationInput);
    if (lastObservationMs !== null && nowMs < lastObservationMs) {
      throw policyFail(
        'ui frame observation.nowMs',
        'must not move backwards within one guard instance',
        nowMs,
      );
    }
    // The host observation watermark advances for every structurally valid
    // evaluation, including a denied slot, so a later frame cannot move the
    // guard's monotonic time backwards. The watermark is an observation, not
    // quota state, so it advances immediately while quota transitions stay
    // deferred until the caller applies the decision.
    lastObservationMs = nowMs;

    // Byte-quota preflight before any clone: an over-limit frame whose raw
    // slot is approved drops here, with the measured byte count as evidence.
    const rawSlot = readRawSlot(frameInput);
    if (measuredBytes > config.maxFrameBytes && rawSlot !== null && approvedSlots.has(rawSlot)) {
      return drop(rawSlot, measuredBytes, 'maxFrameBytes', nowMs);
    }

    const frame = validateUiFrameForHost(frameInput);
    const slot = frame.slot;
    if (!approvedSlots.has(slot)) {
      const decision = createPolicyDecisionRecord('denied', `ui.slots ${slot}`);
      const denial = /** @type {PolicyDenialMetadata} */ (
        Object.freeze({
          code: 'E_CAP_DENIED',
          field: POLICY_STAGE,
          expectation: 'slot is not in the approved manifest ui.slots set',
          actual: slot,
        })
      );
      // A denial never changes quota state; the transition is a no-op that
      // still enforces the one-shot contract.
      return withTransition(
        Object.freeze({ decision, frame: null, trace: null, denial }),
        () => {},
      );
    }

    const state = stateFor(slot);
    const frameBytes = jsonUtf8ByteLength(frame, 'ui frame');

    if (frameBytes > config.maxFrameBytes) {
      return drop(slot, frameBytes, 'maxFrameBytes', nowMs);
    }
    if (frame.revision <= state.lastCommittedRevision) {
      return drop(slot, frameBytes, 'revision', nowMs);
    }
    if (pruneAcceptedCommits(state, nowMs).length >= config.maxHz) {
      return drop(slot, frameBytes, 'maxHz', nowMs);
    }
    return commit(slot, frame, frameBytes, nowMs);
  }

  /**
   * Fail-closed convenience wrapper: throws the durable `E_CAP_DENIED` denial at
   * stage `policy` for an unapproved slot, and otherwise applies the pending
   * quota-state transition and returns the same evaluation result (including
   * quota drops, which are decisions, not exceptions). Callers that journal
   * must use `evaluateCommit` and call `apply` only after the journal append
   * succeeds.
   *
   * @param {unknown} frame
   * @param {unknown} observation
   * @returns {UiFrameEvaluation}
   */
  function assertCommit(frame, observation) {
    const evaluated = evaluateCommit(frame, observation);
    if (evaluated.denial !== null) {
      throw wireDenial(
        evaluated.denial.code,
        evaluated.denial.field,
        evaluated.denial.expectation,
        evaluated.denial.actual,
        POLICY_STAGE,
      );
    }
    evaluated.apply();
    return evaluated;
  }

  /**
   * @returns {UiFrameGuardSnapshot}
   */
  function snapshot() {
    /** @type {SlotSnapshot[]} */
    const slots = [];
    for (const slot of [...config.slots].sort()) {
      const state = /** @type {SlotState} */ (slotStates.get(slot));
      slots.push({
        slot,
        lastCommittedRevision: state.lastCommittedRevision,
        acceptedCommitTimestamps: [...state.acceptedCommitTimestamps],
        dropCounts: { ...state.dropCounts },
      });
    }
    return /** @type {UiFrameGuardSnapshot} */ (
      deepFreeze({
        pluginId: config.pluginId,
        instanceEpoch: config.instanceEpoch,
        maxFrameBytes: config.maxFrameBytes,
        maxHz: config.maxHz,
        slots,
      })
    );
  }

  return Object.freeze({ evaluateCommit, assertCommit, snapshot });
}
