/**
 * Host-side per-instance circuit breaker (`docs/host-policy-spec.md` §6,
 * `INV-POL-005`).
 *
 * This is a synchronous pure state machine over `closed`, `open`, and
 * `half_open`. It has no clock, timer, IO, callback, renderer, DNS resolver, or
 * secret store. Failure records and the cooldown-elapsed observation are
 * host-supplied plain JSON. One breaker is bound to one exact plugin instance
 * epoch at construction, so no request can gate another instance.
 *
 * Request evaluation returns one frozen policy decision record. Admission only
 * permits the next policy stage; it is not a capability grant. While open, or
 * while another half-open probe is outstanding, requests deny with the frozen
 * code `E_GUEST_QUARANTINED` at stage `policy`. Transition operations return
 * separate frozen transition records carrying that governing quarantine code
 * and stage, including cooldown and successful reset, without inventing a
 * success wire code.
 */

import { deepFreeze } from '../manifest/canonical-json.mjs';
import { RPC_ERROR_CODES } from '../rpc/wire-schema.mjs';
import {
  policyFail,
  SCHEMA_ERROR_CODES,
  SCHEMA_ERROR_STAGES,
  SchemaError,
} from '../schema-error.mjs';
import { wireDenial } from '../sdk/errors.mjs';
import { isPlainObject, readSdkPayloadObject } from '../sdk/json-payload.mjs';
import { createPolicyDecisionRecord, POLICY_STAGE } from './decision.mjs';

/**
 * @typedef {import('./decision.mjs').PolicyDecisionRecord} PolicyDecisionRecord
 * @typedef {import('../schema-error.mjs').SchemaErrorCode} SchemaErrorCode
 * @typedef {import('../schema-error.mjs').SchemaErrorStage} SchemaErrorStage
 * @typedef {typeof RPC_ERROR_CODES[number] | SchemaErrorCode} FailureCode
 * @typedef {Object} FailureRecord
 * @property {FailureCode} code
 * @property {SchemaErrorStage} stage
 * @typedef {Object} CircuitBreakerOptions
 * @property {string} pluginId
 * @property {number} instanceEpoch
 * @property {number} failureThreshold
 * @typedef {'closed' | 'open' | 'half_open'} CircuitBreakerStateName
 * @typedef {'trip' | 'cooldown_elapsed' | 'probe_admitted' | 'probe_failed' | 'reset'} CircuitBreakerTransitionEvent
 * @typedef {Object} CircuitBreakerTransitionRecord
 * @property {CircuitBreakerTransitionEvent} event
 * @property {CircuitBreakerStateName} from
 * @property {CircuitBreakerStateName} to
 * @property {'E_GUEST_QUARANTINED'} code
 * @property {'policy'} stage
 * @property {string} pluginId
 * @property {number} instanceEpoch
 * @property {number} failureCount
 * @property {number} failureThreshold
 * @property {boolean} probeOutstanding
 * @property {string | null} linkedDecisionId
 * @property {FailureRecord | null} trigger
 * @typedef {Object} CircuitBreakerSnapshot
 * @property {CircuitBreakerStateName} state
 * @property {string} pluginId
 * @property {number} instanceEpoch
 * @property {number} failureCount
 * @property {number} failureThreshold
 * @property {boolean} probeOutstanding
 * @typedef {Object} PolicyDenialMetadata
 * @property {'E_GUEST_QUARANTINED'} code
 * @property {string} field
 * @property {string} expectation
 * @property {string} actual
 * @typedef {Object} CircuitBreakerEvaluation
 * @property {PolicyDecisionRecord} decision
 * @property {PolicyDenialMetadata | null} denial
 * @property {CircuitBreakerTransitionRecord | null} transition
 * @typedef {Object} CircuitBreakerTransitionResult
 * @property {CircuitBreakerSnapshot} snapshot
 * @property {CircuitBreakerTransitionRecord | null} transition
 * @typedef {Object} CircuitBreaker
 * @property {(scope: unknown) => CircuitBreakerEvaluation} evaluateRequest
 * @property {(scope: unknown) => PolicyDecisionRecord} assertRequestAdmitted
 * @property {(failure: unknown) => CircuitBreakerTransitionResult} recordFailure
 * @property {() => CircuitBreakerTransitionResult} observeCooldownElapsed
 * @property {() => CircuitBreakerTransitionResult} completeProbeSuccessfully
 * @property {() => CircuitBreakerSnapshot} snapshot
 * @property {() => CircuitBreakerTransitionRecord[]} getTransitions
 */

export const CIRCUIT_BREAKER_STATES = Object.freeze(['closed', 'open', 'half_open']);
export const CIRCUIT_BREAKER_TRANSITION_EVENTS = Object.freeze([
  'trip',
  'cooldown_elapsed',
  'probe_admitted',
  'probe_failed',
  'reset',
]);

const OPTION_KEYS = new Set(['pluginId', 'instanceEpoch', 'failureThreshold']);
const FAILURE_KEYS = new Set(['code', 'stage']);
const FAILURE_CODE_SET = new Set([...RPC_ERROR_CODES, ...SCHEMA_ERROR_CODES]);
const FAILURE_STAGE_SET = new Set(SCHEMA_ERROR_STAGES);
const IDENTIFIER_PATTERN = /^[a-z][a-z0-9-]{0,62}$/;
const MAX_SCOPE_LENGTH = 512;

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
 * @param {string} field
 * @returns {number}
 */
function readPositiveInteger(value, field) {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 1) {
    throw policyFail(field, 'must be a positive safe integer', value);
  }
  return value;
}

/**
 * @param {unknown} value
 * @returns {CircuitBreakerOptions}
 */
function readOptions(value) {
  const field = 'circuit breaker options';
  const record = readPayload(value, field);
  checkClosedKeys(record, OPTION_KEYS, field);
  checkRequiredKeys(record, OPTION_KEYS, field);
  return {
    pluginId: readPluginId(record.pluginId, `${field}.pluginId`),
    instanceEpoch: readPositiveInteger(record.instanceEpoch, `${field}.instanceEpoch`),
    failureThreshold: readPositiveInteger(record.failureThreshold, `${field}.failureThreshold`),
  };
}

/**
 * @param {unknown} value
 * @returns {FailureRecord}
 */
function readFailureRecord(value) {
  const field = 'circuit breaker failure record';
  const record = readPayload(value, field);
  checkClosedKeys(record, FAILURE_KEYS, field);
  checkRequiredKeys(record, FAILURE_KEYS, field);
  const code = record.code;
  if (typeof code !== 'string' || !FAILURE_CODE_SET.has(code)) {
    throw policyFail(`${field}.code`, 'must be a code from the frozen failure taxonomy', code);
  }
  const stage = record.stage;
  if (typeof stage !== 'string' || !FAILURE_STAGE_SET.has(stage)) {
    throw policyFail(`${field}.stage`, 'must be a stage from the frozen failure taxonomy', stage);
  }
  return {
    code: /** @type {FailureCode} */ (code),
    stage: /** @type {SchemaErrorStage} */ (stage),
  };
}

/**
 * @param {unknown} value
 * @returns {string}
 */
function readRequestedScope(value) {
  if (
    typeof value !== 'string' ||
    value.length < 1 ||
    value.length > MAX_SCOPE_LENGTH ||
    /[\r\n]/.test(value)
  ) {
    throw policyFail(
      'circuit breaker request scope',
      `must be a single-line string of 1-${MAX_SCOPE_LENGTH} characters`,
      value,
    );
  }
  return value;
}

/**
 * Create one circuit breaker bound to a single plugin instance epoch.
 *
 * @param {unknown} options
 * @returns {CircuitBreaker}
 */
export function createCircuitBreaker(options) {
  const config = readOptions(options);
  /** @type {CircuitBreakerStateName} */
  let state = 'closed';
  let failureCount = 0;
  let probeOutstanding = false;
  /** @type {string | null} */
  let outstandingProbeDecisionId = null;
  /** @type {CircuitBreakerTransitionRecord[]} */
  const transitions = [];

  /**
   * @returns {CircuitBreakerSnapshot}
   */
  function snapshot() {
    return /** @type {CircuitBreakerSnapshot} */ (
      Object.freeze({
        state,
        pluginId: config.pluginId,
        instanceEpoch: config.instanceEpoch,
        failureCount,
        failureThreshold: config.failureThreshold,
        probeOutstanding,
      })
    );
  }

  /**
   * @param {CircuitBreakerTransitionEvent} event
   * @param {CircuitBreakerStateName} from
   * @param {string | null} linkedDecisionId
   * @param {FailureRecord | null} trigger
   * @returns {CircuitBreakerTransitionRecord}
   */
  function emitTransition(event, from, linkedDecisionId, trigger) {
    const record = /** @type {CircuitBreakerTransitionRecord} */ (
      Object.freeze({
        event,
        from,
        to: state,
        code: 'E_GUEST_QUARANTINED',
        stage: POLICY_STAGE,
        pluginId: config.pluginId,
        instanceEpoch: config.instanceEpoch,
        failureCount,
        failureThreshold: config.failureThreshold,
        probeOutstanding,
        linkedDecisionId,
        trigger: trigger === null ? null : Object.freeze({ ...trigger }),
      })
    );
    transitions.push(record);
    return record;
  }

  /**
   * @param {CircuitBreakerTransitionRecord | null} transition
   * @returns {CircuitBreakerTransitionResult}
   */
  function transitionResult(transition) {
    return Object.freeze({ snapshot: snapshot(), transition });
  }

  /**
   * Evaluate one request. The scope is preserved verbatim in the decision,
   * including a denial; it is never repaired or used as a capability grant.
   *
   * @param {unknown} scopeValue
   * @returns {CircuitBreakerEvaluation}
   */
  function evaluateRequest(scopeValue) {
    const scope = readRequestedScope(scopeValue);
    if (state === 'closed') {
      return Object.freeze({
        decision: createPolicyDecisionRecord('granted', scope),
        denial: null,
        transition: null,
      });
    }
    if (state === 'half_open' && !probeOutstanding) {
      const decision = createPolicyDecisionRecord('granted', scope);
      probeOutstanding = true;
      outstandingProbeDecisionId = decision.decisionId;
      const transition = emitTransition('probe_admitted', 'half_open', decision.decisionId, null);
      return Object.freeze({ decision, denial: null, transition });
    }
    const decision = createPolicyDecisionRecord('denied', scope);
    const expectation =
      state === 'open'
        ? 'circuit breaker is open and denies request flow'
        : 'circuit breaker permits only one outstanding half-open probe';
    const denial = /** @type {PolicyDenialMetadata} */ (
      Object.freeze({
        code: 'E_GUEST_QUARANTINED',
        field: POLICY_STAGE,
        expectation,
        actual: scope,
      })
    );
    return Object.freeze({ decision, denial, transition: null });
  }

  /**
   * @param {unknown} scope
   * @returns {PolicyDecisionRecord}
   */
  function assertRequestAdmitted(scope) {
    const evaluated = evaluateRequest(scope);
    if (evaluated.denial !== null) {
      throw wireDenial(
        evaluated.denial.code,
        evaluated.denial.field,
        evaluated.denial.expectation,
        evaluated.denial.actual,
        POLICY_STAGE,
      );
    }
    return evaluated.decision;
  }

  /**
   * Record one host-supplied failure. Failures are valid only in `closed`, or
   * for the outstanding half-open probe. A failure reported while open is a
   * structural transition error because denied requests never execute.
   *
   * @param {unknown} failure
   * @returns {CircuitBreakerTransitionResult}
   */
  function recordFailure(failure) {
    const trigger = readFailureRecord(failure);
    if (state === 'open') {
      throw policyFail(
        'circuit breaker failure record',
        'cannot be recorded while open because no request or probe is executing',
        state,
      );
    }
    if (state === 'half_open' && !probeOutstanding) {
      throw policyFail(
        'circuit breaker failure record',
        'requires an outstanding half-open probe',
        state,
      );
    }
    const from = state;
    failureCount += 1;
    if (state === 'half_open') {
      state = 'open';
      probeOutstanding = false;
      const linkedDecisionId = outstandingProbeDecisionId;
      outstandingProbeDecisionId = null;
      return transitionResult(emitTransition('probe_failed', from, linkedDecisionId, trigger));
    }
    if (failureCount >= config.failureThreshold) {
      state = 'open';
      return transitionResult(emitTransition('trip', from, null, trigger));
    }
    return transitionResult(null);
  }

  /**
   * Advance from open to half_open only on this explicit host observation.
   *
   * @returns {CircuitBreakerTransitionResult}
   */
  function observeCooldownElapsed() {
    if (state !== 'open') {
      throw policyFail('circuit breaker cooldown observation', 'is valid only while open', state);
    }
    state = 'half_open';
    return transitionResult(emitTransition('cooldown_elapsed', 'open', null, null));
  }

  /**
   * Complete the outstanding probe successfully, resetting to closed and
   * clearing the failure counter. Earlier decisions and transitions remain in
   * the audit log unchanged.
   *
   * @returns {CircuitBreakerTransitionResult}
   */
  function completeProbeSuccessfully() {
    if (state !== 'half_open' || !probeOutstanding) {
      throw policyFail(
        'circuit breaker probe success',
        'requires an outstanding half-open probe',
        state,
      );
    }
    const linkedDecisionId = outstandingProbeDecisionId;
    state = 'closed';
    failureCount = 0;
    probeOutstanding = false;
    outstandingProbeDecisionId = null;
    return transitionResult(emitTransition('reset', 'half_open', linkedDecisionId, null));
  }

  /**
   * @returns {CircuitBreakerTransitionRecord[]}
   */
  function getTransitions() {
    return /** @type {CircuitBreakerTransitionRecord[]} */ (deepFreeze([...transitions]));
  }

  return Object.freeze({
    evaluateRequest,
    assertRequestAdmitted,
    recordFailure,
    observeCooldownElapsed,
    completeProbeSuccessfully,
    snapshot,
    getTransitions,
  });
}
