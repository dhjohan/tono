/**
 * Host-side capability policy decision core (`docs/host-policy-spec.md` §2, §3, §10).
 *
 * This module is a pure decision layer: structured plain-JSON inputs in, frozen
 * decision records out. It performs no IO — no timers, sockets, DNS, filesystem, or
 * guest evaluation — and only compares strings. The import direction is deliberate:
 * the policy layer consumes the shared payload grammar (`isPlainObject`,
 * `readSdkPayloadObject`), the shared `capability.request` structure
 * (`validateCapabilityRequest`, `CAPABILITY_GROUPS`), and the frozen wire denial
 * (`SdkWireError` via `wireDenial`) from `src/membrane/sdk/` instead of duplicating
 * them; a later consolidation move of those shared pieces is a separate reviewed
 * change. Shape failures are `policyFail` at stage `policy` (`E_SCHEMA_INVALID`);
 * denials are never validation errors and use only the frozen wire taxonomy
 * (`E_CAP_DENIED` here) via `wireDenial`.
 */

import { randomBytes } from 'node:crypto';

import { deepFreeze } from '../manifest/canonical-json.mjs';
import { policyFail, SchemaError } from '../schema-error.mjs';
import { CAPABILITY_GROUPS, validateCapabilityRequest } from '../sdk/capability-request.mjs';
import { wireDenial } from '../sdk/errors.mjs';
import { isPlainObject, readSdkPayloadObject } from '../sdk/json-payload.mjs';

/**
 * @typedef {typeof CAPABILITY_GROUPS[number]} CapabilityGroup
 * @typedef {Object} PolicyDecisionRecord
 * @property {'granted' | 'denied'} decision
 * @property {string} decisionId
 * @property {string} scope
 * @typedef {Object} PolicyDenialPayload
 * @property {'E_CAP_DENIED'} code
 * @property {string} decisionId
 * @property {string} scope
 * @typedef {Object} PolicyIdentity
 * @property {string} pluginId
 * @property {number} instanceEpoch
 */

/** The `policy` stage of the membrane schema failure taxonomy. */
export const POLICY_STAGE = 'policy';

/**
 * Frozen mapping from each capability group of `CAPABILITY_GROUPS` to the manifest
 * location label used in scope strings. The labels follow
 * `docs/capability-manifest-spec.md` §5: groups whose approved targets live at a
 * sub-key of the manifest group carry that sub-key (`tools` -> `tools.register`,
 * `net` -> `net.egress`, `secrets` -> `secrets.proxyHeaders`, `ui` -> `ui.slots`);
 * the remaining groups (`hooks`, `fs`, `kv`, `limits`) carry their approval at the
 * group level in this slice's scope grammar, so their label is the bare group name
 * — the manifest's `hooks.subscribe` / `fs.read` / `fs.write` arrays are later-slice
 * detail, not part of the group names of §5.
 *
 * @type {Record<CapabilityGroup, string>}
 */
export const POLICY_SCOPE_LABELS = Object.freeze({
  tools: 'tools.register',
  hooks: 'hooks',
  ui: 'ui.slots',
  fs: 'fs',
  net: 'net.egress',
  secrets: 'secrets.proxyHeaders',
  kv: 'kv',
  limits: 'limits',
});

const CAPABILITY_GROUP_SET = new Set(CAPABILITY_GROUPS);
const DECISION_RESULT_KEYS = new Set(['decision', 'decisionId', 'scope']);
const DENIAL_PAYLOAD_KEYS = new Set(['code', 'decisionId', 'scope']);
const DECISION_VALUES = new Set(['granted', 'denied']);
const IDENTITY_KEYS = new Set(['pluginId', 'instanceEpoch']);
const DECISION_ID_PATTERN = /^dec-[0-9a-f]{16}$/;
const MAX_SCOPE_LENGTH = 512;
const MAX_TARGET_LENGTH = 512;

/**
 * Read one policy payload as an owned plain-object clone through the shared SDK
 * ingestion, re-raising its structural failures at stage `policy`. The caller's
 * value is never mutated or frozen.
 *
 * @param {unknown} value
 * @param {string} field
 * @returns {Record<string, unknown>}
 */
function readPolicyPayloadObject(value, field) {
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
    if (!(key in record)) {
      throw policyFail(`${field}.${key}`, 'is required', undefined);
    }
  }
}

/**
 * Read a bounded single-line string. The source text is returned unchanged: it is
 * never normalized, trimmed, or repaired.
 *
 * @param {unknown} value
 * @param {string} field
 * @param {number} maxLength
 * @returns {string}
 */
function readBoundedSingleLineString(value, field, maxLength) {
  if (typeof value !== 'string' || value.length < 1 || value.length > maxLength) {
    throw policyFail(field, `must be a single-line string of 1-${maxLength} characters`, value);
  }
  if (/[\r\n]/.test(value)) {
    throw policyFail(field, 'must not contain line breaks', value);
  }
  return value;
}

/**
 * @param {unknown} value
 * @param {string} field
 * @returns {string}
 */
function readPolicyDecisionId(value, field) {
  if (typeof value !== 'string' || !DECISION_ID_PATTERN.test(value)) {
    throw policyFail(field, 'must match the dec-0..f decision identifier shape', value);
  }
  return value;
}

/**
 * Build the deterministic scope string for one capability group and target:
 * `<label> <target>` (eg `net.egress api.example.com:443`), or the bare label when
 * the group carries no target (`limits`). The target text is never normalized,
 * trimmed, or repaired. An unknown group is a `policyFail` validation failure, not
 * a denial.
 *
 * @param {unknown} capability
 * @param {unknown} target
 * @returns {string}
 */
export function buildPolicyScope(capability, target) {
  const field = 'policy scope';
  if (typeof capability !== 'string' || !CAPABILITY_GROUP_SET.has(capability)) {
    throw policyFail(
      `${field}.capability`,
      `must be one of: ${CAPABILITY_GROUPS.join(', ')}`,
      capability,
    );
  }
  const label = POLICY_SCOPE_LABELS[/** @type {CapabilityGroup} */ (capability)];
  if (capability === 'limits') {
    return label;
  }
  const targetText = readBoundedSingleLineString(target, `${field}.target`, MAX_TARGET_LENGTH);
  return `${label} ${targetText}`;
}

/**
 * Validate one policy decision record `{ decision: 'granted' | 'denied', decisionId,
 * scope }` (`docs/host-policy-spec.md` §2). The key set is closed; `decisionId` must
 * match `/^dec-[0-9a-f]{16}$/`; `scope` is a non-empty single-line string of 1..512
 * characters and is never normalized. Malformed input is a `policyFail` at stage
 * `policy` — never a wire denial. Returns a deeply frozen clone in canonical field
 * order; the caller's value is never mutated or frozen.
 *
 * @param {unknown} value
 * @returns {PolicyDecisionRecord}
 */
export function validatePolicyDecision(value) {
  const field = 'policy decision record';
  const record = readPolicyPayloadObject(value, field);
  checkClosedKeys(record, DECISION_RESULT_KEYS, field);
  checkRequiredKeys(record, DECISION_RESULT_KEYS, field);
  const decision = record.decision;
  if (typeof decision !== 'string' || !DECISION_VALUES.has(decision)) {
    throw policyFail(`${field}.decision`, 'must be one of: granted, denied', decision);
  }
  const decisionId = readPolicyDecisionId(record.decisionId, `${field}.decisionId`);
  const scope = readBoundedSingleLineString(record.scope, `${field}.scope`, MAX_SCOPE_LENGTH);
  /** @type {PolicyDecisionRecord} */
  const decisionRecord = {
    decision: /** @type {'granted' | 'denied'} */ (decision),
    decisionId,
    scope,
  };
  return /** @type {PolicyDecisionRecord} */ (deepFreeze(decisionRecord));
}

/**
 * Create one CSPRNG-backed decision identifier. This is the policy layer's
 * single decision-ID creation path: every policy and UI surface that emits a
 * record uses it, so `node:crypto` stays confined to this module.
 *
 * @returns {string}
 */
export function createPolicyDecisionId() {
  return `dec-${randomBytes(8).toString('hex')}`;
}

/**
 * Create one frozen policy decision record. `decision` and `scope` are
 * validated by `validatePolicyDecision`; a malformed value is a `policyFail`
 * at stage `policy`, never a denial.
 *
 * @param {'granted' | 'denied'} decision
 * @param {string} scope
 * @returns {PolicyDecisionRecord}
 */
export function createPolicyDecisionRecord(decision, scope) {
  return validatePolicyDecision({
    decision,
    decisionId: createPolicyDecisionId(),
    scope,
  });
}

/**
 * Validate one host-side denial payload `{ code: 'E_CAP_DENIED', decisionId, scope }`
 * (`docs/host-policy-spec.md` §2). The key set is closed and `code` is exactly
 * `E_CAP_DENIED`; `decisionId` and `scope` follow the decision-record rules. Any
 * invalidity is a `policyFail` at stage `policy`. Returns a deeply frozen clone in
 * canonical field order; the caller's value is never mutated or frozen.
 *
 * @param {unknown} value
 * @returns {PolicyDenialPayload}
 */
export function validatePolicyDenial(value) {
  const field = 'policy denial payload';
  const record = readPolicyPayloadObject(value, field);
  checkClosedKeys(record, DENIAL_PAYLOAD_KEYS, field);
  checkRequiredKeys(record, DENIAL_PAYLOAD_KEYS, field);
  const code = record.code;
  if (code !== 'E_CAP_DENIED') {
    throw policyFail(`${field}.code`, 'must be exactly "E_CAP_DENIED" on a denial payload', code);
  }
  const decisionId = readPolicyDecisionId(record.decisionId, `${field}.decisionId`);
  const scope = readBoundedSingleLineString(record.scope, `${field}.scope`, MAX_SCOPE_LENGTH);
  /** @type {PolicyDenialPayload} */
  const denial = { code, decisionId, scope };
  return /** @type {PolicyDenialPayload} */ (deepFreeze(denial));
}

/**
 * Read and validate the mounted-instance identity `{ pluginId, instanceEpoch }`.
 *
 * @param {unknown} value
 * @returns {PolicyIdentity}
 */
function readPolicyIdentity(value) {
  const field = 'policy identity';
  const record = readPolicyPayloadObject(value, field);
  checkClosedKeys(record, IDENTITY_KEYS, field);
  checkRequiredKeys(record, IDENTITY_KEYS, field);
  const pluginId = readBoundedSingleLineString(
    record.pluginId,
    `${field}.pluginId`,
    MAX_TARGET_LENGTH,
  );
  const instanceEpoch = record.instanceEpoch;
  if (typeof instanceEpoch !== 'number' || !Number.isInteger(instanceEpoch) || instanceEpoch < 1) {
    throw policyFail(`${field}.instanceEpoch`, 'must be a positive integer', instanceEpoch);
  }
  return { pluginId, instanceEpoch };
}

/**
 * Read the caller-supplied approved-scope record: a plain-JSON record from a scope
 * label (or a bare group name) to an array of approved target strings. Every value
 * must be an array of bounded single-line strings; anything else is a `policyFail`
 * at stage `policy`. Keys other than the request's label and group name are carried
 * but never consulted. The caller's value is never mutated or frozen.
 *
 * @param {unknown} value
 * @returns {Record<string, string[]>}
 */
function readApprovedScopes(value) {
  const field = 'policy approved scopes';
  const record = readPolicyPayloadObject(value, field);
  /** @type {Record<string, string[]>} */
  const scopes = {};
  for (const key of Object.keys(record)) {
    const entry = record[key];
    if (!Array.isArray(entry)) {
      throw policyFail(`${field}.${key}`, 'must be an array of approved targets', entry);
    }
    /** @type {string[]} */
    const targets = [];
    for (let index = 0; index < entry.length; index += 1) {
      targets.push(
        readBoundedSingleLineString(entry[index], `${field}.${key}[${index}]`, MAX_TARGET_LENGTH),
      );
    }
    scopes[key] = targets;
  }
  return scopes;
}

/**
 * Build the frozen decision record for one evaluated request, and the denial
 * reason when the decision is a denial. The `actual`-facing text of a denial is
 * the requested scope verbatim — never a repaired or trimmed form.
 *
 * @param {'granted' | 'denied'} decision
 * @param {string} scope
 * @param {string} [reason]
 * @returns {{ record: PolicyDecisionRecord, reason?: string }}
 */
function buildPolicyDecision(decision, scope, reason) {
  const record = createPolicyDecisionRecord(decision, scope);
  return reason === undefined ? { record } : { record, reason };
}

/**
 * Evaluate one `capability.request` against the mounted identity and the approved
 * scope record — the scope/identity decision of `docs/host-policy-spec.md` §3 and
 * §2: every evaluation produces exactly one decision record, returned frozen, and
 * the host adapter is what translates a denial onto the wire `error` frame.
 *
 * - `request` is validated with the shared `validateCapabilityRequest`; a malformed
 *   request is a validation failure at the SDK stage, never a denial.
 * - `identity` is the mounted `{ pluginId, instanceEpoch }`; a request whose
 *   `pluginId` or `instanceEpoch` differs is denied durably, never a validation
 *   error.
 * - `approvedScopes` maps a scope label (or the bare group name — both are accepted,
 *   the label is preferred when both are present) to the array of approved targets.
 *   Approval is exact match only: no wildcard, suffix, subdomain, or empty-means-all
 *   widening; an absent key or an empty array denies, including group `limits`, for
 *   which an empty approved array means no capability (`docs/host-policy-spec.md`
 *   §3, manifest spec §3.8).
 *
 * No IO: this function only compares strings. A denial is never converted into a
 * validation error, and a validation failure is never converted into a denial.
 *
 * @param {unknown} request
 * @param {unknown} approvedScopes
 * @param {unknown} identity
 * @returns {PolicyDecisionRecord}
 */
export function evaluatePolicyScope(request, approvedScopes, identity) {
  const params = validateCapabilityRequest(request);
  const mounted = readPolicyIdentity(identity);
  const scopes = readApprovedScopes(approvedScopes);
  const label = POLICY_SCOPE_LABELS[/** @type {CapabilityGroup} */ (params.capability)];
  const scope = buildPolicyScope(params.capability, params.target);
  if (params.pluginId !== mounted.pluginId || params.instanceEpoch !== mounted.instanceEpoch) {
    return buildPolicyDecision('denied', scope, 'identity mismatch').record;
  }
  const hasLabelKey = Object.prototype.hasOwnProperty.call(scopes, label);
  const hasGroupKey = Object.prototype.hasOwnProperty.call(scopes, params.capability);
  const approvedTargets = hasLabelKey
    ? scopes[label]
    : hasGroupKey
      ? scopes[params.capability]
      : undefined;
  if (approvedTargets === undefined || approvedTargets.length === 0) {
    // An absent group or an empty approved array means no capability
    // (`docs/host-policy-spec.md` §3, manifest spec §3.8): never empty-means-all.
    return buildPolicyDecision('denied', scope, 'scope not approved').record;
  }
  // Group `limits` carries bounds, not a target allowlist: its scope string drops
  // the target, so approval is presence of a non-empty approved array. Every other
  // group approves on an exact target match only.
  if (params.capability === 'limits') {
    return buildPolicyDecision('granted', scope).record;
  }
  if (approvedTargets.includes(params.target)) {
    return buildPolicyDecision('granted', scope).record;
  }
  return buildPolicyDecision('denied', scope, 'scope not approved').record;
}

/**
 * Fail-closed wrapper over `evaluatePolicyScope`: returns the frozen granted record
 * when the decision grants, and otherwise throws the durable wire denial
 * `E_CAP_DENIED` at stage `policy`, whose `expected` text names the manifest path
 * and the denial reason and whose `actual` carries the requested scope verbatim.
 * A denial is never converted into a validation error and never retried.
 *
 * @param {unknown} request
 * @param {unknown} approvedScopes
 * @param {unknown} identity
 * @returns {PolicyDecisionRecord}
 */
export function assertPolicyScopeApproved(request, approvedScopes, identity) {
  const record = evaluatePolicyScope(request, approvedScopes, identity);
  if (record.decision === 'granted') {
    return record;
  }
  const params = validateCapabilityRequest(request);
  const label = POLICY_SCOPE_LABELS[/** @type {CapabilityGroup} */ (params.capability)];
  throw wireDenial(
    'E_CAP_DENIED',
    POLICY_STAGE,
    `approved manifest path capabilities.${label} denies the request (decision ${record.decisionId})`,
    record.scope,
    POLICY_STAGE,
  );
}

/**
 * The decision record is this module's only output shape: a granted or denied
 * record validated by `validatePolicyDecision`. The denial payload of
 * `docs/host-policy-spec.md` §2 (`{ code: 'E_CAP_DENIED', decisionId, scope }`) is
 * built by the host adapter from a denied record, never by this pure layer.
 */
