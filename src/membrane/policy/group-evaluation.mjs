/**
 * Host-side capability group evaluation: the manifest-derivation slice of the
 * Phase D Capability Policy Engine (`docs/host-policy-spec.md` §3, slice D2b).
 *
 * This module is the pure layer between the approved manifest `capabilities`
 * object (`docs/capability-manifest-spec.md` §5) and slice 1's decision core
 * (`./decision.mjs`): plain JSON in, deeply frozen records out. It performs no
 * IO — no timers, sockets, DNS, filesystem, or guest evaluation — and never
 * mutates or freezes caller input: every payload is read as an owned clone
 * through the shared SDK ingestion (`isPlainObject` + `readSdkPayloadObject`).
 *
 * The group-to-manifest mapping is derived from manifest spec §5:
 *
 * | group     | manifest location (`POLICY_SCOPE_LABELS`) | matching   | approved targets inside the group            |
 * | --------- | ----------------------------------------- | ---------- | -------------------------------------------- |
 * | `tools`   | `tools.register`                          | target     | `register` array (§5.1)                      |
 * | `hooks`   | `hooks`                                   | target     | `subscribe` array (§5.2)                     |
 * | `ui`      | `ui.slots`                                | target     | `slots` array (§5.3)                         |
 * | `fs`      | `fs`                                      | target     | union of `read` + `write` arrays (§5.4); the
 *   access mode itself is authorized separately by `assertFsScopeApproved`,
 *   because §5.4 grants `read` and `write` independently                       |
 * | `net`     | `net.egress`                              | target     | `egress` entries verbatim, `host:port` (§5.5)|
 * | `secrets` | `secrets.proxyHeaders`                    | target     | one target per entry `host` field (§5.6)     |
 * | `kv`      | `kv`                                      | presence   | bound key `maxBytes` (§5.7)                  |
 * | `limits`  | `limits`                                  | presence   | no single bound key; §5.8 bound keys         |
 *
 * Failure taxonomy stays exactly as frozen in slice 1: a malformed manifest
 * group or identity is a `policyFail` (`E_SCHEMA_INVALID` at stage `policy`) —
 * never a denial and never a widened grant — while a structurally valid request
 * outside the approved scope is the frozen wire denial `E_CAP_DENIED` at stage
 * `policy` raised by slice 1's `assertPolicyScopeApproved` and propagated here
 * unchanged. A malformed `capability.request` is a `SchemaError` at stage `sdk`
 * from the shared `validateCapabilityRequest`, never a denial.
 */

import { deepFreeze } from '../manifest/canonical-json.mjs';
import { policyFail, SchemaError } from '../schema-error.mjs';
import { CAPABILITY_GROUPS, validateCapabilityRequest } from '../sdk/capability-request.mjs';
import { wireDenial } from '../sdk/errors.mjs';
import { isPlainObject, readSdkPayloadObject } from '../sdk/json-payload.mjs';
import {
  assertPolicyScopeApproved,
  createPolicyDecisionRecord,
  evaluatePolicyScope,
  POLICY_SCOPE_LABELS,
  POLICY_STAGE,
} from './decision.mjs';

/**
 * @typedef {typeof CAPABILITY_GROUPS[number]} CapabilityGroup
 * @typedef {import('./decision.mjs').PolicyIdentity} PolicyIdentity
 * @typedef {import('./decision.mjs').PolicyDecisionRecord} PolicyDecisionRecord
 * @typedef {Object} GroupEvaluator
 * @property {string} label the manifest location of the group's approval: the
 *   `POLICY_SCOPE_LABELS` value of slice 1.
 * @property {'target' | 'presence'} matching `target` groups approve on an exact
 *   manifest target match; `presence` groups carry a bound, not an allowlist.
 * @property {string | null} targetsKey the manifest key inside the group holding
 *   the approved target list; null for `fs`, `secrets`, and presence groups.
 * @property {string[] | null} unionKeys the manifest keys unioned into the target
 *   list, in order (`fs`: `read` then `write`); null for every other group.
 * @property {string | null} entryField the `proxyHeaders` entry field used as the
 *   approved target (`secrets`: `host`); null for every other group.
 * @property {string | null} boundKey the manifest key naming the approved bound of
 *   a presence group (`kv`: `maxBytes`); null for `limits`, which carries no
 *   single bound key.
 * @typedef {Record<string, string[]>} ApprovedScopesRecord the record slice 1's
 *   `evaluatePolicyScope` consumes: one key per scope label, mapping to that
 *   group's array of approved target strings.
 * @typedef {Object} FsScopeEvaluation
 * @property {import('./decision.mjs').PolicyDecisionRecord} decision
 * @property {string | null} scope the approved token when granted
 * @property {{ code: 'E_CAP_DENIED', field: string, expectation: string, actual: string } | null} denial
 */

const CAPABILITY_GROUP_SET = new Set(CAPABILITY_GROUPS);
const MAX_TARGET_LENGTH = 512;
const IDENTITY_KEYS = new Set(['pluginId', 'instanceEpoch']);
const SECRET_HEADER_ENTRY_KEYS = new Set(['host', 'header', 'secretRef']);
const UI_REQUIRED_KEYS = new Set(['maxFrameBytes', 'maxHz']);

/**
 * Closed key set of each manifest capability group, taken from the §5 group
 * tables (`tools`: `register`/`allowOverrideBuiltins`, `hooks`:
 * `subscribe`/`canMutateToolArgs`/`canBlockToolCall`, `ui`:
 * `slots`/`maxFrameBytes`/`maxHz`, `fs`: `read`/`write`, `net`:
 * `egress`/`allowPrivateIps`, `secrets`: `proxyHeaders`, `kv`: `maxBytes`,
 * `limits`: the five §5.8 bound keys). An unknown key inside a group is a
 * `policyFail`, never ignored (manifest spec §3.8).
 *
 * @type {Record<CapabilityGroup, Set<string>>}
 */
const GROUP_ALLOWED_KEYS = {
  tools: new Set(['register', 'allowOverrideBuiltins']),
  hooks: new Set(['subscribe', 'canMutateToolArgs', 'canBlockToolCall']),
  ui: new Set(['slots', 'maxFrameBytes', 'maxHz']),
  fs: new Set(['read', 'write']),
  net: new Set(['egress', 'allowPrivateIps']),
  secrets: new Set(['proxyHeaders']),
  kv: new Set(['maxBytes']),
  limits: new Set([
    'memoryBytes',
    'initTimeoutMs',
    'callTimeoutMs',
    'fuelPerCall',
    'maxInflightHostCalls',
  ]),
};

/**
 * @param {GroupEvaluator} evaluator
 * @returns {GroupEvaluator}
 */
function freezeEvaluator(evaluator) {
  return /** @type {GroupEvaluator} */ (Object.freeze(evaluator));
}

/**
 * Frozen mapping from each capability group of `CAPABILITY_GROUPS` to the
 * metadata describing its approval rule, per the §5 mapping table in the module
 * header: the manifest location (`POLICY_SCOPE_LABELS` value), whether the group
 * is target-matched or presence-based, and which manifest key holds the
 * approved targets.
 *
 * @type {Record<CapabilityGroup, GroupEvaluator>}
 */
export const GROUP_EVALUATORS = /** @type {Record<CapabilityGroup, GroupEvaluator>} */ (
  Object.freeze({
    tools: freezeEvaluator({
      label: POLICY_SCOPE_LABELS.tools,
      matching: 'target',
      targetsKey: 'register',
      unionKeys: null,
      entryField: null,
      boundKey: null,
    }),
    hooks: freezeEvaluator({
      label: POLICY_SCOPE_LABELS.hooks,
      matching: 'target',
      targetsKey: 'subscribe',
      unionKeys: null,
      entryField: null,
      boundKey: null,
    }),
    ui: freezeEvaluator({
      label: POLICY_SCOPE_LABELS.ui,
      matching: 'target',
      targetsKey: 'slots',
      unionKeys: null,
      entryField: null,
      boundKey: null,
    }),
    fs: freezeEvaluator({
      label: POLICY_SCOPE_LABELS.fs,
      matching: 'target',
      targetsKey: null,
      unionKeys: ['read', 'write'],
      entryField: null,
      boundKey: null,
    }),
    net: freezeEvaluator({
      label: POLICY_SCOPE_LABELS.net,
      matching: 'target',
      targetsKey: 'egress',
      unionKeys: null,
      entryField: null,
      boundKey: null,
    }),
    secrets: freezeEvaluator({
      label: POLICY_SCOPE_LABELS.secrets,
      matching: 'target',
      targetsKey: 'proxyHeaders',
      unionKeys: null,
      entryField: 'host',
      boundKey: null,
    }),
    kv: freezeEvaluator({
      label: POLICY_SCOPE_LABELS.kv,
      matching: 'presence',
      targetsKey: null,
      unionKeys: null,
      entryField: null,
      boundKey: 'maxBytes',
    }),
    limits: freezeEvaluator({
      label: POLICY_SCOPE_LABELS.limits,
      matching: 'presence',
      targetsKey: null,
      unionKeys: null,
      entryField: null,
      boundKey: null,
    }),
  })
);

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
    if (!Object.prototype.hasOwnProperty.call(record, key)) {
      throw policyFail(`${field}.${key}`, 'is required', undefined);
    }
  }
}

/**
 * @param {Record<string, unknown>} record
 * @param {string} key
 * @returns {boolean}
 */
function hasOwn(record, key) {
  return Object.prototype.hasOwnProperty.call(record, key);
}

/**
 * Read a bounded single-line target string. The source text is returned
 * unchanged: it is never normalized, trimmed, or repaired.
 *
 * @param {unknown} value
 * @param {string} field
 * @returns {string}
 */
function readTargetString(value, field) {
  if (typeof value !== 'string' || value.length < 1 || value.length > MAX_TARGET_LENGTH) {
    throw policyFail(
      field,
      `must be a single-line string of 1-${MAX_TARGET_LENGTH} characters`,
      value,
    );
  }
  if (/[\r\n]/.test(value)) {
    throw policyFail(field, 'must not contain line breaks', value);
  }
  return value;
}

/**
 * Read one approved-target array: a plain array of bounded single-line strings,
 * kept verbatim and in manifest order.
 *
 * @param {unknown} value
 * @param {string} field
 * @returns {string[]}
 */
function readTargetList(value, field) {
  if (!Array.isArray(value)) {
    throw policyFail(field, 'must be an array of approved targets', value);
  }
  /** @type {string[]} */
  const targets = [];
  for (let index = 0; index < value.length; index += 1) {
    targets.push(readTargetString(value[index], `${field}[${index}]`));
  }
  return targets;
}

/**
 * @param {unknown} value
 * @param {string} field
 * @returns {boolean}
 */
function readBooleanFlag(value, field) {
  if (typeof value !== 'boolean') {
    throw policyFail(field, 'must be a boolean', value);
  }
  return value;
}

/**
 * `membrane.v1` admits only `false` for the no-true-exception flags
 * (`allowOverrideBuiltins`, `canMutateToolArgs`, `allowPrivateIps`). The
 * manifest stage rejects `true` for the same reason; the policy layer repeats
 * the check so a manifest bypassing that layer cannot smuggle an escalation
 * through `deriveApprovedScopes` directly.
 *
 * @param {unknown} value
 * @param {string} field
 * @returns {false}
 */
function readFalseOnlyFlag(value, field) {
  if (value !== false) {
    throw policyFail(field, 'must be exactly false; true grants are not supported', value);
  }
  return false;
}

/**
 * @param {unknown} value
 * @param {string} field
 * @returns {number}
 */
function readPositiveInteger(value, field) {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < 1) {
    throw policyFail(field, 'must be a positive integer', value);
  }
  return value;
}

/**
 * Validate the mounted-instance identity carried into derivation. Slice 1's
 * `evaluatePolicyScope` re-validates the same `{ pluginId, instanceEpoch }`
 * contract when it binds identity to the decision; checking it here as well
 * means a malformed identity fails closed at stage `policy` before any scope is
 * derived.
 *
 * @param {unknown} value
 * @returns {PolicyIdentity}
 */
function readDerivationIdentity(value) {
  const field = 'policy identity';
  const record = readPolicyPayloadObject(value, field);
  checkClosedKeys(record, IDENTITY_KEYS, field);
  checkRequiredKeys(record, IDENTITY_KEYS, field);
  const pluginId = readTargetString(record.pluginId, `${field}.pluginId`);
  const instanceEpoch = readPositiveInteger(record.instanceEpoch, `${field}.instanceEpoch`);
  return { pluginId, instanceEpoch };
}

/**
 * Validate the non-target keys a present group carries. Structural shape is
 * checked here (closed key sets, booleans, positive integers), and the three
 * no-true-exception flags of `membrane.v1` (`tools.allowOverrideBuiltins`,
 * `hooks.canMutateToolArgs`, `net.allowPrivateIps`) must be exactly `false`;
 * `true` is rejected here even if a caller bypasses the manifest stage. The
 * value grammars and per-key ranges of §4/§5 (tool names, DNS hosts, ports,
 * enums, numeric bounds) are validated at the manifest stage and are
 * deliberately not re-derived in this layer.
 *
 * @param {CapabilityGroup} groupName
 * @param {Record<string, unknown>} group
 * @param {string} field
 */
function validateGroupAuxKeys(groupName, group, field) {
  switch (groupName) {
    case 'tools':
      if (hasOwn(group, 'allowOverrideBuiltins')) {
        readFalseOnlyFlag(group.allowOverrideBuiltins, `${field}.allowOverrideBuiltins`);
      }
      break;
    case 'hooks':
      if (hasOwn(group, 'canMutateToolArgs')) {
        readFalseOnlyFlag(group.canMutateToolArgs, `${field}.canMutateToolArgs`);
      }
      if (hasOwn(group, 'canBlockToolCall')) {
        readBooleanFlag(group.canBlockToolCall, `${field}.canBlockToolCall`);
      }
      break;
    case 'ui':
      // §5.3: `maxFrameBytes` and `maxHz` are required whenever the `ui` group
      // is present; `slots` stays optional and is derived only when carried.
      checkRequiredKeys(group, UI_REQUIRED_KEYS, field);
      for (const key of ['maxFrameBytes', 'maxHz']) {
        readPositiveInteger(group[key], `${field}.${key}`);
      }
      break;
    case 'net':
      if (hasOwn(group, 'allowPrivateIps')) {
        readFalseOnlyFlag(group.allowPrivateIps, `${field}.allowPrivateIps`);
      }
      break;
    case 'kv':
      checkRequiredKeys(group, new Set(['maxBytes']), field);
      break;
    case 'limits':
      checkRequiredKeys(group, GROUP_ALLOWED_KEYS.limits, field);
      break;
    default:
      break;
  }
}

/**
 * Derive the target list of the `fs` group: the union of `fs.read` and `fs.write`
 * in a documented deterministic order — every `read` entry in manifest array
 * order, then every `write` entry in manifest array order, with a token approved
 * by both lists kept once, at its first occurrence.
 *
 * @param {Record<string, unknown>} group
 * @param {string} field
 * @param {string[]} unionKeys
 * @returns {string[]}
 */
function deriveUnionTargets(group, field, unionKeys) {
  /** @type {string[]} */
  const targets = [];
  const seen = new Set();
  for (const key of unionKeys) {
    if (!hasOwn(group, key)) {
      continue;
    }
    for (const target of readTargetList(group[key], `${field}.${key}`)) {
      if (!seen.has(target)) {
        seen.add(target);
        targets.push(target);
      }
    }
  }
  return targets;
}

/**
 * Derive the target list of the `secrets` group from `proxyHeaders`: one approved
 * target per distinct `host`, in first-occurrence order. The target is the
 * entry's own `host` field copied verbatim — a port is preserved exactly when
 * the entry carries one and is never synthesized, trimmed, or stripped — and
 * the entry must carry exactly the closed §5.6 key set `host`/`header`/
 * `secretRef`, each a bounded single-line string.
 *
 * @param {Record<string, unknown>} group
 * @param {string} field
 * @param {string} targetsKey
 * @param {string} entryField
 * @returns {string[]}
 */
function deriveEntryFieldTargets(group, field, targetsKey, entryField) {
  const entries = group[targetsKey];
  if (!Array.isArray(entries)) {
    throw policyFail(`${field}.${targetsKey}`, 'must be an array of proxy header entries', entries);
  }
  /** @type {string[]} */
  const targets = [];
  const seen = new Set();
  for (let index = 0; index < entries.length; index += 1) {
    const entryFieldPath = `${field}.${targetsKey}[${index}]`;
    const entryValue = entries[index];
    if (!isPlainObject(entryValue)) {
      throw policyFail(entryFieldPath, 'must be a plain object', entryValue);
    }
    const entry = /** @type {Record<string, unknown>} */ (entryValue);
    checkClosedKeys(entry, SECRET_HEADER_ENTRY_KEYS, entryFieldPath);
    checkRequiredKeys(entry, SECRET_HEADER_ENTRY_KEYS, entryFieldPath);
    const host = readTargetString(entry[entryField], `${entryFieldPath}.${entryField}`);
    readTargetString(entry.header, `${entryFieldPath}.header`);
    readTargetString(entry.secretRef, `${entryFieldPath}.secretRef`);
    if (!seen.has(host)) {
      seen.add(host);
      targets.push(host);
    }
  }
  return targets;
}

/**
 * Derive the presence marker of a `presence` group (`kv`, `limits`): a
 * single-element array so slice 1's non-empty-array rule records the group as
 * carrying a capability. When the group carries its bound key (`kv.maxBytes`),
 * the marker names that bound (`kv.maxBytes`); otherwise the marker is the bare
 * scope label (`kv`, or `limits`, whose §5.8 shape carries no single bound key).
 * Every bound value the group carries must be a positive integer.
 *
 * @param {Record<string, unknown>} group
 * @param {string} field
 * @param {GroupEvaluator} evaluator
 * @returns {string[]}
 */
function derivePresenceMarker(group, field, evaluator) {
  const boundKey = evaluator.boundKey;
  for (const key of Object.keys(group)) {
    readPositiveInteger(group[key], `${field}.${key}`);
  }
  if (boundKey !== null && hasOwn(group, boundKey)) {
    return [`${evaluator.label}.${boundKey}`];
  }
  return [evaluator.label];
}

/**
 * Derive the `approvedScopes` record slice 1's `evaluatePolicyScope` consumes
 * from the approved manifest `capabilities` object (plain JSON, read through the
 * shared strict ingestion; the caller's value is never mutated or frozen).
 * One key per scope label (`POLICY_SCOPE_LABELS` value) maps to that group's
 * array of approved target strings, plus the per-group derived targets the
 * manifest implies:
 *
 * - `tools`: every entry of `capabilities.tools.register`.
 * - `hooks`: every entry of `capabilities.hooks.subscribe`.
 * - `ui`: the slot names the manifest approves via `capabilities.ui.slots`. A
 *   `ui` group that carries only its `maxFrameBytes`/`maxHz` limits and no
 *   `slots` list approves no slot target, so no `ui.slots` key is derived.
 * - `fs`: the `fs` label maps to the union of `fs.read` and `fs.write` — `read`
 *   entries in manifest order, then `write` entries in manifest order, first
 *   occurrence wins on duplicates.
 * - `net`: `capabilities.net.egress` entries verbatim (`host:port` source text;
 *   the egress grammar itself is validated at the manifest/SDK stages).
 * - `secrets`: one target per distinct `host` of `capabilities.secrets.proxyHeaders`,
 *   each the entry's own `host` field verbatim (a port is kept exactly when the
 *   entry carries one), in first-occurrence order.
 * - `kv` / `limits`: presence-based — the derived value is the bound marker
 *   `kv.maxBytes` when the manifest carries `kv.maxBytes`, else the bare label
 *   (`kv`, or `limits`), so slice 1's presence rule applies to the non-empty array.
 *
 * A group the manifest does not carry means no capability: no key is added, an
 * absent or empty target list adds no key, and no empty array is ever invented —
 * never a fuzzy default. A malformed group shape (non-object group, unknown
 * group or unknown key inside a group, wrong value type) is a `policyFail` at
 * stage `policy`, never a denial and never a widened grant. An absent
 * `capabilities` value is valid and derives the empty record (manifest spec
 * §3.8). Returns a deeply frozen record.
 *
 * @param {unknown} manifestCapabilities
 * @param {unknown} identity
 * @returns {ApprovedScopesRecord}
 */
export function deriveApprovedScopes(manifestCapabilities, identity) {
  readDerivationIdentity(identity);
  if (manifestCapabilities === undefined) {
    return /** @type {ApprovedScopesRecord} */ (deepFreeze({}));
  }
  const field = 'manifest capabilities';
  const record = readPolicyPayloadObject(manifestCapabilities, field);
  checkClosedKeys(record, CAPABILITY_GROUP_SET, field);
  /** @type {ApprovedScopesRecord} */
  const scopes = {};
  for (const groupName of CAPABILITY_GROUPS) {
    if (!hasOwn(record, groupName)) {
      // An absent group means no capability: no key is added.
      continue;
    }
    const evaluator = GROUP_EVALUATORS[groupName];
    const groupField = `${field}.${groupName}`;
    const groupValue = record[groupName];
    if (!isPlainObject(groupValue)) {
      throw policyFail(groupField, 'must be a plain object', groupValue);
    }
    const group = /** @type {Record<string, unknown>} */ (groupValue);
    checkClosedKeys(group, GROUP_ALLOWED_KEYS[groupName], groupField);
    validateGroupAuxKeys(groupName, group, groupField);
    if (evaluator.matching === 'presence') {
      scopes[evaluator.label] = derivePresenceMarker(group, groupField, evaluator);
      continue;
    }
    /** @type {string[] | null} */
    let targets = null;
    const unionKeys = evaluator.unionKeys;
    const entryField = evaluator.entryField;
    const targetsKey = evaluator.targetsKey;
    if (unionKeys !== null) {
      targets = deriveUnionTargets(group, groupField, unionKeys);
    } else if (entryField !== null && targetsKey !== null) {
      if (hasOwn(group, targetsKey)) {
        targets = deriveEntryFieldTargets(group, groupField, targetsKey, entryField);
      }
    } else if (targetsKey !== null && hasOwn(group, targetsKey)) {
      targets = readTargetList(group[targetsKey], `${groupField}.${targetsKey}`);
    }
    if (targets !== null && targets.length > 0) {
      scopes[evaluator.label] = targets;
    }
    // A null or empty target list means no capability in this group: no key is
    // added and no empty array is invented (manifest spec §3.8).
  }
  return /** @type {ApprovedScopesRecord} */ (deepFreeze(scopes));
}

/**
 * Evaluate one `capability.request` against the approved manifest
 * `capabilities` object and the mounted identity — the full §3 decision of
 * `docs/host-policy-spec.md`: the request is validated with the shared
 * `validateCapabilityRequest` (a malformed request is a `SchemaError` at stage
 * `sdk`, never a denial), the approved scopes are derived from the manifest
 * (a malformed manifest group is a `policyFail` at stage `policy`), and the
 * frozen decision record comes from slice 1's `evaluatePolicyScope`. Mapping
 * the request to its group's approval is exact, as delegated to slice 1: no
 * wildcard, suffix, subdomain, or empty-means-all widening, and no trimmed or
 * near-miss targets. Returns the frozen decision record.
 *
 * @param {unknown} request
 * @param {unknown} manifestCapabilities
 * @param {unknown} identity
 * @returns {PolicyDecisionRecord}
 */
export function evaluateCapabilityRequest(request, manifestCapabilities, identity) {
  const params = validateCapabilityRequest(request);
  const approvedScopes = deriveApprovedScopes(manifestCapabilities, identity);
  return evaluatePolicyScope(params, approvedScopes, identity);
}

/**
 * Fail-closed wrapper over `evaluateCapabilityRequest`: returns the frozen
 * granted record when the decision grants, and otherwise propagates the
 * `E_CAP_DENIED` wire denial of slice 1's `assertPolicyScopeApproved` unchanged
 * at stage `policy` — never rewrapped — so the decision stays a single durable
 * denial with its own `decisionId`.
 *
 * @param {unknown} request
 * @param {unknown} manifestCapabilities
 * @param {unknown} identity
 * @returns {PolicyDecisionRecord}
 */
export function assertCapabilityRequestApproved(request, manifestCapabilities, identity) {
  const params = validateCapabilityRequest(request);
  const approvedScopes = deriveApprovedScopes(manifestCapabilities, identity);
  return assertPolicyScopeApproved(params, approvedScopes, identity);
}

/** The closed VFS scope-token vocabulary of manifest spec §5.4. */
const FS_SCOPE_TOKENS = new Set(['$WORKSPACE', '$STATE']);
/** The two VFS access modes manifest spec §5.4 grants separately. */
const FS_ACCESS_MODES = new Set(['read', 'write']);

/**
 * Derive the split `fs` scope grants of the approved manifest: `read` and `write`
 * stay distinct, because manifest spec §5.4 grants them separately and an empty
 * array means no granted scope of that kind. Returns `null` when the manifest
 * carries no `fs` group at all — no group means no grant of either kind, never a
 * default. The caller's manifest value is never mutated or frozen.
 *
 * The capability-scope record of `deriveApprovedScopes` carries the union of both
 * arrays under the `fs` label because a `capability.request` cannot name an access
 * mode (the frozen SDK grammar carries only the scope token); authorizing the
 * *mode* is this module's job and must be enforced separately, never inferred
 * from the capability grant.
 *
 * @param {unknown} manifestCapabilities
 * @returns {{ read: string[], write: string[] } | null}
 */
export function deriveFsScopeGrants(manifestCapabilities) {
  if (manifestCapabilities === undefined) {
    return null;
  }
  const field = 'manifest capabilities';
  const record = readPolicyPayloadObject(manifestCapabilities, field);
  checkClosedKeys(record, CAPABILITY_GROUP_SET, field);
  if (!hasOwn(record, 'fs')) {
    return null;
  }
  const groupField = `${field}.fs`;
  const groupValue = record.fs;
  if (!isPlainObject(groupValue)) {
    throw policyFail(groupField, 'must be a plain object', groupValue);
  }
  const group = /** @type {Record<string, unknown>} */ (groupValue);
  checkClosedKeys(group, GROUP_ALLOWED_KEYS.fs, groupField);
  return {
    read: deriveUnionTargets(group, groupField, ['read']),
    write: deriveUnionTargets(group, groupField, ['write']),
  };
}

/**
 * Authorize one VFS scope token for one access mode against the approved manifest
 * `fs` group: the token must be listed in the array of that exact mode. A token
 * granted only for `write` is denied for `read` and vice versa — manifest spec
 * §5.4 grants the two modes separately, so a union can never widen a grant
 * (INV-POL-002). An absent or empty array for the mode denies. An unknown token
 * or unknown mode is a `policyFail` at stage `policy`; a valid but unapproved
 * token is the durable wire denial `E_CAP_DENIED` at stage `policy`, never a
 * validation error. No IO.
 *
 * @param {unknown} scope
 * @param {unknown} mode
 * @param {unknown} manifestCapabilities
 * @returns {string} the approved scope token, verbatim
 */
/**
 * Evaluate one VFS scope token for one access mode against the approved manifest
 * `fs` group and pair the outcome with one frozen decision record whose scope is
 * `fs <token>`. A token approved only for the other mode is denied: the grant is
 * never widened by the union `deriveApprovedScopes` keeps for capability
 * requests. An unknown token or mode is a `policyFail` at stage `policy`; a
 * valid but unapproved token is a durable denial, never a validation error.
 *
 * @param {unknown} scope
 * @param {unknown} mode
 * @param {unknown} manifestCapabilities
 * @returns {FsScopeEvaluation}
 */
export function evaluateFsScopeApproved(scope, mode, manifestCapabilities) {
  if (typeof scope !== 'string' || !FS_SCOPE_TOKENS.has(scope)) {
    throw policyFail('vfs scope', 'must be one of: $WORKSPACE, $STATE', scope);
  }
  if (typeof mode !== 'string' || !FS_ACCESS_MODES.has(mode)) {
    throw policyFail('vfs mode', 'must be one of: read, write', mode);
  }
  const grants = deriveFsScopeGrants(manifestCapabilities);
  const approved = grants === null ? [] : grants[/** @type {'read' | 'write'} */ (mode)];
  const decisionScope = `fs ${scope}`;
  if (!approved.includes(scope)) {
    return /** @type {FsScopeEvaluation} */ (
      Object.freeze({
        decision: createPolicyDecisionRecord('denied', decisionScope),
        scope: null,
        denial: Object.freeze({
          code: 'E_CAP_DENIED',
          field: POLICY_STAGE,
          expectation: `approved manifest path capabilities.fs.${mode} must list the exact scope token`,
          actual: scope,
        }),
      })
    );
  }
  return /** @type {FsScopeEvaluation} */ (
    Object.freeze({
      decision: createPolicyDecisionRecord('granted', decisionScope),
      scope,
      denial: null,
    })
  );
}

/**
 * Fail-closed wrapper over `evaluateFsScopeApproved`: returns the approved token
 * verbatim when granted, and otherwise throws the durable `E_CAP_DENIED` denial
 * at stage `policy` the evaluation recorded.
 *
 * @param {unknown} scope
 * @param {unknown} mode
 * @param {unknown} manifestCapabilities
 * @returns {string}
 */
export function assertFsScopeApproved(scope, mode, manifestCapabilities) {
  const evaluated = evaluateFsScopeApproved(scope, mode, manifestCapabilities);
  if (evaluated.denial !== null) {
    throw wireDenial(
      evaluated.denial.code,
      evaluated.denial.field,
      evaluated.denial.expectation,
      evaluated.denial.actual,
      POLICY_STAGE,
    );
  }
  return /** @type {string} */ (evaluated.scope);
}
