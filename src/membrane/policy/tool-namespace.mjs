/**
 * Host-side tool namespace guard: the registration-authorization slice of the
 * Phase D Capability Policy Engine (`docs/host-policy-spec.md` §4).
 *
 * The guard evaluates each registration in the fixed order of §4, so the same
 * input always yields the same frozen code: structural validation, then reserved
 * name, then entry identity (`pluginId` + `instanceEpoch` must match the mounted
 * instance), then the approved `tools.register` allowlist, then ownership by
 * `pluginId` + `instanceEpoch`, then override of a live registration (which no
 * `membrane.v1` lockfile can authorize — `allowOverrideBuiltins` admits only
 * `false`, and the lockfile pins those exact bytes by digest).
 *
 * Structural validation is single-sourced on the shared guest-side batch
 * validator (`src/membrane/sdk/tool-register.mjs`). Because that validator
 * short-circuits on a reserved name before it checks the entry's other fields,
 * this module validates a grammar-valid stand-in name and restores the real name
 * verbatim, so a structurally invalid entry fails at stage `sdk` even when it is
 * also reserved — the frozen order holds. Reserved-name and allowlist codes are
 * this policy layer's, so they surface at stage `policy` (spec §10), never at the
 * SDK stage. Each entry must also carry the mounted instance's own `pluginId` and
 * `instanceEpoch`; a mismatch is denied `E_CAP_DENIED` here at the policy layer, so a
 * caller can never mint a valid registration under another instance's identity.
 *
 * Pure decision layer: no IO — no timers, sockets, DNS, filesystem, or guest
 * evaluation — and caller inputs are never mutated or frozen (shared
 * `readSdkPayloadObject` ingestion). Ownership never transfers: a registration is
 * owned by the `pluginId` + `instanceEpoch` that committed it. A denied batch
 * commits nothing: the caller commits only the frozen array this module returns.
 */

import { deepFreeze } from '../manifest/canonical-json.mjs';
import { policyFail, SchemaError, sdkFail } from '../schema-error.mjs';
import { wireDenial } from '../sdk/errors.mjs';
import { isPlainObject, readSdkPayloadObject } from '../sdk/json-payload.mjs';
import {
  RESERVED_TOOL_NAMES,
  TOOL_NAME_PATTERN,
  validateToolRegistrationBatch,
} from '../sdk/tool-register.mjs';
import { createPolicyDecisionRecord, POLICY_STAGE } from './decision.mjs';

/**
 * @typedef {import('../sdk/tool-register.mjs').ToolRegistration} ToolRegistration
 * @typedef {Object} LiveRegistration
 * @property {string} name
 * @property {string} pluginId
 * @property {number} instanceEpoch
 * @typedef {Object} NamespaceApproval
 * @property {string} pluginId the mounted instance identity
 * @property {number} instanceEpoch the mounted instance identity
 * @property {string[]} allowedNames the approved `tools.register` allowlist
 * @typedef {Object} NamespaceGuardCodes
 * @property {import('../sdk/errors.mjs').SdkWireCode} reserved
 * @property {import('../sdk/errors.mjs').SdkWireCode} notAllowed
 * @property {import('../sdk/errors.mjs').SdkWireCode} ownership
 * @property {import('../sdk/errors.mjs').SdkWireCode} override
 * @typedef {Object} PolicyDenialMetadata
 * @property {import('../sdk/errors.mjs').SdkWireCode} code
 * @property {string} field
 * @property {string} expectation
 * @property {string} actual
 * @typedef {Object} RegistrationEvaluation
 * @property {import('./decision.mjs').PolicyDecisionRecord} decision
 * @property {ToolRegistration | null} registration the frozen entry when granted
 * @property {PolicyDenialMetadata | null} denial the frozen denial when not granted
 * @typedef {Object} RegistrationBatchEvaluation
 * @property {import('./decision.mjs').PolicyDecisionRecord} decision
 * @property {ToolRegistration[] | null} registrations the frozen sorted entries when granted
 * @property {PolicyDenialMetadata | null} denial the first denial in sorted order
 */

/**
 * The fixed evaluation order of `docs/host-policy-spec.md` §4 with the frozen
 * wire code each step denies with, so the order is inspectable and testable:
 * structural validation, then `reserved`, then entry identity, then `notAllowed`, then `ownership`,
 * then `override`.
 *
 * @type {NamespaceGuardCodes}
 */
export const NAMESPACE_GUARD_CODES = Object.freeze({
  reserved: 'E_RESERVED_TOOL',
  notAllowed: 'E_CAP_DENIED',
  ownership: 'E_TOOL_OWNERSHIP',
  override: 'E_CAP_DENIED',
});

const RESERVED_TOOL_NAME_SET = new Set(RESERVED_TOOL_NAMES);
const APPROVAL_KEYS = new Set(['pluginId', 'instanceEpoch', 'allowedNames']);
const REGISTRY_ENTRY_KEYS = new Set(['name', 'pluginId', 'instanceEpoch']);
const IDENTIFIER_PATTERN = /^[a-z][a-z0-9-]{0,62}$/;
const ENTRY_FIELD = 'tool register params.registrations[0]';

/**
 * Read one host-side approval or registry payload as an owned plain-object
 * clone, re-raising the shared ingestion's structural failures at stage
 * `policy`: approval and registry are host-side inputs, so their failures
 * belong to the policy stage (`docs/host-policy-spec.md` §10), never to the SDK
 * stage. The caller's value is never mutated or frozen. Registration entries
 * are guest payloads and are read by `readEntryPayload` at the SDK stage.
 *
 * @param {unknown} value
 * @param {string} field
 * @returns {Record<string, unknown>}
 */
function readHostPayload(value, field) {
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
 * Read one registration entry at the SDK stage: an entry is a guest payload, so
 * its structural failures stay at stage `sdk` — the shared guest-SDK validator
 * stage — and are never converted into policy failures. Only host-side inputs
 * use `readHostPayload`.
 *
 * @param {unknown} value
 * @param {string} field
 * @returns {Record<string, unknown>}
 */
function readEntryPayload(value, field) {
  if (!isPlainObject(value)) {
    throw sdkFail(field, 'must be a plain object', value);
  }
  return readSdkPayloadObject(value, field);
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
 * Read the caller-supplied allowlist as a set of approved tool names.
 *
 * @param {unknown} value
 * @returns {Set<string>}
 */
function readAllowedNames(value) {
  const field = 'tool namespace approval.allowedNames';
  if (!Array.isArray(value)) {
    throw policyFail(field, 'must be an array of tool names', value);
  }
  /** @type {Set<string>} */
  const allowed = new Set();
  for (const name of value) {
    if (typeof name !== 'string' || !TOOL_NAME_PATTERN.test(name)) {
      throw policyFail(`${field} entry`, 'must be a lowercase tool name', name);
    }
    allowed.add(name);
  }
  return allowed;
}

/**
 * Read and validate the approval: the mounted instance identity (`pluginId`
 * manifest identifier grammar, positive-integer `instanceEpoch`) and the approved
 * `tools.register` allowlist. A malformed approval is a `policyFail` at stage
 * `policy`, never a denial.
 *
 * @param {unknown} value
 * @returns {{ pluginId: string, instanceEpoch: number, allowedNames: Set<string> }}
 */
function readApproval(value) {
  const field = 'tool namespace approval';
  const record = readHostPayload(value, field);
  checkClosedKeys(record, APPROVAL_KEYS, field);
  checkRequiredKeys(record, APPROVAL_KEYS, field);
  const pluginId = record.pluginId;
  if (typeof pluginId !== 'string' || !IDENTIFIER_PATTERN.test(pluginId)) {
    throw policyFail(
      `${field}.pluginId`,
      'must be a lowercase ASCII identifier of 1-63 characters',
      pluginId,
    );
  }
  if (pluginId.endsWith('-')) {
    throw policyFail(`${field}.pluginId`, 'must not end with a hyphen', pluginId);
  }
  const instanceEpoch = record.instanceEpoch;
  if (typeof instanceEpoch !== 'number' || !Number.isInteger(instanceEpoch) || instanceEpoch < 1) {
    throw policyFail(`${field}.instanceEpoch`, 'must be a positive integer', instanceEpoch);
  }
  return { pluginId, instanceEpoch, allowedNames: readAllowedNames(record.allowedNames) };
}

/**
 * Read the live registration registry: an array of `{ name, pluginId,
 * instanceEpoch }` records, each validated and cloned through the shared strict
 * ingestion. The caller's value is never mutated or frozen. An entry whose `name`
 * fails the tool-name grammar is registry corruption and a `policyFail` at stage
 * `policy`: the guard can never match a malformed name.
 *
 * @param {unknown} value
 * @returns {LiveRegistration[]}
 */
function readRegistry(value) {
  const field = 'tool namespace registry';
  if (!Array.isArray(value)) {
    throw policyFail(field, 'must be an array of live registrations', value);
  }
  /** @type {LiveRegistration[]} */
  const entries = [];
  for (let index = 0; index < value.length; index += 1) {
    const entryField = `${field}[${index}]`;
    const entry = readHostPayload(value[index], entryField);
    checkClosedKeys(entry, REGISTRY_ENTRY_KEYS, entryField);
    checkRequiredKeys(entry, REGISTRY_ENTRY_KEYS, entryField);
    const name = entry.name;
    if (typeof name !== 'string' || !TOOL_NAME_PATTERN.test(name)) {
      throw policyFail(`${entryField}.name`, 'must be a lowercase tool name', name);
    }
    const pluginId = entry.pluginId;
    if (typeof pluginId !== 'string' || !IDENTIFIER_PATTERN.test(pluginId)) {
      throw policyFail(
        `${entryField}.pluginId`,
        'must be a lowercase ASCII identifier of 1-63 characters',
        pluginId,
      );
    }
    const instanceEpoch = entry.instanceEpoch;
    if (
      typeof instanceEpoch !== 'number' ||
      !Number.isInteger(instanceEpoch) ||
      instanceEpoch < 1
    ) {
      throw policyFail(`${entryField}.instanceEpoch`, 'must be a positive integer', instanceEpoch);
    }
    entries.push({ name, pluginId, instanceEpoch });
  }
  return entries;
}

/**
 * Structurally validate one registration entry and return the shared
 * validator's frozen entry with the real name restored verbatim.
 *
 * The shared validator denies reserved names before it checks the entry's other
 * fields, so a reserved entry is validated through a grammar-valid stand-in name:
 * the frozen §4 order (structural validation first) then holds even for an entry
 * that is both reserved and malformed. A non-reserved name is validated as
 * itself, with the entry's own name as the sole allowlist entry so the shared
 * validator's allowlist path cannot deny. Grammar failures are `sdkFail` at
 * stage `sdk` — the guest payload's own stage — never a denial.
 *
 * @param {unknown} entry
 * @returns {ToolRegistration}
 */
function validateEntryStructure(entry) {
  const record = readEntryPayload(entry, ENTRY_FIELD);
  const name = record.name;
  if (typeof name !== 'string' || !TOOL_NAME_PATTERN.test(name)) {
    throw sdkFail(
      `${ENTRY_FIELD}.name`,
      'must be a lowercase tool name (^[a-z][a-z0-9_]{0,63}$)',
      name,
    );
  }
  const validatingName = RESERVED_TOOL_NAME_SET.has(name) ? 'a_tool' : name;
  const validated = validateToolRegistrationBatch(
    { registrations: [{ ...record, name: validatingName }] },
    { allowedNames: [validatingName] },
  )[0];
  if (validatingName === name) {
    return validated;
  }
  return /** @type {ToolRegistration} */ (deepFreeze({ ...validated, name }));
}

/**
 * Compare two registration entries by name (UTF-16 code unit order), the
 * deterministic commit order of the guest SDK.
 *
 * @param {unknown} left
 * @param {unknown} right
 * @returns {number}
 */
function compareEntries(left, right) {
  const leftName = readEntryPayload(left, ENTRY_FIELD).name;
  const rightName = readEntryPayload(right, ENTRY_FIELD).name;
  const leftText = typeof leftName === 'string' ? leftName : String(leftName);
  const rightText = typeof rightName === 'string' ? rightName : String(rightName);
  if (leftText < rightText) {
    return -1;
  }
  if (leftText > rightText) {
    return 1;
  }
  return 0;
}

/**
 * Evaluate ONE already structurally validated registration against the live
 * registry and the approved manifest, in the fixed order of
 * `docs/host-policy-spec.md` §4 (steps 2-6):
 *
 * 1. Structural validation through the shared guest-side validator: a malformed
 *    entry is an `E_SCHEMA_INVALID` validation failure at stage `sdk`,
 *    propagated unchanged — never a denial.
 * 2. Reserved name (`host`, `membrane`, `system`, `admin`): denial
 *    `E_RESERVED_TOOL` at stage `policy`; reserved names are host-owned whether
 *    or not the host currently defines a tool by that name.
 * 3. Entry identity: a `pluginId` or `instanceEpoch` that does not match the
 *    mounted instance: denial `E_CAP_DENIED` at stage `policy`. A guest must not
 *    mint a registration under another instance's identity; reserved names keep
 *    their higher-priority `E_RESERVED_TOOL` (step 2 runs first).
 * 4. Name outside the approved `tools.register` allowlist: denial
 *    `E_CAP_DENIED` at stage `policy`.
 * 5. A live registration with the same name owned by another `pluginId` or
 *    `instanceEpoch`: denial `E_TOOL_OWNERSHIP` at stage `policy`.
 * 6. The instance's own live registration targeted as an override: denial
 *    `E_CAP_DENIED` at stage `policy`, because no `membrane.v1` lockfile can
 *    authorize an override. A batch that committed nothing leaves no live
 *    registration, so a conforming retry is not an override.
 *
 * Returns the frozen decision record plus the denial metadata, if any: the
 * durable record a host adapter journals before committing anything.
 *
 * @param {ToolRegistration} entry
 * @param {{ pluginId: string, instanceEpoch: number, allowedNames: Set<string> }} mounted
 * @param {LiveRegistration[]} registry
 * @returns {{ decision: import('./decision.mjs').PolicyDecisionRecord, denial: PolicyDenialMetadata | null }}
 */
function evaluateEntryPolicy(entry, mounted, registry) {
  const scope = `tools.register ${entry.name}`;

  // Step 2: reserved names are host-owned.
  if (RESERVED_TOOL_NAME_SET.has(entry.name)) {
    return {
      decision: createPolicyDecisionRecord('denied', scope),
      denial: {
        code: NAMESPACE_GUARD_CODES.reserved,
        field: `${ENTRY_FIELD}.name`,
        expectation: 'is a reserved tool name and is denied',
        actual: entry.name,
      },
    };
  }

  // Step 3: the entry must belong to the mounted instance. A guest may never
  // mint a registration under another plugin's identity or epoch.
  if (entry.pluginId !== mounted.pluginId || entry.instanceEpoch !== mounted.instanceEpoch) {
    return {
      decision: createPolicyDecisionRecord('denied', scope),
      denial: {
        code: NAMESPACE_GUARD_CODES.notAllowed,
        field: `${ENTRY_FIELD}.pluginId`,
        expectation: 'must match the mounted pluginId and instanceEpoch',
        actual: `${entry.pluginId}#${entry.instanceEpoch}`,
      },
    };
  }

  // Step 4: the approved manifest allowlist is the only source of registrable
  // names. No default grants and no empty-means-all widening.
  if (!mounted.allowedNames.has(entry.name)) {
    return {
      decision: createPolicyDecisionRecord('denied', scope),
      denial: {
        code: NAMESPACE_GUARD_CODES.notAllowed,
        field: `${ENTRY_FIELD}.name`,
        expectation: 'is outside the manifest tools.register allowlist and is denied',
        actual: entry.name,
      },
    };
  }

  // Steps 5 and 6: ownership, then override of a live registration.
  const liveMatches = registry.filter((live) => live.name === entry.name);
  for (const live of liveMatches) {
    if (live.pluginId !== mounted.pluginId || live.instanceEpoch !== mounted.instanceEpoch) {
      return {
        decision: createPolicyDecisionRecord('denied', scope),
        denial: {
          code: NAMESPACE_GUARD_CODES.ownership,
          field: `${ENTRY_FIELD}.name`,
          expectation: 'names a live registration owned by another plugin instance and is denied',
          actual: `${entry.name} owned by ${live.pluginId} epoch ${live.instanceEpoch}`,
        },
      };
    }
  }
  if (liveMatches.length > 0) {
    // Every live match is owned by the mounted instance (any foreign owner was
    // denied above), so this registration targets a live name: an override.
    return {
      decision: createPolicyDecisionRecord('denied', scope),
      denial: {
        code: NAMESPACE_GUARD_CODES.override,
        field: `${ENTRY_FIELD}.name`,
        expectation:
          'overrides a live registration and no signed lockfile authorization exists in membrane.v1',
        actual: entry.name,
      },
    };
  }

  return { decision: createPolicyDecisionRecord('granted', scope), denial: null };
}

/**
 * Evaluate ONE registration against the live registry and the approved
 * manifest. Structural validation runs first through the shared guest-side
 * validator: a malformed entry is an `E_SCHEMA_INVALID` validation failure at
 * stage `sdk`, propagated unchanged — never a denial. The result always carries
 * the frozen decision record, the frozen registration only when granted, and
 * the frozen denial metadata only when denied. The caller's inputs are never
 * mutated or frozen.
 *
 * @param {unknown} registration
 * @param {unknown} registrationRegistry
 * @param {unknown} approval
 * @returns {RegistrationEvaluation}
 */
export function evaluateRegistrationAllowed(registration, registrationRegistry, approval) {
  const entry = validateEntryStructure(registration);
  const mounted = readApproval(approval);
  const registry = readRegistry(registrationRegistry);
  const evaluated = evaluateEntryPolicy(entry, mounted, registry);
  return /** @type {RegistrationEvaluation} */ (
    Object.freeze({
      decision: evaluated.decision,
      registration: evaluated.denial === null ? entry : null,
      denial: evaluated.denial === null ? null : Object.freeze(evaluated.denial),
    })
  );
}

/**
 * Fail-closed wrapper over `evaluateRegistrationAllowed`: returns the frozen
 * registration entry when the evaluation grants, and otherwise throws the
 * durable `SdkWireError` at stage `policy` the evaluation recorded. Denials are
 * never converted into validation errors and never retried.
 *
 * @param {unknown} registration
 * @param {unknown} registrationRegistry
 * @param {unknown} approval
 * @returns {ToolRegistration}
 */
export function assertRegistrationAllowed(registration, registrationRegistry, approval) {
  const evaluated = evaluateRegistrationAllowed(registration, registrationRegistry, approval);
  if (evaluated.denial !== null) {
    throw wireDenial(
      evaluated.denial.code,
      evaluated.denial.field,
      evaluated.denial.expectation,
      evaluated.denial.actual,
      POLICY_STAGE,
    );
  }
  return /** @type {ToolRegistration} */ (evaluated.registration);
}

/**
 * Evaluate a whole registration batch atomically, in the deterministic commit
 * order of the guest SDK (sorted by name): every entry must pass, or the first
 * denial in sorted order is returned with zero registrations — a caller that
 * commits only the returned array can never record partial state.
 *
 * Structural validation of the whole batch runs before any policy denial, and
 * duplicates are structural: a repeated name is a stage-`sdk` validation failure
 * with the same failure shape the shared guest-side validator produces, checked
 * here because the shared validator stops at its first entry and would otherwise
 * let an earlier reserved name mask a later duplicate.
 *
 * @param {unknown} registrations
 * @param {unknown} registrationRegistry
 * @param {unknown} approval
 * @returns {RegistrationBatchEvaluation}
 */
export function evaluateRegistrationBatchAllowed(registrations, registrationRegistry, approval) {
  if (!Array.isArray(registrations)) {
    throw policyFail(
      'tool register params.registrations',
      'must be an array of registration entries',
      registrations,
    );
  }
  const mounted = readApproval(approval);
  const registry = readRegistry(registrationRegistry);
  /** @type {unknown[]} */
  const input = [...registrations];
  const sorted = input.sort(compareEntries);
  /** @type {ToolRegistration[]} */
  const entries = [];
  /** @type {Set<string>} */
  const seen = new Set();
  for (const raw of sorted) {
    const entry = validateEntryStructure(raw);
    if (seen.has(entry.name)) {
      throw sdkFail(
        `${ENTRY_FIELD}.name`,
        'must be unique within the registration batch',
        entry.name,
      );
    }
    seen.add(entry.name);
    entries.push(entry);
  }
  for (const entry of entries) {
    const evaluated = evaluateEntryPolicy(entry, mounted, registry);
    if (evaluated.denial !== null) {
      return /** @type {RegistrationBatchEvaluation} */ (
        Object.freeze({
          decision: evaluated.decision,
          registrations: null,
          denial: Object.freeze(evaluated.denial),
        })
      );
    }
  }
  return /** @type {RegistrationBatchEvaluation} */ (
    Object.freeze({
      decision: createPolicyDecisionRecord('granted', 'tools.register'),
      registrations: /** @type {ToolRegistration[]} */ (deepFreeze(entries)),
      denial: null,
    })
  );
}

/**
 * Fail-closed wrapper over `evaluateRegistrationBatchAllowed`: returns the
 * frozen, name-sorted entries when the batch grants, and otherwise throws the
 * durable `SdkWireError` at stage `policy` recorded by the evaluation.
 *
 * @param {unknown} registrations
 * @param {unknown} registrationRegistry
 * @param {unknown} approval
 * @returns {ToolRegistration[]}
 */
export function assertRegistrationBatchAllowed(registrations, registrationRegistry, approval) {
  const evaluated = evaluateRegistrationBatchAllowed(registrations, registrationRegistry, approval);
  if (evaluated.denial !== null) {
    throw wireDenial(
      evaluated.denial.code,
      evaluated.denial.field,
      evaluated.denial.expectation,
      evaluated.denial.actual,
      POLICY_STAGE,
    );
  }
  return /** @type {ToolRegistration[]} */ (evaluated.registrations);
}
