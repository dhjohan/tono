/**
 * Host-side disposer arena: the registration-lifetime slice of the Phase D
 * Capability Policy Engine (`docs/host-policy-spec.md` §5, `INV-POL-004`).
 *
 * The arena owns the host-side registrations of one plugin instance: committed
 * tools, hook subscriptions, UI slot state, and KV allocations. Nothing is
 * registered without an owner (`pluginId` + `instanceEpoch`), and no entry
 * outlives its epoch: a sweep releases every entry of the swept owner, in a
 * deterministic order, and marks the epoch destroyed. Ownership never transfers.
 *
 * Pure decision layer: no IO — no timers, sockets, DNS, filesystem, process
 * state, or guest evaluation — and caller inputs are never mutated or frozen
 * (shared `readSdkPayloadObject` ingestion). Sweeps are synchronous and
 * fail-closed: the arena's entries for the swept epoch are released before
 * `sweepEpoch` returns, so a reload's outgoing epoch is completely swept before
 * the new epoch can commit anything, and a destroyed epoch is never resumed.
 *
 * The zero-retained criterion of §5 is executable here: the sweep record
 * carries `retained`, and a sweep that leaves any entry of the swept epoch
 * live is a structured `policyFail` failure — never a warning and never a
 * success. Adapter-reported disposal failures are recorded on the record's
 * `failures` list without blocking the destroy: the epoch is destroyed either
 * way, and its pending requests end with the frozen codes `E_TRAP_DESTROYED`
 * or `E_GUEST_QUARANTINED` (guest SDK spec §7) at the adapter boundary.
 */

import { deepFreeze } from '../manifest/canonical-json.mjs';
import { policyFail, SchemaError } from '../schema-error.mjs';
import { wireDenial } from '../sdk/errors.mjs';
import { isPlainObject, readSdkPayloadObject } from '../sdk/json-payload.mjs';
import { createPolicyDecisionRecord, POLICY_STAGE } from './decision.mjs';

/**
 * @typedef {Object} DisposableResource
 * @property {string} kind one of `DISPOSABLE_RESOURCE_KINDS`
 * @property {string} key the resource key inside its kind
 * @property {string} pluginId the owning plugin instance
 * @property {number} instanceEpoch the owning instance epoch
 * @typedef {Object} DisposalOutcome
 * @property {string} kind
 * @property {string} key
 * @property {boolean} ok
 * @typedef {Object} DisposerSweepRecord
 * @property {string} pluginId
 * @property {number} instanceEpoch
 * @property {string[]} released `kind:key` entries in deterministic release order
 * @property {string[]} retained entries left live for the swept epoch; always empty
 * @property {DisposalOutcome[]} failures adapter-reported disposal failures, recorded never blocking
 * @typedef {Object} EpochLivenessEvaluation
 * @property {import('./decision.mjs').PolicyDecisionRecord} decision
 * @property {{ code: 'E_TRAP_DESTROYED', field: string, expectation: string, actual: string } | null} denial
 * @typedef {Object} DisposerArena
 * @property {(resource: unknown) => DisposableResource} register
 * @property {(pluginId: unknown, instanceEpoch: unknown) => DisposableResource[]} list
 * @property {() => DisposableResource[]} snapshot
 * @property {(pluginId: unknown, instanceEpoch: unknown, disposalOutcomes?: unknown) => DisposerSweepRecord} sweepEpoch
 * @property {(pluginId: unknown, fromEpoch: unknown, toEpoch: unknown) => DisposerSweepRecord} reloadInstance
 * @property {(pluginId: unknown, instanceEpoch: unknown) => EpochLivenessEvaluation} evaluateEpochLive
 * @property {(pluginId: unknown, instanceEpoch: unknown) => void} assertEpochLive
 * @property {() => string[]} getDestroyedEpochs
 */

/**
 * The closed resource-kind vocabulary of the arena, in the deterministic order
 * entries are released within a resource key tie.
 *
 * @type {readonly string[]}
 */
export const DISPOSABLE_RESOURCE_KINDS = Object.freeze(['tool', 'hook', 'ui-slot', 'kv']);

const DISPOSABLE_RESOURCE_KIND_SET = new Set(DISPOSABLE_RESOURCE_KINDS);
const RESOURCE_KEYS = new Set(['kind', 'key', 'pluginId', 'instanceEpoch']);
const OUTCOME_KEYS = new Set(['kind', 'key', 'ok']);
const IDENTIFIER_PATTERN = /^[a-z][a-z0-9-]{0,62}$/;
const MAX_KEY_LENGTH = 128;

/**
 * Read one arena payload as an owned plain-object clone, re-raising the shared
 * ingestion's structural failures at stage `policy`: every arena input is
 * host-side, so its failures belong to the policy stage
 * (`docs/host-policy-spec.md` §10), never to the SDK stage. The caller's value
 * is never mutated or frozen.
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
    if (!(key in record)) {
      throw policyFail(`${field}.${key}`, 'is required', undefined);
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
function readPluginId(value, field) {
  const pluginId = readBoundedSingleLineString(value, field, MAX_KEY_LENGTH);
  if (!IDENTIFIER_PATTERN.test(pluginId) || pluginId.endsWith('-')) {
    throw policyFail(field, 'must be a lowercase ASCII identifier of 1-63 characters', pluginId);
  }
  return pluginId;
}

/**
 * @param {unknown} value
 * @param {string} field
 * @returns {number}
 */
function readInstanceEpoch(value, field) {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < 1) {
    throw policyFail(field, 'must be a positive integer', value);
  }
  return value;
}

/**
 * @param {unknown} value
 * @returns {DisposalOutcome[]}
 */
function readDisposalOutcomes(value) {
  const field = 'disposer arena disposal outcomes';
  if (!Array.isArray(value)) {
    throw policyFail(field, 'must be an array of disposal outcomes', value);
  }
  /** @type {DisposalOutcome[]} */
  const outcomes = [];
  for (let index = 0; index < value.length; index += 1) {
    const entryField = `${field}[${index}]`;
    const entry = readPayload(value[index], entryField);
    checkClosedKeys(entry, OUTCOME_KEYS, entryField);
    checkRequiredKeys(entry, OUTCOME_KEYS, entryField);
    const kind = entry.kind;
    if (typeof kind !== 'string' || !DISPOSABLE_RESOURCE_KIND_SET.has(kind)) {
      throw policyFail(
        `${entryField}.kind`,
        `must be one of: ${DISPOSABLE_RESOURCE_KINDS.join(', ')}`,
        kind,
      );
    }
    const ok = entry.ok;
    if (typeof ok !== 'boolean') {
      throw policyFail(`${entryField}.ok`, 'must be a boolean', ok);
    }
    outcomes.push({
      kind,
      key: readBoundedSingleLineString(entry.key, `${entryField}.key`, MAX_KEY_LENGTH),
      ok,
    });
  }
  return outcomes;
}

/**
 * Compare two entries in the deterministic release order: resource key first
 * (§5 "sorted by resource key"), then kind order of `DISPOSABLE_RESOURCE_KINDS`
 * for ties. The order depends only on entry content, never on insertion order.
 *
 * @param {DisposableResource} left
 * @param {DisposableResource} right
 * @returns {number}
 */
function compareEntries(left, right) {
  if (left.key < right.key) {
    return -1;
  }
  if (left.key > right.key) {
    return 1;
  }
  return (
    DISPOSABLE_RESOURCE_KINDS.indexOf(left.kind) - DISPOSABLE_RESOURCE_KINDS.indexOf(right.kind)
  );
}

/**
 * @param {string} pluginId
 * @param {number} instanceEpoch
 * @returns {string}
 */
function ownerKey(pluginId, instanceEpoch) {
  return `${pluginId}#${instanceEpoch}`;
}

/**
 * @param {DisposableResource} entry
 * @returns {string}
 */
function resourceKey(entry) {
  return `${entry.kind}:${entry.key}`;
}

/**
 * Create one frozen disposer arena. All mutable state lives in this closure;
 * the returned object exposes only plain data and the methods below. The arena
 * is a pure decision layer: registration and sweeping compare strings and move
 * entries between in-closure collections, and nothing else.
 *
 * @returns {DisposerArena}
 */
export function createDisposerArena() {
  /** @type {Map<string, DisposableResource[]>} */
  const liveByOwner = new Map();
  /** @type {Set<string>} */
  const destroyedOwners = new Set();

  /**
   * @param {string} pluginId
   * @param {number} instanceEpoch
   * @returns {DisposableResource[]}
   */
  function entriesOf(pluginId, instanceEpoch) {
    return liveByOwner.get(ownerKey(pluginId, instanceEpoch)) ?? [];
  }

  /**
   * @param {unknown} resource
   * @returns {DisposableResource}
   */
  function register(resource) {
    const field = 'disposer arena registration';
    const record = readPayload(resource, field);
    checkClosedKeys(record, RESOURCE_KEYS, field);
    checkRequiredKeys(record, RESOURCE_KEYS, field);
    const kind = record.kind;
    if (typeof kind !== 'string' || !DISPOSABLE_RESOURCE_KIND_SET.has(kind)) {
      throw policyFail(
        `${field}.kind`,
        `must be one of: ${DISPOSABLE_RESOURCE_KINDS.join(', ')}`,
        kind,
      );
    }
    const key = readBoundedSingleLineString(record.key, `${field}.key`, MAX_KEY_LENGTH);
    const pluginId = readPluginId(record.pluginId, `${field}.pluginId`);
    const instanceEpoch = readInstanceEpoch(record.instanceEpoch, `${field}.instanceEpoch`);
    const owner = ownerKey(pluginId, instanceEpoch);
    if (evaluateEpochLive(pluginId, instanceEpoch).denial !== null) {
      // A destroyed epoch is never resumed: registering into one is a durable
      // denial, never a silent re-creation.
      throw wireDenial(
        'E_TRAP_DESTROYED',
        POLICY_STAGE,
        'epoch is destroyed and accepts no further registrations',
        owner,
        POLICY_STAGE,
      );
    }
    /** @type {DisposableResource} */
    const entry = { kind, key, pluginId, instanceEpoch };
    const existing = entriesOf(pluginId, instanceEpoch);
    for (const live of existing) {
      if (live.kind === kind && live.key === key) {
        throw policyFail(
          `${field}.key`,
          'is already registered for this plugin instance',
          `${kind}:${key}`,
        );
      }
    }
    liveByOwner.set(owner, /** @type {DisposableResource[]} */ (deepFreeze([...existing, entry])));
    return /** @type {DisposableResource} */ (deepFreeze(entry));
  }

  /**
   * @param {unknown} pluginId
   * @param {unknown} instanceEpoch
   * @returns {DisposableResource[]}
   */
  function list(pluginId, instanceEpoch) {
    const owner = {
      pluginId: readPluginId(pluginId, 'disposer arena owner.pluginId'),
      instanceEpoch: readInstanceEpoch(instanceEpoch, 'disposer arena owner.instanceEpoch'),
    };
    const entries = [...entriesOf(owner.pluginId, owner.instanceEpoch)].sort(compareEntries);
    return /** @type {DisposableResource[]} */ (deepFreeze(entries));
  }

  /**
   * @returns {DisposableResource[]}
   */
  function snapshot() {
    /** @type {DisposableResource[]} */
    const all = [];
    for (const entries of liveByOwner.values()) {
      all.push(...entries);
    }
    return /** @type {DisposableResource[]} */ (deepFreeze(all.sort(compareEntries)));
  }

  /**
   * @param {unknown} pluginId
   * @param {unknown} instanceEpoch
   * @param {unknown} [disposalOutcomes]
   * @returns {DisposerSweepRecord}
   */
  function sweepEpoch(pluginId, instanceEpoch, disposalOutcomes) {
    const owner = {
      pluginId: readPluginId(pluginId, 'disposer arena owner.pluginId'),
      instanceEpoch: readInstanceEpoch(instanceEpoch, 'disposer arena owner.instanceEpoch'),
    };
    const outcomes = disposalOutcomes === undefined ? [] : readDisposalOutcomes(disposalOutcomes);
    const ownerId = ownerKey(owner.pluginId, owner.instanceEpoch);
    if (destroyedOwners.has(ownerId)) {
      // Re-sweeping a destroyed epoch is a structural failure, never a pass.
      throw policyFail(
        'disposer arena owner',
        'is already destroyed and cannot be swept again',
        ownerId,
      );
    }
    const entries = [...entriesOf(owner.pluginId, owner.instanceEpoch)].sort(compareEntries);
    /** @type {Set<string>} */
    const sweptKeys = new Set();
    /** @type {string[]} */
    const released = [];
    for (const entry of entries) {
      sweptKeys.add(resourceKey(entry));
      released.push(resourceKey(entry));
    }
    // Every reported outcome must reference a resource this arena actually
    // swept: an adapter can never report a disposal for an untracked resource.
    for (const outcome of outcomes) {
      if (!sweptKeys.has(`${outcome.kind}:${outcome.key}`)) {
        throw policyFail(
          'disposer arena disposal outcomes',
          'reference a resource the arena did not sweep',
          `${outcome.kind}:${outcome.key}`,
        );
      }
    }
    const failures = outcomes.filter((outcome) => !outcome.ok);
    destroyedOwners.add(ownerId);
    liveByOwner.delete(ownerId);
    // Zero retained is the only success criterion: a sweep that leaves any
    // entry of the swept epoch live is a structured failure, never a warning.
    const retained = entriesOf(owner.pluginId, owner.instanceEpoch).map(resourceKey);
    if (retained.length > 0) {
      throw policyFail(
        'disposer arena sweep',
        'left retained registrations for the swept epoch',
        retained.join(', '),
      );
    }
    return /** @type {DisposerSweepRecord} */ (
      deepFreeze({
        pluginId: owner.pluginId,
        instanceEpoch: owner.instanceEpoch,
        released,
        retained,
        failures,
      })
    );
  }

  /**
   * @param {unknown} pluginId
   * @param {unknown} fromEpoch
   * @param {unknown} toEpoch
   * @returns {DisposerSweepRecord}
   */
  function reloadInstance(pluginId, fromEpoch, toEpoch) {
    const owner = {
      pluginId: readPluginId(pluginId, 'disposer arena owner.pluginId'),
      fromEpoch: readInstanceEpoch(fromEpoch, 'disposer arena owner.fromEpoch'),
      toEpoch: readInstanceEpoch(toEpoch, 'disposer arena owner.toEpoch'),
    };
    if (owner.fromEpoch === owner.toEpoch) {
      throw policyFail(
        'disposer arena owner.toEpoch',
        'must differ from fromEpoch: an instance cannot reload onto the same epoch',
        String(owner.toEpoch),
      );
    }
    if (owner.toEpoch < owner.fromEpoch) {
      throw policyFail(
        'disposer arena owner.toEpoch',
        'must be greater than fromEpoch: reloads move monotonically forward',
        String(owner.toEpoch),
      );
    }
    // Validate the target before any mutation: a rejected reload must leave
    // the outgoing epoch and its registrations unchanged.
    assertEpochLive(owner.pluginId, owner.toEpoch);
    // The outgoing epoch is completely swept before this call returns, so the
    // reloading instance cannot commit anything into its new epoch until the
    // old epoch's registrations are gone.
    return sweepEpoch(owner.pluginId, owner.fromEpoch);
  }

  /**
   * Evaluate whether one epoch may still serve requests or accept
   * registrations, and pair the outcome with one frozen decision record whose
   * scope is `epoch <pluginId>#<instanceEpoch>`. A destroyed epoch is denied
   * with the frozen code `E_TRAP_DESTROYED` at stage `policy`; it is never
   * resumed or silently re-created. A malformed owner remains a `policyFail`.
   *
   * @param {unknown} pluginId
   * @param {unknown} instanceEpoch
   * @returns {EpochLivenessEvaluation}
   */
  function evaluateEpochLive(pluginId, instanceEpoch) {
    const owner = {
      pluginId: readPluginId(pluginId, 'disposer arena owner.pluginId'),
      instanceEpoch: readInstanceEpoch(instanceEpoch, 'disposer arena owner.instanceEpoch'),
    };
    const ownerId = ownerKey(owner.pluginId, owner.instanceEpoch);
    const scope = `epoch ${ownerId}`;
    if (destroyedOwners.has(ownerId)) {
      return /** @type {EpochLivenessEvaluation} */ (
        Object.freeze({
          decision: createPolicyDecisionRecord('denied', scope),
          denial: Object.freeze({
            code: 'E_TRAP_DESTROYED',
            field: POLICY_STAGE,
            expectation: 'epoch is destroyed and its requests can no longer be served',
            actual: ownerId,
          }),
        })
      );
    }
    return /** @type {EpochLivenessEvaluation} */ (
      Object.freeze({
        decision: createPolicyDecisionRecord('granted', scope),
        denial: null,
      })
    );
  }

  /**
   * Fail-closed wrapper over `evaluateEpochLive`: throws the durable
   * `E_TRAP_DESTROYED` denial at stage `policy` when the epoch is destroyed.
   *
   * @param {unknown} pluginId
   * @param {unknown} instanceEpoch
   * @returns {void}
   */
  function assertEpochLive(pluginId, instanceEpoch) {
    const evaluated = evaluateEpochLive(pluginId, instanceEpoch);
    if (evaluated.denial !== null) {
      throw wireDenial(
        evaluated.denial.code,
        evaluated.denial.field,
        evaluated.denial.expectation,
        evaluated.denial.actual,
        POLICY_STAGE,
      );
    }
  }

  /**
   * @returns {string[]}
   */
  function getDestroyedEpochs() {
    return /** @type {string[]} */ (deepFreeze([...destroyedOwners].sort()));
  }

  /** @type {DisposerArena} */
  const arena = {
    register,
    list,
    snapshot,
    sweepEpoch,
    reloadInstance,
    evaluateEpochLive,
    assertEpochLive,
    getDestroyedEpochs,
  };
  return /** @type {DisposerArena} */ (Object.freeze(arena));
}
