/**
 * Guest SDK deterministic boot batch (`docs/guest-sdk-core.md` §10).
 *
 * Boot is one declarative batch over the frozen `membrane.v1` method namespace: the
 * declared capability requests, the hook subscriptions, the atomic `tool.register`
 * batch, and an optional initial `ui.commit_frame`. `validateBootBatch` validates the
 * whole batch before anything is returned, so a failed step throws and leaves zero
 * partial registration state — no normalized batch is ever partially returned.
 * `planBootOrder` then emits the frozen execution plan in the exact §10 order
 * (capabilities -> hooks -> registrations -> optional initial frame).
 * `manifest.validate` is deferred and rejected at mount until implemented, so it is
 * never planned here.
 *
 * Validators take plain data, return deeply frozen clones, never mutate or freeze the
 * caller's input, and fail with a structured `SchemaError` at stage `sdk` via
 * `sdkFail`. Wire-code denials (`E_RESERVED_TOOL`, `E_CAP_DENIED`) and schema failures
 * from the underlying capability/registration validators propagate unchanged and are
 * never rewrapped. No transport, kernel, host adapter, or runtime policy lives here:
 * these are payload schemas only.
 */

import { cloneJsonValue, deepFreeze } from '../manifest/canonical-json.mjs';
import { SchemaError, sdkFail } from '../schema-error.mjs';
import { validateCapabilityRequest } from './capability-request.mjs';
import { validateToolRegistrationBatch } from './tool-register.mjs';

/**
 * @typedef {import('./capability-request.mjs').CapabilityRequest} CapabilityRequest
 * @typedef {import('./tool-register.mjs').ToolRegistration} ToolRegistration
 * @typedef {'session_start' | 'session_end' | 'tool_call' | 'tool_result' | 'install' | 'unload'} HookName
 * @typedef {Object} BootBatchOptions
 * @property {string[]} allowedNames the manifest `tools.register` allowlist
 * @typedef {Object} InitialFrameEnvelope
 * @property {string} slot
 * @property {number} revision
 * @typedef {InitialFrameEnvelope & Record<string, unknown>} BootInitialFrame
 * @typedef {Object} BootBatch
 * @property {CapabilityRequest[]} capabilities sorted by `capability`, then `target`
 * @property {HookName[]} hooks unique, sorted
 * @property {ToolRegistration[]} registrations sorted by `name`
 * @property {BootInitialFrame} [initialFrame]
 * @typedef {Object} BootPlanCapabilitiesStep
 * @property {'capabilities'} step
 * @property {CapabilityRequest[]} capabilities
 * @typedef {Object} BootPlanHooksStep
 * @property {'hooks'} step
 * @property {HookName[]} hooks
 * @typedef {Object} BootPlanRegistrationsStep
 * @property {'registrations'} step
 * @property {ToolRegistration[]} registrations
 * @typedef {Object} BootPlanInitialFrameStep
 * @property {'initialFrame'} step
 * @property {BootInitialFrame} initialFrame
 * @typedef {BootPlanCapabilitiesStep | BootPlanHooksStep | BootPlanRegistrationsStep | BootPlanInitialFrameStep} BootPlanStep
 */

/**
 * The closed hook-subscription vocabulary of `event.subscribe` during boot
 * (`docs/guest-sdk-core.md` §10). Frozen: the hook set is part of the frozen
 * `membrane.v1` surface.
 */
export const HOOK_NAMES = /** @type {readonly HookName[]} */ (
  Object.freeze(['session_start', 'session_end', 'tool_call', 'tool_result', 'install', 'unload'])
);

/** @type {Set<string>} */
const HOOK_NAME_SET = new Set(HOOK_NAMES);
const BATCH_KEYS = new Set(['capabilities', 'hooks', 'registrations', 'initialFrame']);
const BATCH_REQUIRED_KEYS = new Set(['capabilities', 'hooks', 'registrations']);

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
 * Compare two strings by UTF-16 code unit order, so every sorted collection in this
 * module has a deterministic order.
 *
 * @param {string} a
 * @param {string} b
 * @returns {number}
 */
function compareStrings(a, b) {
  if (a < b) {
    return -1;
  }
  if (a > b) {
    return 1;
  }
  return 0;
}

/**
 * Compare capability requests by `capability` then `target` (UTF-16 code unit order),
 * so the boot batch resolves capability requests in a deterministic order.
 *
 * @param {CapabilityRequest} a
 * @param {CapabilityRequest} b
 * @returns {number}
 */
function compareCapabilityRequests(a, b) {
  const byCapability = compareStrings(a.capability, b.capability);
  if (byCapability !== 0) {
    return byCapability;
  }
  return compareStrings(a.target, b.target);
}

/**
 * Validate the optional initial-frame envelope of a boot batch. Only envelope presence
 * is checked here: the value must be a plain object carrying a `slot` string and a
 * `revision` positive integer, and every other field passes through unchanged as
 * JSON-safe data. Full UI-frame validation lives in `ui-frame.mjs` and is not this
 * module's job. Returns an owned deep clone; the caller's value is never mutated.
 *
 * @param {unknown} value
 * @param {string} field
 * @returns {BootInitialFrame}
 */
function validateInitialFrameEnvelope(value, field) {
  const frame = readPayloadObject(value, field);
  if (!('slot' in frame)) {
    throw sdkFail(`${field}.slot`, 'is required', undefined);
  }
  if (!('revision' in frame)) {
    throw sdkFail(`${field}.revision`, 'is required', undefined);
  }
  const slot = frame.slot;
  if (typeof slot !== 'string') {
    throw sdkFail(`${field}.slot`, 'must be a string', slot);
  }
  const revision = frame.revision;
  if (typeof revision !== 'number' || !Number.isInteger(revision) || revision < 1) {
    throw sdkFail(`${field}.revision`, 'must be a positive integer', revision);
  }
  frame.slot = slot;
  frame.revision = revision;
  return /** @type {BootInitialFrame} */ (frame);
}

/**
 * Validate one declarative boot batch (`docs/guest-sdk-core.md` §10). The key set is
 * closed (`capabilities`, `hooks`, `registrations`, optional `initialFrame`):
 *
 * - `capabilities` is an array of `capability.request` payloads, each validated by
 *   `validateCapabilityRequest`, normalized to a deterministic order sorted by
 *   `capability` then `target`.
 * - `hooks` is an array of hook names, each inside `HOOK_NAMES` and unique, normalized
 *   to sorted order.
 * - `registrations` is the registration entry array passed to
 *   `validateToolRegistrationBatch` with the caller-supplied `options.allowedNames`;
 *   the validator's atomic all-or-nothing semantics and wire-code denials
 *   (`E_RESERVED_TOOL`, `E_CAP_DENIED`) propagate unchanged. The normalized batch
 *   carries the registrations sorted by `name`.
 * - `initialFrame` is optional; when present it must be an envelope with a `slot`
 *   string and a `revision` positive integer, other fields passing through unchanged.
 *
 * Every step is validated before the normalized batch is assembled, so a failed step
 * throws before anything is returned: no partial normalized batch exists. Malformed
 * input fails with `sdkFail` at stage `sdk`; the result is a deeply frozen clone and
 * the caller's value is never mutated.
 *
 * @param {unknown} value
 * @param {BootBatchOptions} options
 * @returns {BootBatch}
 */
export function validateBootBatch(value, options) {
  const field = 'boot batch';
  const input = readPayloadObject(value, field);
  checkClosedKeys(input, BATCH_KEYS, field);
  checkRequiredKeys(input, BATCH_REQUIRED_KEYS, field);

  const capabilitiesInput = input.capabilities;
  if (!Array.isArray(capabilitiesInput)) {
    throw sdkFail(
      `${field}.capabilities`,
      'must be an array of capability request payloads',
      capabilitiesInput,
    );
  }
  /** @type {CapabilityRequest[]} */
  const capabilities = [];
  for (let index = 0; index < capabilitiesInput.length; index += 1) {
    capabilities.push(validateCapabilityRequest(capabilitiesInput[index]));
  }
  capabilities.sort(compareCapabilityRequests);

  const hooksInput = input.hooks;
  if (!Array.isArray(hooksInput)) {
    throw sdkFail(`${field}.hooks`, 'must be an array of hook names', hooksInput);
  }
  /** @type {Set<string>} */
  const seenHooks = new Set();
  /** @type {HookName[]} */
  const hooks = [];
  for (let index = 0; index < hooksInput.length; index += 1) {
    const entry = hooksInput[index];
    const hookField = `${field}.hooks[${index}]`;
    if (typeof entry !== 'string' || !HOOK_NAME_SET.has(entry)) {
      throw sdkFail(hookField, `must be one of: ${HOOK_NAMES.join(', ')}`, entry);
    }
    if (seenHooks.has(entry)) {
      throw sdkFail(hookField, 'must be unique within the boot batch hooks', entry);
    }
    seenHooks.add(entry);
    hooks.push(/** @type {HookName} */ (entry));
  }
  hooks.sort(compareStrings);

  // Atomic all-or-nothing: the whole registration array is validated (and sorted by
  // name) by the tool-register validator before this function returns anything.
  // Wire-code denials and schema failures propagate unchanged.
  const registrations = validateToolRegistrationBatch(
    { registrations: input.registrations },
    options,
  );

  /** @type {BootInitialFrame | undefined} */
  let initialFrame;
  if ('initialFrame' in input) {
    initialFrame = validateInitialFrameEnvelope(input.initialFrame, `${field}.initialFrame`);
  }

  /** @type {BootBatch} */
  const batch = { capabilities, hooks, registrations };
  if (initialFrame !== undefined) {
    batch.initialFrame = initialFrame;
  }
  return /** @type {BootBatch} */ (deepFreeze(batch));
}

/**
 * Plan the deterministic boot order of a normalized batch (`docs/guest-sdk-core.md`
 * §10): capabilities first, then hook subscriptions, then the atomic registration
 * batch, then the optional initial frame. `manifest.validate` is deferred and never
 * planned. The returned plan is a frozen array of step descriptors that reference the
 * already-frozen batch payloads; the input batch is never mutated.
 *
 * @param {BootBatch} batch a batch returned by `validateBootBatch`
 * @returns {readonly BootPlanStep[]}
 */
export function planBootOrder(batch) {
  if (!isPlainObject(batch)) {
    throw sdkFail('boot batch', 'must be a plain object', batch);
  }
  if (!Array.isArray(batch.capabilities)) {
    throw sdkFail(
      'boot batch.capabilities',
      'must be an array of capability requests',
      batch.capabilities,
    );
  }
  if (!Array.isArray(batch.hooks)) {
    throw sdkFail('boot batch.hooks', 'must be an array of hook names', batch.hooks);
  }
  if (!Array.isArray(batch.registrations)) {
    throw sdkFail(
      'boot batch.registrations',
      'must be an array of registrations',
      batch.registrations,
    );
  }
  /** @type {BootPlanStep[]} */
  const plan = [
    { step: 'capabilities', capabilities: batch.capabilities },
    { step: 'hooks', hooks: batch.hooks },
    { step: 'registrations', registrations: batch.registrations },
  ];
  if (batch.initialFrame !== undefined) {
    plan.push({ step: 'initialFrame', initialFrame: batch.initialFrame });
  }
  return /** @type {readonly BootPlanStep[]} */ (deepFreeze(plan));
}
