/**
 * Guest SDK live session (`docs/guest-sdk-core.md`).
 *
 * `createGuestSession` binds one plugin instance (`pluginId` + `instanceEpoch`) to the
 * single approved crossing point, `transport.send`. Every outgoing request frame is built
 * by the session and validated with `validateFrame` before it is sent; every incoming
 * transport response is validated with `validateFrame` before anything else happens, so
 * no function, class instance, or host handle ever crosses in either direction. Malformed
 * input fails with `sdkFail` at stage `sdk`; durable denials and transient budget failures
 * surface as the shared `SdkWireError` built by `wireDenial`, and the two shapes are never
 * conflated.
 *
 * All mutable state (committed registrations, the decision log, KV budget accounting,
 * per-slot UI revision and rate state, pending request IDs, hook subscriptions, the bounded
 * console log) lives in the closure of the factory, never on the returned object. The
 * returned session is frozen and exposes only plain data plus the methods below; it never
 * holds a host object reference. The only IO performed is calling `transport.send`: no
 * network, disk, storage, timers, or process state. Importing this module is side-effect
 * free.
 */

import { randomBytes } from 'node:crypto';
import { performance } from 'node:perf_hooks';

import { deepFreeze } from '../manifest/canonical-json.mjs';
import { RPC_FRAME_VERSION, validateFrame } from '../rpc/wire-schema.mjs';
import { SchemaError, sdkFail } from '../schema-error.mjs';
import { ABORT_EVENT_TYPE, assertAbortAllowed, validateAbortEvent } from './abort.mjs';
import { planBootOrder, validateBootBatch } from './boot-batch.mjs';
import { validateCapabilityDecision, validateCapabilityRequest } from './capability-request.mjs';
import { validateConsoleEntry } from './console-capture.mjs';
import { wireDenial, SDK_WIRE_CODES } from './errors.mjs';
import {
  assertEgressAllowed,
  validateFetchRequest,
  validateFetchResponse,
} from './fetch-proxy.mjs';
import {
  assertPlainStructuralShape,
  cloneSdkJsonValue,
  isPlainObject,
  jsonUtf8ByteLength,
  readSdkPayloadObject,
} from './json-payload.mjs';
import { validateSdkEgressTarget } from './sdk-dns-host.mjs';
import { assertKvBudgetAllowed, validateKvOperation } from './kv-schema.mjs';
import { TOOL_NAME_PATTERN, validateToolRegistrationBatch } from './tool-register.mjs';
import { assertUiFrameQuotas, validateUiFrame } from './ui-frame.mjs';
import { assertVfsScopeAllowed, validateVfsOperation } from './vfs-schema.mjs';

/**
 * @typedef {import('../rpc/wire-schema.mjs').ValidatedFrame} ValidatedFrame
 * @typedef {import('./capability-request.mjs').CapabilityDecision} CapabilityDecision
 * @typedef {import('./tool-register.mjs').ToolRegistration} ToolRegistration
 * @typedef {import('./boot-batch.mjs').HookName} HookName
 * @typedef {import('./fetch-proxy.mjs').ValidatedFetchResponse} ValidatedFetchResponse
 * @typedef {import('./console-capture.mjs').ValidatedConsoleEntry} ValidatedConsoleEntry
 * @typedef {import('./errors.mjs').SdkWireCode} SdkWireCode
 * @typedef {Object} GuestTransport
 * @property {(frame: unknown) => Promise<unknown>} send
 * @typedef {Object} FsScopes
 * @property {string[]} read
 * @property {string[]} write
 * @typedef {Object} UiLimits
 * @property {number} maxFrameBytes
 * @property {number} maxHz
 * @typedef {Object} GuestSessionOptions
 * @property {string} pluginId
 * @property {number} instanceEpoch
 * @property {GuestTransport} transport
 * @property {string[]} allowedTools
 * @property {string[]} egressEntries
 * @property {FsScopes} fsScopes
 * @property {number} [kvMaxBytes]
 * @property {UiLimits} [uiLimits]
 * @typedef {Object} UiCommitDecision
 * @property {'committed' | 'dropped'} decision
 * @property {string} decisionId
 * @property {string} [reason]
 * @typedef {Object} BootCapabilitiesStepResult
 * @property {'capabilities'} step
 * @property {CapabilityDecision[]} decisions
 * @typedef {Object} BootHooksStepResult
 * @property {'hooks'} step
 * @property {HookName[]} hooks
 * @typedef {Object} BootRegistrationsStepResult
 * @property {'registrations'} step
 * @property {ToolRegistration[]} committed
 * @typedef {Object} BootInitialFrameStepResult
 * @property {'initialFrame'} step
 * @property {UiCommitDecision} decision
 * @typedef {BootCapabilitiesStepResult | BootHooksStepResult | BootRegistrationsStepResult | BootInitialFrameStepResult} BootStepResult
 * @typedef {Object} BootResult
 * @property {readonly BootStepResult[]} steps
 * @property {ToolRegistration[]} committedRegistrations
 * @property {string[]} decisionIds
 * @typedef {Object} GuestSessionState
 * @property {ToolRegistration[]} committedRegistrations
 * @property {string[]} decisionIds
 * @property {number} kvBytesUsed
 * @property {number} pendingRequestCount
 * @typedef {Object} GuestSession
 * @property {string} pluginId
 * @property {number} instanceEpoch
 * @property {(request: unknown) => Promise<CapabilityDecision>} requestCapability
 * @property {(registrations: unknown) => Promise<void>} registerTools
 * @property {() => ToolRegistration[]} getCommittedRegistrations
 * @property {(batch: unknown) => Promise<BootResult>} boot
 * @property {(request: unknown) => Promise<ValidatedFetchResponse>} fetch
 * @property {(op: unknown) => Promise<unknown>} vfs
 * @property {(op: unknown) => Promise<unknown>} kv
 * @property {(frame: unknown) => Promise<UiCommitDecision>} commitUiFrame
 * @property {(event: unknown) => Promise<void>} abort
 * @property {(entry: unknown) => void} console
 * @property {() => string[]} getDecisionIds
 * @property {() => GuestSessionState} getState
 */

const OPTIONS_KEYS = new Set([
  'pluginId',
  'instanceEpoch',
  'transport',
  'allowedTools',
  'egressEntries',
  'fsScopes',
  'kvMaxBytes',
  'uiLimits',
]);
const OPTIONS_REQUIRED_KEYS = new Set([
  'pluginId',
  'instanceEpoch',
  'transport',
  'allowedTools',
  'egressEntries',
  'fsScopes',
]);
const TRANSPORT_KEYS = new Set(['send']);
const FS_SCOPE_KEYS = new Set(['read', 'write']);
const FS_SCOPE_TOKENS = new Set(['$WORKSPACE', '$STATE']);
const UI_LIMIT_KEYS = new Set(['maxFrameBytes', 'maxHz']);
const UI_DECISION_KEYS = new Set(['decision', 'decisionId', 'reason']);
const UI_DECISION_VALUES = new Set(['committed', 'dropped']);
const IDENTIFIER_PATTERN = /^[a-z][a-z0-9-]{0,62}$/;
const DECISION_ID_PATTERN = /^dec-[0-9a-f]{16}$/;
const MAX_KV_MAX_BYTES = 16777216;
const MAX_FRAME_BYTES = 65536;
const MAX_HZ = 10;
const MAX_REASON_LENGTH = 256;
const CONSOLE_LOG_CAP = 100;
const UI_RATE_WINDOW_MS = 1000;
/**
 * The frozen wire codes `wireDenial` accepts, read from the single exported
 * taxonomy in `errors.mjs`. Deriving the set here instead of mirroring the list
 * keeps the transport crossing in step with the taxonomy by construction.
 */
const WIRE_DENIAL_CODES = new Set(/** @type {readonly string[]} */ (SDK_WIRE_CODES));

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
 * @param {number} min
 * @param {number} max
 * @returns {number}
 */
function readBoundedInteger(value, field, min, max) {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < min || value > max) {
    throw sdkFail(field, `must be an integer in [${min}, ${max}]`, value);
  }
  return value;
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
 * Manifest identifier grammar for `pluginId`.
 *
 * @param {unknown} value
 * @param {string} field
 * @returns {string}
 */
function readPluginId(value, field) {
  if (typeof value !== 'string' || !IDENTIFIER_PATTERN.test(value)) {
    throw sdkFail(field, 'must be a lowercase ASCII identifier of 1-63 characters', value);
  }
  if (value.endsWith('-')) {
    throw sdkFail(field, 'must not end with a hyphen', value);
  }
  return value;
}

/**
 * @param {unknown} entry
 * @param {string} field
 * @returns {string}
 */
function readToolName(entry, field) {
  if (typeof entry !== 'string' || !TOOL_NAME_PATTERN.test(entry)) {
    throw sdkFail(field, 'must be a lowercase tool name (^[a-z][a-z0-9_]{0,63}$)', entry);
  }
  return entry;
}

/**
 * Read a list of unique validated strings. The caller list is strict-cloned before any
 * entry is read, so accessor, hidden, symbol-keyed, and non-JSON entries fail closed.
 *
 * @param {unknown} value
 * @param {string} field
 * @param {(entry: unknown, entryField: string) => string} readEntry
 * @returns {string[]}
 */
function readUniqueStringList(value, field, readEntry) {
  const entries = cloneSdkJsonValue(value, field);
  if (!Array.isArray(entries)) {
    throw sdkFail(field, 'must be an array of strings', entries);
  }
  /** @type {Set<string>} */
  const seen = new Set();
  /** @type {string[]} */
  const validated = [];
  for (let index = 0; index < entries.length; index += 1) {
    const entryField = `${field}[${index}]`;
    const entry = readEntry(entries[index], entryField);
    if (seen.has(entry)) {
      throw sdkFail(entryField, 'must be unique within the list', entry);
    }
    seen.add(entry);
    validated.push(entry);
  }
  return validated;
}

/**
 * @param {unknown} entry
 * @param {string} field
 * @returns {string}
 */
function readScopeToken(entry, field) {
  if (typeof entry !== 'string' || !FS_SCOPE_TOKENS.has(entry)) {
    throw sdkFail(field, 'must be one of: $WORKSPACE, $STATE', entry);
  }
  return entry;
}

/**
 * Read the transport: the only crossing point. It must be a plain object carrying exactly
 * one `send` function; the session object itself never exposes it.
 *
 * @param {unknown} value
 * @param {string} field
 * @returns {GuestTransport}
 */
function readTransport(value, field) {
  assertPlainStructuralShape(value, field);
  checkClosedKeys(/** @type {Record<string, unknown>} */ (value), TRANSPORT_KEYS, field);
  checkRequiredKeys(/** @type {Record<string, unknown>} */ (value), TRANSPORT_KEYS, field);
  const record = /** @type {Record<string, unknown>} */ (value);
  const send = record.send;
  if (typeof send !== 'function') {
    throw sdkFail(`${field}.send`, 'must be a function', send);
  }
  return /** @type {GuestTransport} */ (/** @type {unknown} */ (value));
}

/**
 * @param {unknown} value
 * @param {string} field
 * @returns {FsScopes}
 */
function readFsScopes(value, field) {
  const scopes = readSdkPayloadObject(value, field);
  checkClosedKeys(scopes, FS_SCOPE_KEYS, field);
  checkRequiredKeys(scopes, FS_SCOPE_KEYS, field);
  const validated = {
    read: readUniqueStringList(scopes.read, `${field}.read`, readScopeToken),
    write: readUniqueStringList(scopes.write, `${field}.write`, readScopeToken),
  };
  return /** @type {FsScopes} */ (deepFreeze(validated));
}

/**
 * @param {unknown} value
 * @param {string} field
 * @returns {UiLimits}
 */
function readUiLimits(value, field) {
  const limits = readSdkPayloadObject(value, field);
  checkClosedKeys(limits, UI_LIMIT_KEYS, field);
  checkRequiredKeys(limits, UI_LIMIT_KEYS, field);
  const validated = {
    maxFrameBytes: readBoundedInteger(
      limits.maxFrameBytes,
      `${field}.maxFrameBytes`,
      1,
      MAX_FRAME_BYTES,
    ),
    maxHz: readBoundedInteger(limits.maxHz, `${field}.maxHz`, 1, MAX_HZ),
  };
  return /** @type {UiLimits} */ (deepFreeze(validated));
}

/**
 * Validate one `ui.commit_frame` decision record (`docs/guest-sdk-core.md` §9):
 * `{ decision: 'committed' | 'dropped', decisionId, reason? }`.
 *
 * @param {unknown} value
 * @returns {UiCommitDecision}
 */
function validateUiCommitDecision(value) {
  const field = 'ui commit decision';
  const record = readSdkPayloadObject(value, field);
  checkClosedKeys(record, UI_DECISION_KEYS, field);
  checkRequiredKeys(record, new Set(['decision', 'decisionId']), field);
  const decision = record.decision;
  if (typeof decision !== 'string' || !UI_DECISION_VALUES.has(decision)) {
    throw sdkFail(`${field}.decision`, 'must be one of: committed, dropped', decision);
  }
  const decisionId = record.decisionId;
  if (typeof decisionId !== 'string' || !DECISION_ID_PATTERN.test(decisionId)) {
    throw sdkFail(
      `${field}.decisionId`,
      'must match the dec-0..f decision identifier shape',
      decisionId,
    );
  }
  /** @type {UiCommitDecision} */
  const validated = { decision: /** @type {'committed' | 'dropped'} */ (decision), decisionId };
  if ('reason' in record) {
    const reason = record.reason;
    if (
      typeof reason !== 'string' ||
      reason.length < 1 ||
      reason.length > MAX_REASON_LENGTH ||
      reason.includes('\n') ||
      reason.includes('\r')
    ) {
      throw sdkFail(
        `${field}.reason`,
        `must be a single-line string of 1-${MAX_REASON_LENGTH} characters`,
        reason,
      );
    }
    validated.reason = reason;
  }
  return /** @type {UiCommitDecision} */ (deepFreeze(validated));
}

/**
 * Generate one request ID: `r-` followed by 16 lowercase hex characters.
 *
 * @returns {string}
 */
function newRequestId() {
  return `r-${randomBytes(8).toString('hex')}`;
}

/**
 * Validate one outgoing frame with `validateFrame` before it is sent. The frame is built by
 * the session from already-validated payloads, so a validation failure here is an
 * `sdkFail` at stage `sdk`, never a wire denial.
 *
 * @param {unknown} frame
 * @returns {ValidatedFrame}
 */
function buildOutgoingFrame(frame) {
  try {
    return validateFrame(frame);
  } catch (error) {
    if (error instanceof SchemaError) {
      throw sdkFail('outgoing frame', 'must be a valid membrane.v1 frame', frame);
    }
    throw error;
  }
}

/**
 * Validate one raw transport response with `validateFrame` before any other handling, so the
 * guest never sees a function, class instance, or host handle. A response that fails
 * validation throws `sdkFail` at stage `sdk`. An `error` frame carrying a frozen wire code
 * surfaces as the shared `SdkWireError` via `wireDenial`; any other response shape for a
 * request is an `sdkFail`.
 *
 * @param {unknown} raw
 * @param {string} expectedId
 * @param {string} method
 * @returns {ValidatedFrame}
 */
function readIncomingFrame(raw, expectedId, method) {
  if (!isPlainObject(raw)) {
    throw sdkFail('transport response', 'must be a plain membrane.v1 frame object', raw);
  }
  assertPlainStructuralShape(raw, 'transport response');
  /** @type {ValidatedFrame} */
  let response;
  try {
    response = validateFrame(raw);
  } catch (error) {
    if (error instanceof SchemaError) {
      throw sdkFail('transport response', 'must be a valid membrane.v1 frame', raw);
    }
    throw error;
  }
  if (response.id !== expectedId) {
    throw sdkFail('transport response id', 'must match the in-flight request id', response.id);
  }
  if (response.type === 'error') {
    const payload = response.error;
    if (payload === undefined) {
      throw sdkFail(
        'transport response error',
        'must carry an error payload on an error frame',
        undefined,
      );
    }
    if (WIRE_DENIAL_CODES.has(payload.code)) {
      throw wireDenial(
        /** @type {SdkWireCode} */ (payload.code),
        method,
        'request is denied by approved host policy',
        payload.message,
      );
    }
    throw sdkFail(
      'transport response error',
      'host returned a non-denial wire error',
      payload.code,
    );
  }
  if (response.type !== 'response') {
    throw sdkFail('transport response type', 'must be a response frame', response.type);
  }
  return response;
}

/**
 * Create one frozen guest session bound to a plugin instance and its approved manifest
 * scope. The options are validated with `sdkFail` at stage `sdk`; `kvMaxBytes` defaults to
 * 0 (no KV budget) and `uiLimits` is optional. The returned object is frozen and exposes
 * only plain data plus the session methods; all mutable state lives in this closure.
 *
 * @param {GuestSessionOptions} options
 * @returns {GuestSession}
 */
export function createGuestSession(options) {
  const field = 'guest session options';
  if (!isPlainObject(options)) {
    throw sdkFail(field, 'must be a plain object', options);
  }
  assertPlainStructuralShape(options, field);
  checkClosedKeys(options, OPTIONS_KEYS, field);
  checkRequiredKeys(options, OPTIONS_REQUIRED_KEYS, field);
  const pluginId = readPluginId(options.pluginId, `${field}.pluginId`);
  const instanceEpoch = readPositiveInteger(options.instanceEpoch, `${field}.instanceEpoch`);
  const transport = readTransport(options.transport, `${field}.transport`);
  const allowedTools = readUniqueStringList(
    options.allowedTools,
    `${field}.allowedTools`,
    readToolName,
  );
  const egressEntries = readUniqueStringList(
    options.egressEntries,
    `${field}.egressEntries`,
    validateSdkEgressTarget,
  );
  const fsScopes = readFsScopes(options.fsScopes, `${field}.fsScopes`);
  const kvMaxBytes =
    'kvMaxBytes' in options
      ? readBoundedInteger(options.kvMaxBytes, `${field}.kvMaxBytes`, 1, MAX_KV_MAX_BYTES)
      : 0;
  const uiLimits =
    'uiLimits' in options ? readUiLimits(options.uiLimits, `${field}.uiLimits`) : null;

  /** @type {ToolRegistration[]} */
  let committedRegistrations = /** @type {ToolRegistration[]} */ (deepFreeze([]));
  /** @type {string[]} */
  const decisionLog = [];
  /** @type {Map<string, { cancelled: boolean }>} */
  const pendingRequests = new Map();
  /** @type {Map<string, number>} */
  const kvSizes = new Map();
  let kvBytesUsed = 0;
  /** @type {Map<string, { lastRevision: number, recentCommitTimestamps: number[] }>} */
  const uiSlotStates = new Map();
  /** @type {HookName[]} */
  const subscriptions = [];
  /** @type {ValidatedConsoleEntry[]} */
  const consoleLog = [];
  /** @type {import('./errors.mjs').SdkWireError[]} */
  const consoleQuotaDrops = [];

  /**
   * Session-state mutation queue. Quota and rate checks read mutable state, await
   * one transport call, then commit the resulting accounting. Running those
   * operations concurrently would let multiple tasks approve against stale state.
   * The queue makes each state-changing session method observe the committed state
   * of its predecessor, and it continues after a rejected predecessor.
   *
   * @type {Promise<void>}
   */
  let stateQueue = Promise.resolve();

  /**
   * Run one state-changing task behind the session mutation queue.
   *
   * @template T
   * @param {() => Promise<T>} task
   * @returns {Promise<T>}
   */
  function enqueueStateMutation(task) {
    const run = stateQueue.then(task, task);
    stateQueue = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  }

  /**
   * Send one validated request frame through the transport and validate the response with
   * `validateFrame` in both directions. The request ID is tracked as pending while the call
   * is in flight so `abort` can prove ownership.
   *
   * @param {string} method
   * @param {unknown} params
   * @returns {Promise<ValidatedFrame>}
   */
  async function sendRequest(method, params) {
    const id = newRequestId();
    const frame = buildOutgoingFrame({
      frame: RPC_FRAME_VERSION,
      type: 'request',
      id,
      method,
      params,
    });
    const pending = { cancelled: false };
    pendingRequests.set(id, pending);
    try {
      const raw = await transport.send(frame);
      if (pending.cancelled) {
        throw wireDenial(
          'E_TRAP_DESTROYED',
          method,
          'request was cancelled before its response could commit',
          id,
        );
      }
      return readIncomingFrame(raw, id, method);
    } finally {
      pendingRequests.delete(id);
    }
  }

  /**
   * @param {unknown} request
   * @returns {Promise<CapabilityDecision>}
   */
  async function requestCapability(request) {
    const validated = validateCapabilityRequest(request);
    if (validated.pluginId !== pluginId || validated.instanceEpoch !== instanceEpoch) {
      throw wireDenial(
        'E_CAP_DENIED',
        'capability request',
        'pluginId and instanceEpoch must match the live session instance',
        `${validated.pluginId} epoch ${validated.instanceEpoch}`,
      );
    }
    const response = await sendRequest('capability.request', validated);
    const decision = validateCapabilityDecision(response.result);
    decisionLog.push(decision.decisionId);
    return decision;
  }

  /**
   * @param {unknown} registrations
   * @returns {Promise<void>}
   */
  async function registerTools(registrations) {
    const batch = validateToolRegistrationBatch({ registrations }, { allowedNames: allowedTools });
    for (const registration of batch) {
      if (registration.pluginId !== pluginId || registration.instanceEpoch !== instanceEpoch) {
        throw wireDenial(
          'E_TOOL_OWNERSHIP',
          'tool registration',
          'registration belongs to another plugin instance and is denied',
          registration.name,
        );
      }
    }
    // Fail closed on a name that has already committed in this instance: the
    // host would deny the override, and the guest must not depend on that
    // alone. A second registration of the same name is rejected before any
    // frame is sent.
    const merged = new Map(committedRegistrations.map((entry) => [entry.name, entry]));
    for (const registration of batch) {
      if (merged.has(registration.name)) {
        throw wireDenial(
          'E_CAP_DENIED',
          'tool register',
          'must not override an already-committed registration',
          registration.name,
        );
      }
    }
    await sendRequest('tool.register', { registrations: batch });
    for (const registration of batch) {
      merged.set(registration.name, registration);
    }
    committedRegistrations = /** @type {ToolRegistration[]} */ (
      deepFreeze(
        [...merged.values()].sort((left, right) =>
          left.name < right.name ? -1 : left.name > right.name ? 1 : 0,
        ),
      )
    );
  }

  /**
   * @returns {ToolRegistration[]}
   */
  function getCommittedRegistrations() {
    return /** @type {ToolRegistration[]} */ (deepFreeze([...committedRegistrations]));
  }

  /**
   * @param {unknown} batchInput
   * @returns {Promise<BootResult>}
   */
  async function boot(batchInput) {
    const batch = validateBootBatch(batchInput, { allowedNames: allowedTools });
    const plan = planBootOrder(batch);
    /** @type {BootStepResult[]} */
    const steps = [];
    /** @type {string[]} */
    const bootDecisionIds = [];
    for (const step of plan) {
      if (step.step === 'capabilities') {
        /** @type {CapabilityDecision[]} */
        const decisions = [];
        for (const capability of step.capabilities) {
          const decision = await requestCapability(capability);
          decisions.push(decision);
          bootDecisionIds.push(decision.decisionId);
        }
        steps.push(
          /** @type {BootCapabilitiesStepResult} */ (
            deepFreeze({ step: 'capabilities', decisions })
          ),
        );
      } else if (step.step === 'hooks') {
        /** @type {HookName[]} */
        const hooks = [];
        for (const hook of step.hooks) {
          await sendRequest('event.subscribe', { hook, pluginId, instanceEpoch });
          subscriptions.push(hook);
          hooks.push(hook);
        }
        steps.push(/** @type {BootHooksStepResult} */ (deepFreeze({ step: 'hooks', hooks })));
      } else if (step.step === 'registrations') {
        await registerTools(step.registrations);
        steps.push(
          /** @type {BootRegistrationsStepResult} */ (
            deepFreeze({ step: 'registrations', committed: getCommittedRegistrations() })
          ),
        );
      } else if (step.step === 'initialFrame') {
        const decision = await commitUiFrame(step.initialFrame);
        bootDecisionIds.push(decision.decisionId);
        steps.push(
          /** @type {BootInitialFrameStepResult} */ (
            deepFreeze({ step: 'initialFrame', decision })
          ),
        );
      }
    }
    return /** @type {BootResult} */ (
      deepFreeze({
        steps,
        committedRegistrations: getCommittedRegistrations(),
        decisionIds: bootDecisionIds,
      })
    );
  }

  /**
   * @param {unknown} request
   * @returns {Promise<ValidatedFetchResponse>}
   */
  async function fetchProxy(request) {
    const validated = validateFetchRequest(request);
    assertEgressAllowed(validated.url, egressEntries);
    const response = await sendRequest('tool.call', { tool: 'fetch', ...validated });
    return validateFetchResponse(response.result);
  }

  /**
   * @param {unknown} opInput
   * @returns {Promise<unknown>}
   */
  async function vfs(opInput) {
    const op = validateVfsOperation(opInput);
    if (op.instanceEpoch !== instanceEpoch) {
      throw wireDenial(
        'E_CAP_DENIED',
        'vfs operation.instanceEpoch',
        'must match the live session instance epoch',
        `epoch ${op.instanceEpoch}`,
      );
    }
    assertVfsScopeAllowed(op.scope, op.op, fsScopes);
    const response = await sendRequest('tool.call', { tool: 'vfs', ...op });
    return response.result;
  }

  /**
   * @param {unknown} opInput
   * @returns {Promise<unknown>}
   */
  async function kv(opInput) {
    const op = validateKvOperation(opInput);
    if (op.instanceEpoch !== instanceEpoch) {
      throw wireDenial(
        'E_CAP_DENIED',
        'kv operation.instanceEpoch',
        'must match the live session instance epoch',
        `epoch ${op.instanceEpoch}`,
      );
    }
    const key = op.key;
    if (op.op !== 'list' && typeof key !== 'string') {
      throw sdkFail('kv operation.key', 'is required for this operation', key);
    }
    let serializedSize = 0;
    if (op.op === 'set') {
      serializedSize = jsonUtf8ByteLength(op.value, 'kv operation.value');
      if (kvMaxBytes < 1) {
        throw wireDenial(
          'E_RATE_LIMITED',
          'kv.maxBytes',
          'budget exceeded by the serialized write size',
          `current ${kvBytesUsed} + write ${serializedSize} > bound ${kvMaxBytes}`,
        );
      }
      const previousSize = kvSizes.get(/** @type {string} */ (key)) ?? 0;
      assertKvBudgetAllowed(kvBytesUsed - previousSize, op.value, kvMaxBytes);
    }
    const response = await sendRequest('tool.call', { tool: 'kv', ...op });
    if (op.op === 'set' || op.op === 'delete') {
      const storedKey = /** @type {string} */ (key);
      const previous = kvSizes.get(storedKey) ?? 0;
      if (op.op === 'set') {
        kvSizes.set(storedKey, serializedSize);
        kvBytesUsed = kvBytesUsed - previous + serializedSize;
      } else if (kvSizes.delete(storedKey)) {
        kvBytesUsed -= previous;
      }
    }
    return response.result;
  }

  /**
   * @param {unknown} frameInput
   * @returns {Promise<UiCommitDecision>}
   */
  async function commitUiFrame(frameInput) {
    const frame = validateUiFrame(frameInput);
    if (uiLimits === null) {
      throw wireDenial(
        'E_CAP_DENIED',
        'ui',
        'no ui limits are approved for this instance',
        frame.slot,
      );
    }
    const slotState = uiSlotStates.get(frame.slot) ?? {
      lastRevision: 0,
      recentCommitTimestamps: [],
    };
    // Rate accounting uses a monotonic reading so a wall-clock jump (or a
    // frozen/adjusted clock) can never open or close the rate window early.
    const now = Math.floor(performance.now());
    const recentCommitTimestamps = slotState.recentCommitTimestamps.filter(
      (timestamp) => now - timestamp < UI_RATE_WINDOW_MS,
    );
    assertUiFrameQuotas(frame, {
      maxFrameBytes: uiLimits.maxFrameBytes,
      maxHz: uiLimits.maxHz,
      lastRevision: slotState.lastRevision,
      recentCommitTimestamps,
    });
    const response = await sendRequest('ui.commit_frame', frame);
    const decision = validateUiCommitDecision(response.result);
    if (decision.decision === 'committed') {
      uiSlotStates.set(frame.slot, {
        lastRevision: frame.revision,
        recentCommitTimestamps: [...recentCommitTimestamps, now],
      });
    }
    decisionLog.push(decision.decisionId);
    return decision;
  }

  /**
   * @param {unknown} eventInput
   * @returns {Promise<void>}
   */
  async function abort(eventInput) {
    const event = validateAbortEvent(eventInput);
    const pending = [...pendingRequests.entries()]
      .filter(([, state]) => !state.cancelled)
      .map(([requestId]) => ({ requestId, instanceEpoch }));
    assertAbortAllowed(event, pending);
    const id = newRequestId();
    const frame = buildOutgoingFrame({
      frame: RPC_FRAME_VERSION,
      type: 'event',
      id,
      event: { type: ABORT_EVENT_TYPE, data: event },
    });
    const raw = await transport.send(frame);
    // The cancellation takes effect only after the host has accepted the abort
    // event and returned a valid acknowledgement. If the send or the response
    // validation fails, the target request stays untouched and the abort may be
    // retried instead of poisoning the pending request.
    readIncomingFrame(raw, id, ABORT_EVENT_TYPE);
    const pendingState = pendingRequests.get(event.requestId);
    if (pendingState !== undefined) {
      pendingState.cancelled = true;
    }
    // The cancelled entry remains until the original sendRequest settles; only
    // then may its caller observe the terminal outcome and pending count drop.
  }

  /**
   * @param {unknown} entryInput
   * @returns {void}
   */
  function recordConsoleEntry(entryInput) {
    const entry = validateConsoleEntry(entryInput);
    if (entry.pluginId !== pluginId || entry.instanceEpoch !== instanceEpoch) {
      throw wireDenial(
        'E_CAP_DENIED',
        'console entry',
        'pluginId and instanceEpoch must match the live session instance',
        `${entry.pluginId} epoch ${entry.instanceEpoch}`,
      );
    }
    if (consoleLog.length >= CONSOLE_LOG_CAP) {
      consoleLog.shift();
      if (consoleQuotaDrops.length >= CONSOLE_LOG_CAP) {
        consoleQuotaDrops.shift();
      }
      consoleQuotaDrops.push(
        wireDenial(
          'E_RATE_LIMITED',
          'console log',
          'console log capacity reached; the oldest entry was dropped and counted as a quota drop',
          `${CONSOLE_LOG_CAP} entries`,
        ),
      );
    }
    consoleLog.push(entry);
  }

  /**
   * @returns {string[]}
   */
  function getDecisionIds() {
    return /** @type {string[]} */ (deepFreeze([...decisionLog]));
  }

  /**
   * @returns {GuestSessionState}
   */
  function getState() {
    return /** @type {GuestSessionState} */ (
      deepFreeze({
        committedRegistrations: getCommittedRegistrations(),
        decisionIds: getDecisionIds(),
        kvBytesUsed,
        pendingRequestCount: pendingRequests.size,
      })
    );
  }

  /**
   * Exposed quota/rate session methods run behind the state queue. `requestCapability`
   * and `abort` remain direct: abort must interleave with an in-flight request instead of
   * waiting behind the queue it needs to cancel.
   *
   * Boot remains sequential and calls the raw methods so a boot step cannot deadlock on a
   * queue it already owns.
   */
  /**
   * @param {unknown} registrations
   * @returns {Promise<void>}
   */
  const guardedRegisterTools = (registrations) =>
    enqueueStateMutation(() => registerTools(registrations));
  /**
   * @param {unknown} op
   * @returns {Promise<unknown>}
   */
  const guardedKv = (op) => enqueueStateMutation(() => kv(op));
  /**
   * @param {unknown} frame
   * @returns {Promise<UiCommitDecision>}
   */
  const guardedCommitUiFrame = (frame) => enqueueStateMutation(() => commitUiFrame(frame));
  /**
   * @param {unknown} batch
   * @returns {Promise<BootResult>}
   */
  const guardedBoot = (batch) => enqueueStateMutation(() => boot(batch));

  /** @type {GuestSession} */
  const session = {
    pluginId,
    instanceEpoch,
    requestCapability,
    registerTools: guardedRegisterTools,
    getCommittedRegistrations,
    boot: guardedBoot,
    fetch: fetchProxy,
    vfs,
    kv: guardedKv,
    commitUiFrame: guardedCommitUiFrame,
    abort,
    console: recordConsoleEntry,
    getDecisionIds,
    getState,
  };
  return Object.freeze(session);
}
