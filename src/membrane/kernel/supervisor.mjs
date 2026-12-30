/**
 * Backend-neutral kernel supervisor for the Phase E harness.
 *
 * The supervisor owns instance identity, lifecycle and epoch fencing, independent
 * deadlines, policy mediation, decision journaling, disposer sweeps, trace records, and
 * terminal trap handling. A backend transports bounded guest requests and enforces its
 * resource boundary; it never decides a capability.
 *
 * This module uses real timers and a hash over the exact acquired artifact bytes. It is
 * runtime harness code, not part of the pure Phase D policy layer. It adds no host
 * adapter, renderer, network sender, secret store, filesystem bridge, or supported-host
 * claim.
 */

import { createHash, randomUUID } from 'node:crypto';
import { performance } from 'node:perf_hooks';

import { deepFreeze } from '../manifest/canonical-json.mjs';
import { kernelFail, sdkFail, SchemaError } from '../schema-error.mjs';
import { createDecisionJournal } from '../policy/decision-journal.mjs';
import { createDisposerArena } from '../policy/disposer-arena.mjs';
import { createCircuitBreaker } from '../policy/circuit-breaker.mjs';
import {
  createPolicyDecisionRecord,
  evaluatePolicyScope,
  validatePolicyDecision,
} from '../policy/decision.mjs';
import { deriveApprovedScopes } from '../policy/group-evaluation.mjs';
import { evaluateRegistrationBatchAllowed } from '../policy/tool-namespace.mjs';
import { createUiFrameGuard } from '../policy/ui-frame-guard.mjs';
import { isPlainObject, readSdkPayloadObject } from '../sdk/json-payload.mjs';
import { TOOL_NAME_PATTERN } from '../sdk/tool-register.mjs';
import { UI_SLOTS } from '../sdk/ui-frame.mjs';
import {
  decodeHostCallResponse,
  decodeKernelRequest,
  encodeHostCall,
  encodeKernelError,
  encodeKernelResponse,
  KERNEL_HOST_CALL_METHODS,
} from './envelope.mjs';
import { createKernelTrace } from './evidence.mjs';
import {
  KERNEL_BACKENDS,
  readKernelBackend,
  readKernelDigest,
  readKernelInteger,
  readKernelString,
} from './diagnostics.mjs';

/**
 * @typedef {Object} KernelLimits
 * @property {number} memoryBytes
 * @property {number} initTimeoutMs
 * @property {number} callTimeoutMs
 * @property {number} fuelPerCall
 * @property {number} maxInflightHostCalls
 * @typedef {Object} KernelIdentity
 * @property {string} pluginId
 * @property {number} instanceEpoch
 * @typedef {Object} KernelBackendReady
 * @property {string} backend
 * @property {string} backendVersion
 * @property {string} runtimeDigest
 * @property {string} instanceId
 * @property {string} pluginId
 * @property {number} instanceEpoch
 * @property {string} artifactDigest
 * @typedef {Object} KernelBackendRunResult
 * @property {'complete' | 'trap'} outcome
 * @property {'fuel' | 'memory' | 'guest' | 'deadline' | 'protocol' | 'backend' | null} [trapClass]
 * @typedef {Object} KernelBackendConfig
 * @property {string} instanceId
 * @property {string} pluginId
 * @property {number} instanceEpoch
 * @property {Uint8Array} artifactBytes
 * @property {string} artifactDigest
 * @property {KernelLimits} limits
 * @property {(payload: string) => Promise<string>} onRequest
 * @typedef {Object} KernelBackend
 * @property {string} name
 * @property {string} version
 * @property {string} runtimeDigest
 * @property {(config: KernelBackendConfig) => Promise<KernelBackendReady>} start
 * @property {() => Promise<KernelBackendRunResult>} run
 * @property {(method: string, paramsJson: string) => Promise<{ ok: true, result: string } | { ok: false, code: string, trapClass?: string }>} [invoke]
 * @property {(reason: string) => Promise<{ exitObserved: boolean }>} dispose
 * @typedef {Object} KernelRunResult
 * @property {string} backend
 * @property {string} backendVersion
 * @property {string} runtimeDigest
 * @property {string} instanceId
 * @property {string} pluginId
 * @property {number} instanceEpoch
 * @property {string} artifactDigest
 * @property {'complete' | 'trap'} outcome
 * @property {string | null} trapClass
 * @property {boolean} live
 * @property {boolean} disposed
 * @property {boolean} exitObserved
 * @property {number} retainedResources
 * @property {string[]} committedBeforeTrap
 * @property {string[]} finalRegistrations
 * @property {string[]} capabilityDecisionIds
 * @property {ReadonlyArray<Readonly<import('./evidence.mjs').KernelTraceInput>>} traces
 * @typedef {Object} KernelHostCall
 * @property {boolean} ok
 * @property {unknown} [result]
 * @property {string} [code]
 * @property {string} [message]
 * @property {string | null} [decisionId]
 * @typedef {Object} KernelEventPublish
 * @property {boolean} ok
 * @property {unknown} [result]
 * @property {string} [code]
 * @property {string} [message]
 * @property {string | null} [decisionId]
 * @property {string | null} [mutationDenialDecisionId] the durable denial recorded when
 *   the guest returned an explicit mutation intent that the host ignored; null otherwise
 * @typedef {Object} KernelSupervisorSnapshot
 * @property {string} state
 * @property {string} instanceId
 * @property {string} pluginId
 * @property {number} instanceEpoch
 * @property {string} backend
 * @property {string} backendVersion
 * @property {string} runtimeDigest
 * @property {string} artifactDigest
 * @property {ReadonlyArray<Readonly<Record<string, unknown>>>} decisions
 * @property {ReadonlyArray<Readonly<Record<string, unknown>>>} resources
 * @property {ReadonlyArray<Readonly<Record<string, unknown>>>} toolRegistrations
 * @property {ReadonlyArray<Readonly<Record<string, unknown>>>} hookSubscriptions
 * @property {Readonly<Record<string, unknown>>} breaker
 * @property {ReadonlyArray<Readonly<import('./evidence.mjs').KernelTraceInput>>} traces
 * @typedef {Object} KernelSupervisor
 * @property {() => Promise<KernelBackendReady>} start
 * @property {() => Promise<KernelRunResult>} run
 * @property {(method: string, params: unknown) => Promise<KernelHostCall>} invoke
 * @property {(hook: string, data: unknown) => Promise<KernelEventPublish>} publishEvent
 * @property {() => Promise<KernelRunResult>} dispose
 * @property {() => KernelSupervisorSnapshot} snapshot
 */

const IDENTIFIER_PATTERN = /^[a-z][a-z0-9-]{0,62}$/;
const MAX_ARTIFACT_BYTES = 16 * 1024 * 1024;
const LIMIT_BOUNDS = Object.freeze({
  memoryBytes: Object.freeze({ min: 1, max: 536870912 }),
  initTimeoutMs: Object.freeze({ min: 1, max: 10000 }),
  callTimeoutMs: Object.freeze({ min: 1, max: 60000 }),
  fuelPerCall: Object.freeze({ min: 1, max: 1000000000 }),
  maxInflightHostCalls: Object.freeze({ min: 1, max: 64 }),
});
const TRAP_CLASS_SET = new Set(['fuel', 'memory', 'guest', 'deadline', 'protocol', 'backend']);
const BACKEND_SET = new Set(KERNEL_BACKENDS);
const HOST_CALL_METHOD_SET = new Set(KERNEL_HOST_CALL_METHODS);
const HOST_CALL_PARAM_KEYS = new Set(['name', 'arguments']);
const HOST_CALL_REQUIRED_KEYS = new Set(['name']);
// The frozen closed slot vocabulary of the shared SDK UI frame schema. Only a
// closed-set member is safe to surface on a trace record; anything else a guest
// claims as `slot` is rejected at the declarative boundary and traced as null.
const UI_SLOT_SET = new Set(UI_SLOTS);

/**
 * ADR 0006: the only manifest hooks with a pi 1.8.0 public event the adapter can
 * bridge. `session_end` maps to pi `session_shutdown`; `install` and `unload` have no
 * pi equivalent and are denied fail-closed at subscription time. A subscription to any
 * other hook name is also denied: the bridgeable vocabulary is closed.
 */
const BRIDGEABLE_HOOKS = new Set(['session_start', 'session_end', 'tool_call', 'tool_result']);
const EVENT_SUBSCRIBE_PARAM_KEYS = new Set(['hook', 'pluginId', 'instanceEpoch']);

/**
 * @typedef {Object} KernelSupervisorOptions
 * @property {KernelIdentity} identity
 * @property {number} tier
 * @property {Record<string, unknown>} manifestCapabilities
 * @property {KernelLimits} limits
 * @property {Uint8Array} artifactBytes
 * @property {string} artifactDigest
 * @property {KernelBackend} backend
 * @property {string} [instanceId]
 * @property {number} [failureThreshold]
 * @property {boolean} [keepAliveOnComplete] keep a successful persistent guest alive
 * @property {(record: Readonly<Record<string, unknown>>) => void} [onTrace]
 * @property {(frame: Readonly<Record<string, unknown>>) => void} [onUiCommitRender]
 *   host-owned render sink invoked with a committed, validated frame before it is
 *   surfaced to the adapter; the adapter maps it to text-safe pi sinks only.
 */

class DeadlineExceeded extends Error {
  constructor() {
    super('kernel deadline exceeded');
    this.name = 'DeadlineExceeded';
  }
}

/**
 * @template T
 * @param {Promise<T>} promise
 * @param {number} milliseconds
 * @returns {Promise<T>}
 */
function withDeadline(promise, milliseconds) {
  /** @type {ReturnType<typeof setTimeout> | undefined} */
  let timer;
  const deadline = new Promise((_resolve, reject) => {
    timer = setTimeout(() => reject(new DeadlineExceeded()), milliseconds);
  });
  return Promise.race([promise, deadline]).finally(() => {
    if (timer !== undefined) {
      clearTimeout(timer);
    }
  });
}

/**
 * @param {unknown} value
 * @returns {value is Record<string, unknown>}
 */
function isRecord(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * Detect an explicit mutation intent in a guest `event.publish` response (ADR 0006).
 * The guest signals an attempt by returning a `mutation` field that is present and not
 * null; the host ignores it and journals a denial. A missing or null `mutation` is a
 * plain acknowledgment, never an attempt. The intent's internal shape is irrelevant: it
 * is never applied, so it is never inspected field by field.
 *
 * @param {unknown} result
 * @returns {boolean}
 */
function hasMutationIntent(result) {
  if (!isRecord(result)) {
    return false;
  }
  return Object.prototype.hasOwnProperty.call(result, 'mutation') && result.mutation !== null;
}

/**
 * @param {unknown} value
 * @param {string} field
 * @returns {KernelIdentity}
 */
function readIdentity(value, field) {
  if (!isRecord(value)) {
    throw kernelFail(field, 'must be a plain object', value);
  }
  const pluginId = readKernelString(value.pluginId, `${field}.pluginId`, 63);
  if (!IDENTIFIER_PATTERN.test(pluginId) || pluginId.endsWith('-')) {
    throw kernelFail(
      `${field}.pluginId`,
      'must be a lowercase ASCII identifier of 1-63 characters',
      pluginId,
    );
  }
  return Object.freeze({
    pluginId,
    instanceEpoch: readKernelInteger(
      value.instanceEpoch,
      `${field}.instanceEpoch`,
      1,
      Number.MAX_SAFE_INTEGER,
    ),
  });
}

/**
 * @param {unknown} value
 * @returns {KernelLimits}
 */
function readLimits(value) {
  if (!isRecord(value)) {
    throw kernelFail('kernel limits', 'must be a plain object', value);
  }
  /** @type {KernelLimits} */
  const limits = {
    memoryBytes: 0,
    initTimeoutMs: 0,
    callTimeoutMs: 0,
    fuelPerCall: 0,
    maxInflightHostCalls: 0,
  };
  for (const [key, bounds] of Object.entries(LIMIT_BOUNDS)) {
    limits[/** @type {keyof KernelLimits} */ (key)] = readKernelInteger(
      value[key],
      `kernel limits.${key}`,
      bounds.min,
      bounds.max,
    );
  }
  return Object.freeze(limits);
}

/**
 * @param {unknown} value
 * @returns {KernelBackend}
 */
function readBackend(value) {
  if (!isRecord(value)) {
    throw kernelFail('kernel backend', 'must be a backend object', value);
  }
  const name = readKernelBackend(value.name, 'kernel backend.name');
  if (!BACKEND_SET.has(name)) {
    throw kernelFail('kernel backend.name', `must be one of: ${KERNEL_BACKENDS.join(', ')}`, name);
  }
  if (
    typeof value.start !== 'function' ||
    typeof value.run !== 'function' ||
    typeof value.dispose !== 'function'
  ) {
    throw kernelFail('kernel backend', 'must implement start, run, and dispose', 'missing method');
  }
  return /** @type {KernelBackend} */ (value);
}

/**
 * Create one supervisor. Mutable lifecycle state lives in this closure. The caller must
 * call `start()` once and may then call `run()` exactly once; disposal is terminal.
 *
 * @param {KernelSupervisorOptions} options
 * @returns {KernelSupervisor}
 */
export function createKernelSupervisor(options) {
  if (!isRecord(options)) {
    throw kernelFail('kernel supervisor options', 'must be a plain object', options);
  }
  const identity = readIdentity(options.identity, 'kernel supervisor identity');
  const tier = readKernelInteger(options.tier, 'kernel supervisor tier', 0, 2);
  if (tier > 1) {
    throw kernelFail(
      'kernel supervisor tier',
      'must be tier 0 or tier 1; tier 2 is refused in Phase E',
      tier,
    );
  }
  if (!isRecord(options.manifestCapabilities)) {
    throw kernelFail(
      'kernel supervisor manifestCapabilities',
      'must be a plain object',
      options.manifestCapabilities,
    );
  }
  const limits = readLimits(options.limits);
  if (!(options.artifactBytes instanceof Uint8Array) || options.artifactBytes.length === 0) {
    throw kernelFail(
      'kernel supervisor artifactBytes',
      'must be a non-empty Uint8Array',
      options.artifactBytes,
    );
  }
  if (options.artifactBytes.length > MAX_ARTIFACT_BYTES) {
    throw kernelFail(
      'kernel supervisor artifactBytes',
      `must be at most ${MAX_ARTIFACT_BYTES} bytes`,
      options.artifactBytes.length,
    );
  }
  const artifactDigest = readKernelDigest(
    options.artifactDigest,
    'kernel supervisor artifactDigest',
  );
  const actualDigest = createHash('sha256').update(options.artifactBytes).digest('hex');
  if (actualDigest !== artifactDigest) {
    throw kernelFail(
      'kernel supervisor artifactBytes',
      'must hash to the supplied artifactDigest',
      actualDigest,
    );
  }
  const backend = readBackend(options.backend);
  if (!/^[0-9a-f]{64}$/.test(backend.runtimeDigest)) {
    throw kernelFail(
      'kernel backend.runtimeDigest',
      'must be a lowercase SHA-256 digest',
      backend.runtimeDigest,
    );
  }
  const instanceId =
    options.instanceId === undefined
      ? randomUUID()
      : readKernelString(options.instanceId, 'kernel supervisor instanceId', 128);
  const failureThreshold =
    options.failureThreshold === undefined
      ? 3
      : readKernelInteger(options.failureThreshold, 'kernel supervisor failureThreshold', 1, 1000);
  if (
    options.keepAliveOnComplete !== undefined &&
    typeof options.keepAliveOnComplete !== 'boolean'
  ) {
    throw kernelFail(
      'kernel supervisor keepAliveOnComplete',
      'must be a boolean when present',
      options.keepAliveOnComplete,
    );
  }
  const keepAliveOnComplete = options.keepAliveOnComplete === true;
  if (keepAliveOnComplete && typeof backend.invoke !== 'function') {
    throw kernelFail(
      'kernel backend.invoke',
      'must be implemented when keepAliveOnComplete is enabled',
      'missing method',
    );
  }
  const onTrace = options.onTrace;
  if (onTrace !== undefined && typeof onTrace !== 'function') {
    throw kernelFail('kernel supervisor onTrace', 'must be a function when present', onTrace);
  }

  const journal = createDecisionJournal();
  const arena = createDisposerArena();
  const breaker = createCircuitBreaker({
    pluginId: identity.pluginId,
    instanceEpoch: identity.instanceEpoch,
    failureThreshold,
  });
  const approvedScopes = deriveApprovedScopes(options.manifestCapabilities, identity);
  const allowedToolNames = [...(approvedScopes['tools.register'] ?? [])];

  // ADR 0006 decision 4: the host UI mediation path. A ui-frame guard enforces the
  // declarative-slot/byte/rate/revision quotas, and the shared SDK frame validator
  // (validateUiFrameForHost, invoked by the guard) rejects control characters, escapes,
  // bidi, and invisible formatting before any render. On commit the optional
  // onUiCommitRender callback receives the frozen validated frame for host-owned rendering.
  const uiCapabilities = isRecord(options.manifestCapabilities.ui)
    ? options.manifestCapabilities.ui
    : null;
  const uiSlots = Array.isArray(uiCapabilities?.slots) ? uiCapabilities.slots : [];
  const uiMaxFrameBytes =
    typeof uiCapabilities?.maxFrameBytes === 'number' ? uiCapabilities.maxFrameBytes : 0;
  const uiMaxHz = typeof uiCapabilities?.maxHz === 'number' ? uiCapabilities.maxHz : 0;
  const uiGuard =
    uiSlots.length > 0 && uiMaxFrameBytes > 0 && uiMaxHz > 0
      ? createUiFrameGuard({
          pluginId: identity.pluginId,
          instanceEpoch: identity.instanceEpoch,
          slots: uiSlots,
          maxFrameBytes: uiMaxFrameBytes,
          maxHz: uiMaxHz,
        })
      : null;
  /** @type {((frame: Readonly<Record<string, unknown>>) => void) | null} */
  const onUiCommitRender =
    typeof options.onUiCommitRender === 'function' ? options.onUiCommitRender : null;

  /** @type {'idle' | 'starting' | 'ready' | 'running' | 'live' | 'trapped' | 'quarantined' | 'disposed'} */
  let state = 'idle';
  let traceSequence = 0;
  /** @type {Readonly<import('./evidence.mjs').KernelTraceInput>[]} */
  const traces = [];
  /** @type {Readonly<Record<string, unknown>>[]} */
  const toolRegistrations = [];
  /** @type {Readonly<Record<string, unknown>>[]} */
  const hookSubscriptions = [];
  let inFlight = 0;
  /** @type {{ trapClass: 'protocol' | 'backend', reason: string } | null} */
  let requestFailure = null;
  /** @type {{ disposed: boolean, exitObserved: boolean, retainedResources: number, released: string[] } | null} */
  let disposal = null;
  /** @type {Promise<{ disposed: boolean, exitObserved: boolean, retainedResources: number, released: string[] }> | null} */
  let disposalPromise = null;
  /** @type {KernelRunResult | null} */
  let explicitDisposeResult = null;
  /** @type {KernelRunResult | null} */
  let runResult = null;
  /** @type {KernelBackendRunResult | null} */
  let backendRunResult = null;
  /** @type {KernelBackendReady | null} */
  let ready = null;
  /** @type {string[]} */
  let committedBeforeTrap = [];

  /**
   * @param {string} event
   * @param {Partial<Omit<import('./evidence.mjs').KernelTraceInput, 'sequence' | 'event' | 'backend' | 'instanceId' | 'pluginId' | 'instanceEpoch'>>} [fields]
   * @returns {Readonly<import('./evidence.mjs').KernelTraceInput>}
   */
  function emit(event, fields = {}) {
    const record = createKernelTrace({
      sequence: traceSequence + 1,
      event,
      backend: /** @type {'quickjs' | 'wasmtime'} */ (backend.name),
      instanceId,
      pluginId: identity.pluginId,
      instanceEpoch: identity.instanceEpoch,
      ...fields,
    });
    traceSequence += 1;
    traces.push(record);
    if (onTrace !== undefined) {
      onTrace(record);
    }
    return record;
  }

  /**
   * @param {string} reason
   * @returns {Promise<{ disposed: boolean, exitObserved: boolean, retainedResources: number, released: string[] }>}
   */
  function disposeInternal(reason) {
    if (disposalPromise !== null) {
      return disposalPromise;
    }
    disposalPromise = disposeInternalOnce(reason);
    return disposalPromise;
  }

  /**
   * @param {string} reason
   * @returns {Promise<{ disposed: boolean, exitObserved: boolean, retainedResources: number, released: string[] }>}
   */
  async function disposeInternalOnce(reason) {
    if (disposal !== null) {
      return disposal;
    }
    const priorState = state;
    if (priorState !== 'trapped' && priorState !== 'quarantined') {
      state = 'disposed';
    }
    const current = arena.snapshot();
    committedBeforeTrap = current
      .filter((entry) => entry.kind === 'tool')
      .map((entry) => entry.key);
    let exitObserved = false;
    try {
      const observed = await backend.dispose(reason);
      exitObserved = isRecord(observed) && observed.exitObserved === true;
    } catch {
      // An exception during backend disposal is not observed exit. Cleanup still runs.
    }
    let sweep;
    try {
      sweep = arena.sweepEpoch(identity.pluginId, identity.instanceEpoch);
    } catch {
      // A sweep failure is a fail-closed host defect. The backend was already asked to
      // terminate; evidence below marks the run failed rather than treating cleanup as
      // a pass.
      sweep = { released: [], retained: ['sweep-failed'], failures: [] };
    }
    emit('guest_dispose', { code: 'E_TRAP_DESTROYED', stage: 'policy' });
    emit('backend_exit', { trapClass: requestFailure?.trapClass ?? null });
    state = 'disposed';
    disposal = {
      disposed: true,
      exitObserved,
      retainedResources: sweep.retained.length,
      released: [...sweep.released],
    };
    return disposal;
  }

  let quarantined = false;

  /**
   * Record one ui quota-drop as a breaker failure. After the configured strike threshold
   * the breaker trips; the supervisor emits `guest_quarantine_enter` and marks the instance
   * quarantined so subsequent requests are denied `E_GUEST_QUARANTINED` (ADR 0006 §6).
   * The drop itself still returns its `E_RATE_LIMITED` response; the instance is disposed
   * on session end / explicit disposal with zero retained resources.
   *
   * @returns {boolean} true when this drop tripped the breaker
   */
  function recordUiDropStrike() {
    try {
      const result = breaker.recordFailure({ code: 'E_RATE_LIMITED', stage: 'ui' });
      if (result.transition !== null && result.transition.event === 'trip') {
        quarantined = true;
        emit('guest_quarantine_enter', {
          code: 'E_GUEST_QUARANTINED',
          stage: 'policy',
        });
        return true;
      }
    } catch {
      // Failure accounting never blocks the drop itself.
    }
    return false;
  }

  /**
   * @param {string} trapClass
   */
  function circuitFailureForTrap(trapClass) {
    try {
      const result = breaker.recordFailure({
        code: trapClass === 'protocol' ? 'E_GUEST_QUARANTINED' : 'E_TRAP_DESTROYED',
        stage: 'kernel',
      });
      if (result.transition !== null && result.transition.event === 'trip') {
        emit('guest_quarantine_enter', {
          code: 'E_GUEST_QUARANTINED',
          stage: 'policy',
        });
      }
    } catch {
      // Failure accounting never blocks termination; the trap itself remains terminal.
    }
  }

  /**
   * Validate the backend handshake against the exact configured identity and runtime.
   *
   * @param {unknown} value
   */
  function assertReady(value) {
    if (!isRecord(value)) {
      throw kernelFail('kernel backend ready', 'must be a plain object', value);
    }
    const expected = {
      backend: backend.name,
      backendVersion: backend.version,
      runtimeDigest: backend.runtimeDigest,
      instanceId,
      pluginId: identity.pluginId,
      instanceEpoch: identity.instanceEpoch,
      artifactDigest,
    };
    for (const [key, expectedValue] of Object.entries(expected)) {
      if (value[key] !== expectedValue) {
        throw kernelFail(
          `kernel backend ready.${key}`,
          `must equal ${String(expectedValue)}`,
          value[key],
        );
      }
    }
  }

  async function start() {
    if (state !== 'idle') {
      throw kernelFail('kernel supervisor start', 'must be called from idle exactly once', state);
    }
    emit('kernel_admit');
    state = 'starting';
    let started;
    try {
      started = await withDeadline(
        backend.start({
          instanceId,
          pluginId: identity.pluginId,
          instanceEpoch: identity.instanceEpoch,
          artifactBytes: options.artifactBytes,
          artifactDigest,
          limits,
          onRequest: handleGuestRequest,
        }),
        limits.initTimeoutMs,
      );
      assertReady(started);
      if (disposalPromise !== null || state !== 'starting') {
        await disposeInternal('init_failed');
        throw kernelFail('kernel start', 'must not complete after disposal', state);
      }
    } catch (error) {
      await disposeInternal('init_failed');
      if (error instanceof DeadlineExceeded) {
        throw kernelFail(
          'kernel start',
          `must complete within ${limits.initTimeoutMs} ms`,
          'deadline exceeded',
        );
      }
      throw error;
    }
    ready = /** @type {KernelBackendReady} */ (started);
    state = 'ready';
    emit('guest_instantiate');
    return ready;
  }

  /**
   * Journal one UI evaluation outcome as a policy decision carrying the approved-slot
   * scope. The guard's UI decision shape (`{decision, decisionId, reason?}`) has no
   * policy scope, so the durable journal entry reuses the guard's identifier and attaches
   * `ui.slots <slot>`; the journal remains the authority for the decision id and the
   * audit trail, and `apply` is still called only after this append succeeds.
   *
   * @param {'committed' | 'dropped'} outcome
   * @param {string} slot
   * @param {string} decisionId
   * @returns {import('../policy/decision.mjs').PolicyDecisionRecord}
   */
  function journalUiOutcome(outcome, slot, decisionId) {
    return journal.append(
      validatePolicyDecision({
        decision: outcome === 'committed' ? 'granted' : 'denied',
        decisionId,
        scope: `ui.slots ${slot}`,
      }),
    );
  }

  /**
   * ADR 0006 decision 4: handle a guest `ui.commit_frame` request. The shared frame
   * validator (invoked by the guard) rejects control characters, escapes (OSC/DCS/cursor/
   * clipboard), bidi, and invisible formatting with E_SCHEMA_INVALID at stage `ui` before
   * any commit or render — never normalized, stripped, or repaired. Quota drops are
   * E_RATE_LIMITED and unapproved slots E_CAP_DENIED. Decisions are journaled before any
   * effect; a commit invokes the host-owned render callback with the frozen validated frame.
   *
   * @param {unknown} params
   * @returns {string}
   */
  function handleUiCommitFrame(params) {
    const field = 'ui.commit_frame params';
    const frame = readSdkPayloadObject(params, field);
    if (uiGuard === null) {
      const denial = journal.append(createPolicyDecisionRecord('denied', 'ui.commit_frame'));
      emit('capability_denied', {
        decisionId: denial.decisionId,
        code: 'E_CAP_DENIED',
        stage: 'policy',
      });
      return encodeKernelResponse({
        decision: 'denied',
        code: 'E_CAP_DENIED',
        decisionId: denial.decisionId,
        scope: 'ui.commit_frame',
      });
    }
    let evaluation;
    try {
      evaluation = uiGuard.evaluateCommit(frame, { nowMs: Math.floor(performance.now()) });
    } catch (error) {
      if (!(error instanceof SchemaError) || error.stage !== 'ui') {
        throw error;
      }
      // Invalid frame (escapes/control chars/bidi/invisible/unknown kind/style/closed-set
      // violation) is rejected at the declarative boundary with E_SCHEMA_INVALID stage ui.
      // The guest-claimed slot is unvalidated at this point, so it reaches the trace only
      // when it is a member of the frozen closed slot set; anything else traces as null
      // rather than risking a trace-record validation failure inside this rejection path.
      const denial = journal.append(createPolicyDecisionRecord('denied', 'ui.commit_frame'));
      emit('ui_frame_reject', {
        decisionId: denial.decisionId,
        slot: typeof frame.slot === 'string' && UI_SLOT_SET.has(frame.slot) ? frame.slot : null,
        code: 'E_SCHEMA_INVALID',
        stage: 'ui',
      });
      return encodeKernelResponse({
        decision: 'denied',
        code: 'E_SCHEMA_INVALID',
        decisionId: denial.decisionId,
        scope: 'ui.commit_frame',
      });
    }
    if (evaluation.denial !== null) {
      const denial = journal.append(
        createPolicyDecisionRecord('denied', `ui.slots ${String(evaluation.denial.actual)}`),
      );
      emit('ui_frame_reject', {
        decisionId: denial.decisionId,
        code: 'E_CAP_DENIED',
        stage: 'policy',
      });
      return encodeKernelResponse({
        decision: 'denied',
        code: 'E_CAP_DENIED',
        decisionId: denial.decisionId,
        scope: `ui.slots ${String(evaluation.denial.actual)}`,
      });
    }
    const slot =
      evaluation.frame !== null && typeof evaluation.frame.slot === 'string'
        ? evaluation.frame.slot
        : typeof frame.slot === 'string'
          ? frame.slot
          : 'unknown';
    const uiDecision =
      /** @type {{ decision: 'committed' | 'dropped', decisionId: string, reason?: string }} */ (
        evaluation.decision
      );
    const recorded = journalUiOutcome(uiDecision.decision, slot, uiDecision.decisionId);
    if (evaluation.frame !== null && uiDecision.decision === 'committed') {
      evaluation.apply();
      emit('ui_frame_commit', {
        decisionId: recorded.decisionId,
        slot,
      });
      if (onUiCommitRender !== null) {
        try {
          onUiCommitRender(evaluation.frame);
        } catch {
          // A host render failure must not rewrite the already-journaled commit decision;
          // the frame was validated and committed. Surface without a partial render.
        }
      }
      return encodeKernelResponse({ decision: 'committed', decisionId: recorded.decisionId });
    }
    // Journal-then-apply (see ui-frame-guard): the drop decision was journaled
    // above, so the pending quota-state transition runs now and drop accounting
    // tracks every journaled outcome.
    evaluation.apply();
    emit('ui_frame_drop', {
      decisionId: recorded.decisionId,
      slot,
      reasonClass: evaluation.trace?.reasonClass ?? null,
      code: 'E_RATE_LIMITED',
      stage: 'ui',
    });
    recordUiDropStrike();
    return encodeKernelResponse({
      decision: 'dropped',
      decisionId: recorded.decisionId,
      reason: uiDecision.reason ?? 'ui_quota',
    });
  }

  /**
   * @param {string} text
   * @returns {Promise<string>}
   */
  async function handleGuestRequest(text) {
    // The liveness check runs first: a quarantined flag never keeps a disposed,
    // trapped, or never-started instance answering guest requests.
    if (state !== 'ready' && state !== 'running') {
      throw kernelFail('kernel guest request', 'instance is not live', state);
    }
    if (quarantined) {
      const denial = journal.append(createPolicyDecisionRecord('denied', 'ui.quarantine'));
      emit('capability_denied', {
        decisionId: denial.decisionId,
        code: 'E_GUEST_QUARANTINED',
        stage: 'policy',
      });
      return encodeKernelResponse({
        decision: 'denied',
        code: 'E_GUEST_QUARANTINED',
        decisionId: denial.decisionId,
        scope: 'ui.quarantine',
      });
    }
    if (requestFailure !== null) {
      return encodeKernelError('E_SCHEMA_INVALID');
    }
    if (inFlight >= limits.maxInflightHostCalls) {
      return encodeKernelError('E_BACKPRESSURE');
    }
    inFlight += 1;
    try {
      let request;
      try {
        request = decodeKernelRequest(text);
      } catch (error) {
        requestFailure = {
          trapClass: 'protocol',
          reason: error instanceof Error ? error.name : 'malformed request',
        };
        return encodeKernelError('E_SCHEMA_INVALID');
      }

      if (request.method === 'capability.request') {
        const decision = evaluatePolicyScope(request.params, approvedScopes, identity);
        const recorded = journal.append(decision);
        emit(recorded.decision === 'granted' ? 'capability_granted' : 'capability_denied', {
          decisionId: recorded.decisionId,
          code: recorded.decision === 'denied' ? 'E_CAP_DENIED' : null,
          stage: 'policy',
        });
        return encodeKernelResponse(
          recorded.decision === 'granted'
            ? recorded
            : {
                decision: 'denied',
                code: 'E_CAP_DENIED',
                decisionId: recorded.decisionId,
                scope: recorded.scope,
              },
        );
      }

      if (request.method === 'event.subscribe') {
        return handleEventSubscribe(request.params);
      }
      if (request.method === 'ui.commit_frame') {
        return handleUiCommitFrame(request.params);
      }

      const params = request.params;
      const registrations = params.registrations;
      if (!Array.isArray(registrations)) {
        throw sdkFail(
          'tool register params.registrations',
          'must be an array of registration entries',
          registrations,
        );
      }

      const batch = evaluateRegistrationBatchAllowed(registrations, registryEntries(), {
        pluginId: identity.pluginId,
        instanceEpoch: identity.instanceEpoch,
        allowedNames: allowedToolNames,
      });

      const recorded = journal.append(batch.decision);
      if (batch.denial !== null) {
        emit('capability_denied', {
          decisionId: recorded.decisionId,
          code: batch.denial.code,
          stage: 'policy',
        });
        return encodeKernelResponse({
          decision: 'denied',
          code: batch.denial.code,
          decisionId: recorded.decisionId,
          scope: recorded.scope,
        });
      }

      // Decision journal append completed before every registration effect.
      for (const registration of batch.registrations ?? []) {
        arena.register({
          kind: 'tool',
          key: registration.name,
          pluginId: registration.pluginId,
          instanceEpoch: registration.instanceEpoch,
        });
        toolRegistrations.push(
          /** @type {Readonly<Record<string, unknown>>} */ (
            deepFreeze({
              name: registration.name,
              description: registration.description,
              parameters: registration.parameters,
              pluginId: registration.pluginId,
              instanceEpoch: registration.instanceEpoch,
            })
          ),
        );
      }
      emit('capability_granted', {
        decisionId: recorded.decisionId,
        stage: 'policy',
      });
      return encodeKernelResponse(recorded);
    } catch (error) {
      const guestStructuralFailure = error instanceof SchemaError && error.stage === 'sdk';
      requestFailure ??= {
        trapClass: guestStructuralFailure ? 'protocol' : 'backend',
        reason: error instanceof Error ? error.name : 'request failure',
      };
      return encodeKernelError('E_SCHEMA_INVALID');
    } finally {
      inFlight -= 1;
    }
  }

  /**
   * Admit one `event.subscribe` request (ADR 0006). The hook must be inside the closed
   * bridgeable vocabulary, and the guest-claimed identity must match the mounted
   * admission identity and fall inside the manifest-approved `hooks.subscribe` scope.
   * `install`/`unload` and any unapproved hook are durable `E_CAP_DENIED` denials,
   * never validation errors. A granted subscription is journaled before it is registered
   * in the epoch-scoped disposer arena, so a swept epoch can never retain it.
   *
   * @param {unknown} params
   * @returns {string}
   */
  function handleEventSubscribe(params) {
    const field = 'event.subscribe params';
    const record = readSdkPayloadObject(params, field);
    for (const key of Object.keys(record)) {
      if (!EVENT_SUBSCRIBE_PARAM_KEYS.has(key)) {
        throw sdkFail(`${field}.${key}`, 'is not a permitted field', key);
      }
    }
    for (const key of EVENT_SUBSCRIBE_PARAM_KEYS) {
      if (!Object.prototype.hasOwnProperty.call(record, key)) {
        throw sdkFail(`${field}.${key}`, 'is required', undefined);
      }
    }
    const hook = record.hook;
    if (typeof hook !== 'string' || hook.length < 1 || hook.length > 128 || /[\r\n]/.test(hook)) {
      throw sdkFail(`${field}.hook`, 'must be a single-line hook name of 1-128 characters', hook);
    }

    // ADR 0006: install/unload and any non-bridgeable hook are denied fail-closed. The
    // manifest enum stays frozen; this is a host policy denial, not a schema change.
    if (!BRIDGEABLE_HOOKS.has(hook)) {
      const denial = journal.append(createPolicyDecisionRecord('denied', `hooks ${hook}`));
      emit('capability_denied', {
        decisionId: denial.decisionId,
        code: 'E_CAP_DENIED',
        stage: 'policy',
      });
      return encodeKernelResponse({
        decision: 'denied',
        code: 'E_CAP_DENIED',
        decisionId: denial.decisionId,
        scope: `hooks ${hook}`,
      });
    }

    // The frozen scope decision also binds the guest-claimed identity to the mounted
    // admission identity: a well-formed but mismatched identity is a durable denial,
    // while a malformed identity is a guest structural failure at the SDK stage.
    const decision = evaluatePolicyScope(
      {
        capability: 'hooks',
        target: hook,
        pluginId: record.pluginId,
        instanceEpoch: record.instanceEpoch,
      },
      approvedScopes,
      identity,
    );
    const recorded = journal.append(decision);
    if (recorded.decision !== 'granted') {
      emit('capability_denied', {
        decisionId: recorded.decisionId,
        code: 'E_CAP_DENIED',
        stage: 'policy',
      });
      return encodeKernelResponse({
        decision: 'denied',
        code: 'E_CAP_DENIED',
        decisionId: recorded.decisionId,
        scope: recorded.scope,
      });
    }

    // Journal append completed before the subscription effect.
    arena.register({
      kind: 'hook',
      key: hook,
      pluginId: identity.pluginId,
      instanceEpoch: identity.instanceEpoch,
    });
    hookSubscriptions.push(
      /** @type {Readonly<Record<string, unknown>>} */ (
        deepFreeze({
          hook,
          pluginId: identity.pluginId,
          instanceEpoch: identity.instanceEpoch,
        })
      ),
    );
    emit('capability_granted', {
      decisionId: recorded.decisionId,
      stage: 'policy',
    });
    return encodeKernelResponse(recorded);
  }

  function registryEntries() {
    return arena
      .snapshot()
      .filter((entry) => entry.kind === 'tool')
      .map((entry) => ({
        name: entry.key,
        pluginId: entry.pluginId,
        instanceEpoch: entry.instanceEpoch,
      }));
  }

  async function run() {
    if (state !== 'ready') {
      throw kernelFail('kernel supervisor run', 'must be called once from ready', state);
    }
    if (ready === null) {
      throw kernelFail('kernel supervisor run', 'requires a completed start handshake', 'no ready');
    }
    state = 'running';
    const runPromise = backend.run();
    let timedOut = false;
    try {
      backendRunResult = await withDeadline(runPromise, limits.callTimeoutMs);
    } catch (error) {
      if (error instanceof DeadlineExceeded) {
        timedOut = true;
      } else {
        backendRunResult = { outcome: 'trap', trapClass: 'backend' };
      }
    }

    /** @type {string | null} */
    let trapClass = null;
    if (requestFailure !== null) {
      trapClass = requestFailure.trapClass;
    } else if (timedOut) {
      trapClass = 'deadline';
    } else if (
      backendRunResult === null ||
      !isRecord(backendRunResult) ||
      (backendRunResult.outcome !== 'complete' && backendRunResult.outcome !== 'trap')
    ) {
      trapClass = 'backend';
    } else if (backendRunResult.outcome === 'trap') {
      const reported = backendRunResult.trapClass;
      trapClass =
        typeof reported === 'string' && TRAP_CLASS_SET.has(reported) ? reported : 'backend';
    }

    // Disposal initiated while `run` was in flight owns the terminal state. The backend
    // outcome observed here is an artifact of that disposal, so it must not flip a
    // disposed instance to trapped or raise a spurious live/quarantine transition; the
    // reported trapClass (if any) is kept in the returned result for transparency.
    const disposalInitiated = disposalPromise !== null;
    if (trapClass !== null) {
      if (!disposalInitiated) {
        state = 'trapped';
        emit('guest_trap', {
          trapClass,
          code: trapClass === 'protocol' ? 'E_SCHEMA_INVALID' : 'E_TRAP_DESTROYED',
          stage: trapClass === 'protocol' ? 'kernel' : 'policy',
        });
        circuitFailureForTrap(trapClass);
      }
    }

    if (trapClass === null && keepAliveOnComplete && !disposalInitiated) {
      state = 'live';
      const current = arena.snapshot();
      const registrations = current
        .filter((entry) => entry.kind === 'tool')
        .map((entry) => entry.key);
      return /** @type {KernelRunResult} */ (
        deepFreeze({
          backend: backend.name,
          backendVersion: backend.version,
          runtimeDigest: backend.runtimeDigest,
          instanceId,
          pluginId: identity.pluginId,
          instanceEpoch: identity.instanceEpoch,
          artifactDigest,
          outcome: 'complete',
          trapClass: null,
          live: true,
          disposed: false,
          exitObserved: false,
          retainedResources: registrations.length,
          committedBeforeTrap: [],
          finalRegistrations: registrations,
          capabilityDecisionIds: journal.snapshot().map((entry) => entry.decisionId),
          traces: Object.freeze([...traces]),
        })
      );
    }

    const cleanup = await disposeInternal(trapClass === null ? 'complete' : trapClass);
    if (timedOut) {
      // A backend that failed to stop within the deadline is not trusted to settle its
      // own run promise. Attach an observer so a late rejection cannot go unhandled;
      // the supervisor never waits for the trapped work to cooperate.
      runPromise.catch(() => undefined);
    }
    const final = arena.snapshot();
    const decisionIds = journal.snapshot().map((entry) => entry.decisionId);
    runResult = /** @type {KernelRunResult} */ (
      deepFreeze({
        backend: backend.name,
        backendVersion: backend.version,
        runtimeDigest: backend.runtimeDigest,
        instanceId,
        pluginId: identity.pluginId,
        instanceEpoch: identity.instanceEpoch,
        artifactDigest,
        outcome: trapClass === null ? 'complete' : 'trap',
        trapClass,
        live: false,
        disposed: cleanup.disposed,
        exitObserved: cleanup.exitObserved,
        retainedResources: cleanup.retainedResources,
        committedBeforeTrap,
        finalRegistrations: final
          .filter((entry) => entry.kind === 'tool')
          .map((entry) => entry.key),
        capabilityDecisionIds: decisionIds,
        traces: Object.freeze([...traces]),
      })
    );
    return runResult;
  }

  /**
   * @param {string} trapClass
   */
  async function trapAndDispose(trapClass) {
    if (state === 'trapped' || state === 'quarantined' || state === 'disposed') {
      return;
    }
    state = 'trapped';
    emit('guest_trap', {
      trapClass,
      code: trapClass === 'protocol' ? 'E_SCHEMA_INVALID' : 'E_TRAP_DESTROYED',
      stage: trapClass === 'protocol' ? 'kernel' : 'policy',
    });
    circuitFailureForTrap(trapClass);
    await disposeInternal(trapClass);
  }

  /**
   * Invoke one registered guest tool while the persistent session is live. The host
   * journals a decision for the exact registered tool before the guest call effect; a
   * terminal guest outcome traps and disposes the instance and can never be resumed.
   *
   * @param {string} method
   * @param {unknown} params
   * @returns {Promise<KernelHostCall>}
   */
  async function invoke(method, params) {
    if (typeof method !== 'string' || !HOST_CALL_METHOD_SET.has(method)) {
      return Object.freeze({ ok: false, code: 'E_SCHEMA_INVALID', decisionId: null });
    }
    if (state !== 'live') {
      return Object.freeze({ ok: false, code: 'E_TRAP_DESTROYED', decisionId: null });
    }
    // A tripped breaker quarantines the live instance: host-to-guest calls are denied
    // with a journaled decision, exactly like the guest-request quarantine boundary.
    if (quarantined) {
      const denial = journal.append(createPolicyDecisionRecord('denied', 'ui.quarantine'));
      emit('capability_denied', {
        decisionId: denial.decisionId,
        code: 'E_GUEST_QUARANTINED',
        stage: 'policy',
      });
      return Object.freeze({
        ok: false,
        code: 'E_GUEST_QUARANTINED',
        decisionId: denial.decisionId,
      });
    }
    if (inFlight >= limits.maxInflightHostCalls) {
      return Object.freeze({ ok: false, code: 'E_BACKPRESSURE', decisionId: null });
    }
    if (!isPlainObject(params)) {
      return Object.freeze({ ok: false, code: 'E_SCHEMA_INVALID', decisionId: null });
    }
    let request;
    try {
      const record = readSdkPayloadObject(params, 'kernel host call params');
      for (const key of Object.keys(record)) {
        if (!HOST_CALL_PARAM_KEYS.has(key)) {
          throw kernelFail(`kernel host call params.${key}`, 'is not a permitted field', key);
        }
      }
      for (const key of HOST_CALL_REQUIRED_KEYS) {
        if (!Object.prototype.hasOwnProperty.call(record, key)) {
          throw kernelFail(`kernel host call params.${key}`, 'is required', undefined);
        }
      }
      const name = record.name;
      if (typeof name !== 'string' || !TOOL_NAME_PATTERN.test(name)) {
        throw kernelFail('kernel host call params.name', 'must be a lowercase tool name', name);
      }
      request = Object.freeze({
        name,
        arguments: record.arguments === undefined ? Object.freeze({}) : record.arguments,
      });
    } catch {
      return Object.freeze({ ok: false, code: 'E_SCHEMA_INVALID', decisionId: null });
    }

    const registered = toolRegistrations.some(
      (entry) =>
        entry.name === request.name &&
        entry.pluginId === identity.pluginId &&
        entry.instanceEpoch === identity.instanceEpoch,
    );
    if (!registered) {
      const denial = journal.append(
        createPolicyDecisionRecord('denied', `tool.call ${request.name}`),
      );
      emit('capability_denied', {
        decisionId: denial.decisionId,
        code: 'E_CAP_DENIED',
        stage: 'policy',
      });
      return Object.freeze({
        ok: false,
        code: 'E_CAP_DENIED',
        decisionId: denial.decisionId,
      });
    }

    const decision = journal.append(
      createPolicyDecisionRecord('granted', `tool.call ${request.name}`),
    );
    emit('capability_granted', {
      decisionId: decision.decisionId,
      stage: 'policy',
    });

    inFlight += 1;
    try {
      if (typeof backend.invoke !== 'function') {
        await trapAndDispose('backend');
        return Object.freeze({
          ok: false,
          code: 'E_TRAP_DESTROYED',
          decisionId: decision.decisionId,
        });
      }
      const encoded = encodeHostCall(method, request);
      const outcome = await withDeadline(backend.invoke(method, encoded), limits.callTimeoutMs);
      if (!isRecord(outcome) || typeof outcome.ok !== 'boolean') {
        await trapAndDispose('protocol');
        return Object.freeze({
          ok: false,
          code: 'E_SCHEMA_INVALID',
          decisionId: decision.decisionId,
        });
      }
      if (!outcome.ok) {
        const code = typeof outcome.code === 'string' ? outcome.code : 'E_TRAP_DESTROYED';
        if (code === 'E_TRAP_DESTROYED') {
          const trapClass =
            typeof outcome.trapClass === 'string' && TRAP_CLASS_SET.has(outcome.trapClass)
              ? outcome.trapClass
              : 'backend';
          await trapAndDispose(trapClass);
        }
        return Object.freeze({ ok: false, code, decisionId: decision.decisionId });
      }
      if (typeof outcome.result !== 'string') {
        await trapAndDispose('protocol');
        return Object.freeze({
          ok: false,
          code: 'E_SCHEMA_INVALID',
          decisionId: decision.decisionId,
        });
      }
      let decoded;
      try {
        decoded = decodeHostCallResponse(outcome.result, method);
      } catch {
        await trapAndDispose('protocol');
        return Object.freeze({
          ok: false,
          code: 'E_SCHEMA_INVALID',
          decisionId: decision.decisionId,
        });
      }
      if (!decoded.ok) {
        if (decoded.code === 'E_TRAP_DESTROYED' || decoded.code === 'E_GUEST_QUARANTINED') {
          await trapAndDispose('backend');
        }
        return Object.freeze({
          ok: false,
          code: decoded.code,
          message: decoded.message,
          decisionId: decision.decisionId,
        });
      }
      return Object.freeze({
        ok: true,
        result: decoded.result,
        decisionId: decision.decisionId,
      });
    } catch (error) {
      if (error instanceof DeadlineExceeded) {
        await trapAndDispose('deadline');
      } else {
        await trapAndDispose('backend');
      }
      return Object.freeze({
        ok: false,
        code: 'E_TRAP_DESTROYED',
        decisionId: decision.decisionId,
      });
    } finally {
      inFlight -= 1;
    }
  }

  /**
   * Deliver one bridgeable event to the subscribed guest (ADR 0006). The host stamps
   * the sender identity from the mounted admission state, clones and freezes the event
   * payload so a guest can never reach the caller's object, and journals the delivery
   * before the guest effect. If the guest returns an explicit mutation intent, the host
   * ignores it — the event never mutates host state or tool arguments — and journals a
   * durable denial. A guest without a live epoch-scoped subscription is denied.
   *
   * @param {string} hook
   * @param {unknown} data
   * @returns {Promise<KernelEventPublish>}
   */
  async function publishEvent(hook, data) {
    if (typeof hook !== 'string' || !BRIDGEABLE_HOOKS.has(hook)) {
      return Object.freeze({ ok: false, code: 'E_SCHEMA_INVALID', decisionId: null });
    }
    if (state !== 'live') {
      return Object.freeze({ ok: false, code: 'E_TRAP_DESTROYED', decisionId: null });
    }
    // A tripped breaker quarantines the live instance: event delivery to the guest is
    // denied with a journaled decision, exactly like the guest-request boundary.
    if (quarantined) {
      const denial = journal.append(createPolicyDecisionRecord('denied', 'ui.quarantine'));
      emit('capability_denied', {
        decisionId: denial.decisionId,
        code: 'E_GUEST_QUARANTINED',
        stage: 'policy',
      });
      return Object.freeze({
        ok: false,
        code: 'E_GUEST_QUARANTINED',
        decisionId: denial.decisionId,
      });
    }
    if (inFlight >= limits.maxInflightHostCalls) {
      return Object.freeze({ ok: false, code: 'E_BACKPRESSURE', decisionId: null });
    }
    const subscribed = hookSubscriptions.some(
      (entry) =>
        entry.hook === hook &&
        entry.pluginId === identity.pluginId &&
        entry.instanceEpoch === identity.instanceEpoch,
    );
    if (!subscribed) {
      const denial = journal.append(createPolicyDecisionRecord('denied', `hooks ${hook}`));
      emit('capability_denied', {
        decisionId: denial.decisionId,
        code: 'E_CAP_DENIED',
        stage: 'policy',
      });
      return Object.freeze({ ok: false, code: 'E_CAP_DENIED', decisionId: denial.decisionId });
    }

    // Host-owned sender identity; the guest can never supply or forge it. The payload
    // is cloned and frozen here so the guest receives data, never the caller's object.
    const sender = Object.freeze({
      pluginId: identity.pluginId,
      instanceEpoch: identity.instanceEpoch,
    });
    /** @type {Record<string, unknown>} */
    let frozenData;
    try {
      frozenData = readSdkPayloadObject(data, 'kernel event data');
    } catch {
      return Object.freeze({ ok: false, code: 'E_SCHEMA_INVALID', decisionId: null });
    }
    const decision = journal.append(createPolicyDecisionRecord('granted', `hooks.deliver ${hook}`));
    emit('capability_granted', { decisionId: decision.decisionId, stage: 'policy' });

    inFlight += 1;
    try {
      if (typeof backend.invoke !== 'function') {
        await trapAndDispose('backend');
        return Object.freeze({
          ok: false,
          code: 'E_TRAP_DESTROYED',
          decisionId: decision.decisionId,
        });
      }
      const encoded = encodeHostCall('event.publish', { hook, sender, data: frozenData });
      const outcome = await withDeadline(
        backend.invoke('event.publish', encoded),
        limits.callTimeoutMs,
      );
      if (!isRecord(outcome) || typeof outcome.ok !== 'boolean') {
        await trapAndDispose('protocol');
        return Object.freeze({
          ok: false,
          code: 'E_SCHEMA_INVALID',
          decisionId: decision.decisionId,
        });
      }
      if (!outcome.ok) {
        const code = typeof outcome.code === 'string' ? outcome.code : 'E_TRAP_DESTROYED';
        if (code === 'E_TRAP_DESTROYED') {
          const trapClass =
            typeof outcome.trapClass === 'string' && TRAP_CLASS_SET.has(outcome.trapClass)
              ? outcome.trapClass
              : 'backend';
          await trapAndDispose(trapClass);
        }
        return Object.freeze({ ok: false, code, decisionId: decision.decisionId });
      }
      if (typeof outcome.result !== 'string') {
        await trapAndDispose('protocol');
        return Object.freeze({
          ok: false,
          code: 'E_SCHEMA_INVALID',
          decisionId: decision.decisionId,
        });
      }
      /** @type {{ ok: boolean, result?: unknown, code?: string, message?: string }} */
      let decoded;
      try {
        decoded = decodeHostCallResponse(outcome.result, 'event.publish');
      } catch {
        await trapAndDispose('protocol');
        return Object.freeze({
          ok: false,
          code: 'E_SCHEMA_INVALID',
          decisionId: decision.decisionId,
        });
      }
      if (!decoded.ok) {
        if (decoded.code === 'E_TRAP_DESTROYED' || decoded.code === 'E_GUEST_QUARANTINED') {
          await trapAndDispose('backend');
        }
        return Object.freeze({
          ok: false,
          code: decoded.code,
          message: decoded.message,
          decisionId: decision.decisionId,
        });
      }
      // An explicit mutation intent in the guest response is ignored, never applied,
      // and journaled as a durable denial (ADR 0006 decision 2, MI-HOOK-001).
      if (hasMutationIntent(decoded.result)) {
        const mutationDenial = journal.append(
          createPolicyDecisionRecord('denied', `hooks.mutate ${hook}`),
        );
        emit('capability_denied', {
          decisionId: mutationDenial.decisionId,
          code: 'E_CAP_DENIED',
          stage: 'policy',
        });
        return Object.freeze({
          ok: true,
          result: decoded.result,
          decisionId: decision.decisionId,
          mutationDenialDecisionId: mutationDenial.decisionId,
        });
      }
      return Object.freeze({
        ok: true,
        result: decoded.result,
        decisionId: decision.decisionId,
        mutationDenialDecisionId: null,
      });
    } catch (error) {
      if (error instanceof DeadlineExceeded) {
        await trapAndDispose('deadline');
      } else {
        await trapAndDispose('backend');
      }
      return Object.freeze({
        ok: false,
        code: 'E_TRAP_DESTROYED',
        decisionId: decision.decisionId,
      });
    } finally {
      inFlight -= 1;
    }
  }

  async function dispose() {
    if (runResult !== null) {
      return runResult;
    }
    if (explicitDisposeResult !== null) {
      return explicitDisposeResult;
    }
    const wasLive = state === 'live';
    const cleanup = await disposeInternal('explicit_dispose');
    if (runResult !== null) {
      return runResult;
    }
    if (explicitDisposeResult !== null) {
      return explicitDisposeResult;
    }
    const decisionIds = journal.snapshot().map((entry) => entry.decisionId);
    explicitDisposeResult = /** @type {KernelRunResult} */ (
      deepFreeze({
        backend: backend.name,
        backendVersion: backend.version,
        runtimeDigest: backend.runtimeDigest,
        instanceId,
        pluginId: identity.pluginId,
        instanceEpoch: identity.instanceEpoch,
        artifactDigest,
        outcome: wasLive ? 'complete' : 'trap',
        trapClass: wasLive ? null : 'backend',
        live: false,
        disposed: cleanup.disposed,
        exitObserved: cleanup.exitObserved,
        retainedResources: cleanup.retainedResources,
        committedBeforeTrap,
        finalRegistrations: arena
          .snapshot()
          .filter((entry) => entry.kind === 'tool')
          .map((entry) => entry.key),
        capabilityDecisionIds: decisionIds,
        traces: Object.freeze([...traces]),
      })
    );
    return explicitDisposeResult;
  }

  return Object.freeze({
    start,
    run,
    invoke,
    publishEvent,
    dispose,
    snapshot: () =>
      /** @type {KernelSupervisorSnapshot} */ (
        deepFreeze({
          state,
          instanceId,
          pluginId: identity.pluginId,
          instanceEpoch: identity.instanceEpoch,
          backend: backend.name,
          backendVersion: backend.version,
          runtimeDigest: backend.runtimeDigest,
          artifactDigest,
          decisions: journal.snapshot(),
          resources: arena.snapshot(),
          toolRegistrations: Object.freeze([...toolRegistrations]),
          hookSubscriptions: Object.freeze([...hookSubscriptions]),
          breaker: breaker.snapshot(),
          traces: Object.freeze([...traces]),
        })
      ),
  });
}
