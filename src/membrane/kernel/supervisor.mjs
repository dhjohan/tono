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

import { Buffer } from 'node:buffer';
import { createHash, randomUUID } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { TextDecoder } from 'node:util';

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
import { createEgressFirewall } from '../policy/egress-firewall.mjs';
import {
  createPhantomSecretProxy,
  containsReflectedSecret,
} from '../policy/phantom-secret-proxy.mjs';
import { evaluateRegistrationBatchAllowed } from '../policy/tool-namespace.mjs';
import { createUiFrameGuard } from '../policy/ui-frame-guard.mjs';
import { SECRET_HEADER_NAME_PATTERN } from '../secret-reference.mjs';
import { isPlainObject, readSdkPayloadObject, utf8ByteLength } from '../sdk/json-payload.mjs';
import { validateFetchRequest, validateFetchResponse } from '../sdk/fetch-proxy.mjs';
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
  MAX_KERNEL_PAYLOAD_BYTES,
  MAX_KERNEL_FETCH_BODY_BYTES,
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
 * @typedef {Object} NetTransportRequest the one pinned send of a mediated `net.fetch`
 * @property {string} pinnedAddress already-authorized IP literal to connect to
 * @property {number} port approved port
 * @property {string} host approved DNS host (Host header / SNI identity)
 * @property {string} method mediated method (`GET`, `HEAD`, or `POST`)
 * @property {string} path absolute path with query, single line, no spaces
 * @property {Record<string, string>} headers wire headers including resolved secrets
 * @property {string | null} body request body or null (absent for `GET`/`HEAD`)
 * @property {AbortSignal} [signal] total-deadline cancellation
 * @typedef {Object} NetTransportResponse the one pinned response the host returns
 * @property {number} statusCode response status 100..599
 * @property {Record<string, string>} headers response headers with string values
 * @property {Uint8Array} body raw response-body bytes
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

/** ADR 0008 decision 1: the mediated method allowlist. Other methods durably deny. */
const NET_FETCH_MEDIATED_METHODS = new Set(['GET', 'HEAD', 'POST']);
/** ADR 0008 decision 3: at most one re-authorized redirect hop per guest request. */
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
const NET_FETCH_SCOPE = 'net.fetch';
const MAX_FETCH_PATH_LENGTH = 2048;
const MAX_REDIRECT_LOCATION_LENGTH = 2048;
/** Injected secret values and response header values share one single-line bound (tier2 parity). */
const MAX_SECRET_LENGTH = 4096;
const MAX_RESPONSE_HEADER_VALUE_BYTES = 4096;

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
 * @property {(host: string) => Promise<string[]>} [netResolver] host-injected DNS
 *   resolver for the ADR 0008 mediation chain; every candidate must be a safe
 *   well-formed address or the whole target denies. Absent resolver: every
 *   `net.fetch` is denied with a journaled `E_CAP_DENIED` — never sent.
 * @property {(secretRef: string) => string} [resolveSecret] host-injected secret
 *   resolver; resolved material is scoped to the one send, never reaches the
 *   guest, the journal, or any trace record. Absent for a plan that injects
 *   headers: the send denies with a journaled `E_CAP_DENIED`.
 * @property {(request: NetTransportRequest) => Promise<NetTransportResponse>} [netTransport]
 *   host-injected single pinned sender; connects only to the already-authorized
 *   address, never re-resolves. Absent transport: every `net.fetch` is denied
 *   with a journaled `E_CAP_DENIED` — never sent.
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

  // ADR 0008 decision 3: the guest-initiated net.fetch mediation chain. The
  // supervisor performs no network IO itself — the host injects the resolver,
  // the secret resolver, and the pinned transport. The chain exists only when
  // the manifest and lock approve the `net` capability group (an absent or
  // empty `net.egress` derives no scope, so no key exists); without the group
  // every net.fetch fails closed with a journaled E_CAP_DENIED before any
  // envelope work. `deriveApprovedScopes` above already rejected
  // `allowPrivateIps: true` at stage policy, so the firewall is built with the
  // false-only default and no grant path exists.
  const netEgress = Array.isArray(approvedScopes['net.egress']) ? approvedScopes['net.egress'] : [];
  const netFirewall =
    netEgress.length > 0
      ? createEgressFirewall({
          pluginId: identity.pluginId,
          instanceEpoch: identity.instanceEpoch,
          egress: /** @type {string[]} */ (netEgress),
        })
      : null;
  const secretsCapabilities = isRecord(options.manifestCapabilities.secrets)
    ? options.manifestCapabilities.secrets
    : null;
  const proxyHeaderRules = Array.isArray(secretsCapabilities?.proxyHeaders)
    ? secretsCapabilities.proxyHeaders
    : [];
  // Constructed only when the net group is approved: a manifest without the
  // capability gains no new failure modes, and a malformed secrets group fails
  // closed at supervisor construction rather than first use.
  const secretProxy =
    netFirewall !== null
      ? createPhantomSecretProxy({
          pluginId: identity.pluginId,
          instanceEpoch: identity.instanceEpoch,
          proxyHeaders: /** @type {Array<{ host: string, header: string, secretRef: string }>} */ (
            proxyHeaderRules
          ),
        })
      : null;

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
   * Emit the journaled-before-effect trace for one firewall or proxy decision.
   * Mirrors the `capability.request` emission: granted decisions trace without a
   * code; denied decisions carry the frozen `E_CAP_DENIED` stage `policy`.
   *
   * @param {import('../policy/decision.mjs').PolicyDecisionRecord} decision
   */
  function emitStageDecision(decision) {
    emit(decision.decision === 'granted' ? 'capability_granted' : 'capability_denied', {
      decisionId: decision.decisionId,
      code: decision.decision === 'denied' ? 'E_CAP_DENIED' : null,
      stage: 'policy',
    });
  }

  /**
   * Journal a bounded durable denial for a `net.fetch` outcome that is not an
   * authorized decision: method outside the mediated allowlist, a missing
   * manifest grant, absent host wiring, a transport that throws or returns a
   * misshapen response, an oversized or non-UTF-8 body, a header record outside
   * the frozen grammar, an invalid redirect target, or a reflection of an
   * injected secret. The guest sees only the frozen bounded shape — never raw
   * remote content, resolver errors, or secret material; the journal and trace
   * carry only the denial record.
   *
   * @param {string} scope bounded scope string, at most 512 single-line characters
   * @returns {{ code: 'E_CAP_DENIED', decisionId: string, scope: string }}
   */
  function denyNetFetch(scope) {
    const denial = journal.append(createPolicyDecisionRecord('denied', scope));
    emit('capability_denied', {
      decisionId: denial.decisionId,
      code: 'E_CAP_DENIED',
      stage: 'policy',
    });
    return { code: 'E_CAP_DENIED', decisionId: denial.decisionId, scope };
  }

  /**
   * Read one transport response's header record into the frozen SDK grammar:
   * lowercased names of 1-64 header-name characters, string values of 1-4096
   * UTF-8 bytes without line breaks. Any violation fails the whole response —
   * never a partial header set, never a silent drop of one header.
   *
   * @param {unknown} value
   * @returns {Record<string, string> | null}
   */
  function readResponseHeaders(value) {
    if (!isPlainObject(value)) {
      return null;
    }
    /** @type {Record<string, string>} */
    const headers = {};
    for (const [rawName, rawValue] of Object.entries(value)) {
      const name = rawName.toLowerCase();
      if (name.length < 1 || name.length > 64 || !SECRET_HEADER_NAME_PATTERN.test(name)) {
        return null;
      }
      if (
        typeof rawValue !== 'string' ||
        rawValue.length < 1 ||
        rawValue.includes('\r') ||
        rawValue.includes('\n') ||
        utf8ByteLength(rawValue) > MAX_RESPONSE_HEADER_VALUE_BYTES
      ) {
        return null;
      }
      Object.defineProperty(headers, name, {
        value: rawValue,
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
    return headers;
  }

  /**
   * Resolve one redirect (`Location`) into the parameters of the single
   * re-authorized hop (ADR 0008 decision 3). Accepts absolute or relative
   * `https:` targets; rejects non-https, credential-embedded, or over-long
   * targets without any effect. `301`/`302`/`303` rewrite to `GET` and drop the
   * body; `307`/`308` preserve method and body. Host authorization is never
   * inherited from the redirector: the hop is a fresh target requiring its own
   * target and resolution authorization.
   *
   * @param {string} location sanitized `location` header value
   * @param {string} baseUrl the redirector's URL, used to resolve relative targets
   * @param {number} status the redirector's status
   * @param {{ method: string, headers?: Record<string, string>, body: string | null }} input
   * @returns {{ url: string, method: string, headers?: Record<string, string>, body: string | null } | null}
   */
  function readRedirectHop(location, baseUrl, status, input) {
    if (
      typeof location !== 'string' ||
      location.length === 0 ||
      location.length > MAX_REDIRECT_LOCATION_LENGTH
    ) {
      return null;
    }
    /** @type {URL} */
    let url;
    try {
      url = new URL(location, baseUrl);
    } catch {
      return null;
    }
    if (url.protocol !== 'https:') {
      return null;
    }
    if (url.username !== '' || url.password !== '') {
      return null;
    }
    const port = url.port === '' ? 443 : Number(url.port);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      return null;
    }
    const path = `${url.pathname}${url.search}`;
    if (
      !path.startsWith('/') ||
      path.length > MAX_FETCH_PATH_LENGTH ||
      /[\r\n]/.test(path) ||
      path.includes(' ')
    ) {
      return null;
    }
    const rewriteToGet = status === 301 || status === 302 || status === 303;
    /** @type {{ url: string, method: string, headers?: Record<string, string>, body: string | null }} */
    const hop = {
      url: url.toString(),
      method: rewriteToGet ? 'GET' : input.method,
      body: rewriteToGet ? null : input.body,
    };
    if (input.headers !== undefined) {
      hop.headers = input.headers;
    }
    return hop;
  }

  /**
   * Mediate one https request through the egress firewall, resolution
   * authorization, phantom secret planning, and one pinned send (ADR 0008
   * decision 3). Every decision — granted or denied — is journaled before its
   * effect (`INV-HOST-003`); a decision outcome is returned as a bounded denial,
   * never thrown. Unexpected host-collaborator faults (a resolver or transport
   * that throws a non-SDK error) propagate to the caller's outer fail-closed
   * catch, which ends the guest's request with the bounded
   * `E_SCHEMA_INVALID` and marks the instance request-failed. Foreign content
   * (raw resolver errors, response bytes, header values, secret material) never
   * enters a denial, a trace, or the journal.
   *
   * @param {{ url: string, method: string, headers?: Record<string, string>, body: string | null, signal: AbortSignal, allowRedirect: boolean }} input
   * @returns {Promise<{ denial: { code: 'E_CAP_DENIED', decisionId: string, scope: string } } | { effect: { status: number, headers: Record<string, string>, body: string, decisionId: string } }>}
   */
  async function mediateFetch(input) {
    const firewall = netFirewall;
    const proxy = secretProxy;
    if (firewall === null || proxy === null) {
      // Defense in depth behind the handleNetFetch gate: an absent capability
      // never reaches the mediation chain.
      return { denial: denyNetFetch(NET_FETCH_SCOPE) };
    }
    if (input.signal.aborted) {
      throw new DeadlineExceeded();
    }
    const parsed = new URL(input.url);
    const host = parsed.hostname;
    const port = parsed.port === '' ? 443 : Number(parsed.port);
    const target = `${host}:${port}`;
    const path = `${parsed.pathname}${parsed.search}`;

    // 1. Target authorization. IP literals are denied before any resolver call;
    // the exact host:port must equal an approved net.egress entry. The decision
    // is journaled before the resolution effect.
    /** @type {import('../policy/egress-firewall.mjs').EgressEvaluation} */
    let targetEvaluation;
    try {
      targetEvaluation = firewall.authorizeTarget(target);
    } catch (error) {
      if (error instanceof SchemaError) {
        // A structurally malformed target is a bounded denial, never a
        // guest-reachable exception: the host URL grammar or the egress grammar
        // rejected the host (e.g. a hostile redirect target).
        return { denial: denyNetFetch(NET_FETCH_SCOPE) };
      }
      throw error;
    }
    const targetDecision = journal.append(targetEvaluation.decision);
    emitStageDecision(targetDecision);
    if (targetEvaluation.denial !== null) {
      return {
        denial: {
          code: 'E_CAP_DENIED',
          decisionId: targetDecision.decisionId,
          scope: targetDecision.scope,
        },
      };
    }
    if (targetEvaluation.permit === null) {
      // A grant without a permit must never connect; fail closed.
      return { denial: denyNetFetch(NET_FETCH_SCOPE) };
    }
    const permit = targetEvaluation.permit;

    // 2. One host-side resolution, authorized as a whole. A rebinding answer or
    // any unsafe candidate denies the whole target here, before any socket.
    const netResolver = typeof options.netResolver === 'function' ? options.netResolver : null;
    if (netResolver === null) {
      // Absent host wiring fails closed: the guest sees the bounded denial,
      // never a send and never a host-internal detail.
      return { denial: denyNetFetch(NET_FETCH_SCOPE) };
    }
    /** @type {unknown} */
    let resolvedAddresses;
    try {
      resolvedAddresses = await netResolver(host);
    } catch {
      // Resolution failure is a network condition, not guest misbehavior; the
      // guest sees only the bounded denial and nothing about the resolver.
      return { denial: denyNetFetch(NET_FETCH_SCOPE) };
    }
    if (input.signal.aborted) {
      throw new DeadlineExceeded();
    }
    /** @type {import('../policy/egress-firewall.mjs').EgressEvaluation} */
    let resolvedEvaluation;
    try {
      resolvedEvaluation = firewall.authorizeResolved(permit, resolvedAddresses);
    } catch (error) {
      if (error instanceof SchemaError) {
        // Structurally unusable resolution data (not an array of address
        // literals): fail closed with a journaled denial. The permit was
        // consumed before evaluation inside the firewall, so no retry exists.
        return { denial: denyNetFetch(NET_FETCH_SCOPE) };
      }
      throw error;
    }
    const resolvedDecision = journal.append(resolvedEvaluation.decision);
    emitStageDecision(resolvedDecision);
    if (resolvedEvaluation.denial !== null) {
      return {
        denial: {
          code: 'E_CAP_DENIED',
          decisionId: resolvedDecision.decisionId,
          scope: resolvedDecision.scope,
        },
      };
    }
    const pinnedAddress = Array.isArray(resolvedAddresses) ? resolvedAddresses[0] : undefined;
    if (typeof pinnedAddress !== 'string') {
      // Defense in depth behind the firewall's empty-resolution denial.
      return { denial: denyNetFetch(NET_FETCH_SCOPE) };
    }

    // 3. Phantom secret planning. Reserved, protected, and placeholder-carrying
    // guest headers deny here — journaled before any resolver callback runs.
    /** @type {import('../policy/phantom-secret-proxy.mjs').SecretProxyEvaluation} */
    let proxyEvaluation;
    try {
      proxyEvaluation = proxy.evaluateEgressHeaders(host, input.headers ?? {});
    } catch (error) {
      if (error instanceof SchemaError) {
        return { denial: denyNetFetch(`secrets.proxyHeaders ${host}`) };
      }
      throw error;
    }
    const proxyDecision = journal.append(proxyEvaluation.decision);
    emitStageDecision(proxyDecision);
    if (proxyEvaluation.denial !== null) {
      return {
        denial: {
          code: 'E_CAP_DENIED',
          decisionId: proxyDecision.decisionId,
          scope: proxyDecision.scope,
        },
      };
    }
    const plan = proxyEvaluation.plan;
    if (plan === null) {
      // A grant without a plan must never send; fail closed.
      return { denial: denyNetFetch(`secrets.proxyHeaders ${host}`) };
    }
    /** @type {Record<string, string>} */
    const wireHeaders = { ...plan.guestHeaders };
    /** @type {string[]} */
    const resolvedSecrets = [];
    if (plan.secretHeaders.length > 0) {
      const resolveSecret =
        typeof options.resolveSecret === 'function' ? options.resolveSecret : null;
      if (resolveSecret === null) {
        return { denial: denyNetFetch(`secrets.proxyHeaders ${host}`) };
      }
      for (const entry of plan.secretHeaders) {
        /** @type {unknown} */
        let value;
        try {
          value = resolveSecret(entry.secretRef);
        } catch {
          // Resolver failures carry host internals the guest must never see.
          return { denial: denyNetFetch(`secrets.proxyHeaders ${host}`) };
        }
        if (
          typeof value !== 'string' ||
          value.length === 0 ||
          value.length > MAX_SECRET_LENGTH ||
          /[\r\n]/.test(value)
        ) {
          return { denial: denyNetFetch(`secrets.proxyHeaders ${host}`) };
        }
        resolvedSecrets.push(value);
        wireHeaders[entry.header] = value;
      }
    }

    // 4. One pinned send through the host-injected transport (ADR 0008 decision
    // 3). The transport connects only to the already-authorized address; it
    // never re-resolves and never sees the resolver, the journal, or the
    // decision records.
    const netTransport = typeof options.netTransport === 'function' ? options.netTransport : null;
    if (netTransport === null) {
      return { denial: denyNetFetch(NET_FETCH_SCOPE) };
    }
    /** @type {unknown} */
    let transportResponse;
    try {
      transportResponse = await netTransport({
        pinnedAddress,
        port,
        host,
        method: input.method,
        path,
        headers: wireHeaders,
        body: input.body,
        signal: input.signal,
      });
    } catch {
      // A transport failure is never guest-visible content and never more than
      // the bounded code; journal it and fail closed.
      return { denial: denyNetFetch(NET_FETCH_SCOPE) };
    }
    if (input.signal.aborted) {
      throw new DeadlineExceeded();
    }

    // 5. Response validation before any byte crosses back to the guest: shape,
    // the shared body budget, UTF-8 (fatal decode), the header grammar, and
    // the reflected-secret check — in that order.
    if (
      !isRecord(transportResponse) ||
      typeof transportResponse.statusCode !== 'number' ||
      !Number.isInteger(transportResponse.statusCode) ||
      transportResponse.statusCode < 100 ||
      transportResponse.statusCode > 599 ||
      !(transportResponse.body instanceof Uint8Array)
    ) {
      return { denial: denyNetFetch(NET_FETCH_SCOPE) };
    }
    const responseBytes = transportResponse.body;
    if (responseBytes.length > MAX_KERNEL_FETCH_BODY_BYTES) {
      return { denial: denyNetFetch(NET_FETCH_SCOPE) };
    }
    const responseHeaders = readResponseHeaders(transportResponse.headers ?? {});
    if (responseHeaders === null) {
      return { denial: denyNetFetch(NET_FETCH_SCOPE) };
    }
    /** @type {string} */
    let bodyText;
    try {
      bodyText = new TextDecoder('utf-8', { fatal: true }).decode(responseBytes);
    } catch {
      // Fatal decode failure: binary bodies are a future gate; fail closed.
      return { denial: denyNetFetch(NET_FETCH_SCOPE) };
    }
    if (
      resolvedSecrets.length > 0 &&
      containsReflectedSecret(responseHeaders, responseBytes, resolvedSecrets)
    ) {
      return { denial: denyNetFetch(`secrets.proxyHeaders ${host}`) };
    }

    /** @type {{ status: number, headers: Record<string, string>, body: string, decisionId: string }} */
    const effect = {
      status: transportResponse.statusCode,
      headers: responseHeaders,
      body: bodyText,
      decisionId: targetDecision.decisionId,
    };

    // ADR 0008 decision 3: at most one re-authorized redirect hop per guest
    // request; a second redirect response is returned to the guest as-is. The
    // hop is a fresh target: it never inherits this authorization.
    if (input.allowRedirect && REDIRECT_STATUSES.has(effect.status)) {
      const location = responseHeaders['location'];
      if (location !== undefined) {
        const hop = readRedirectHop(location, input.url, effect.status, input);
        if (hop === null) {
          return { denial: denyNetFetch(NET_FETCH_SCOPE) };
        }
        return mediateFetch({ ...hop, signal: input.signal, allowRedirect: false });
      }
    }
    return { effect };
  }

  /**
   * Admit one `net.fetch` request (ADR 0008). The manifest must approve the
   * `net` capability group; the params are exactly the SDK-validated fetch
   * request; the mediated method allowlist is `GET`, `HEAD`, `POST`. Everything
   * else fails closed with a journaled durable `E_CAP_DENIED` at stage `policy`
   * before any resolution or connection — never a protocol trap, never a send.
   * The hop-by-hop mediation chain lives in `mediateFetch`; this function owns
   * the gate, the deadline, and the single bounded frame returned to the guest.
   *
   * @param {unknown} params
   * @returns {Promise<string>}
   */
  async function handleNetFetch(params) {
    if (netFirewall === null || secretProxy === null) {
      return encodeKernelResponse({
        decision: 'denied',
        ...denyNetFetch(NET_FETCH_SCOPE),
      });
    }
    // Malformed guest payloads are SDK-stage validation failures: they throw
    // into the outer fail-closed catch (protocol trap), never a denial.
    const request = validateFetchRequest(params);
    if (!NET_FETCH_MEDIATED_METHODS.has(request.method)) {
      return encodeKernelResponse({
        decision: 'denied',
        ...denyNetFetch(NET_FETCH_SCOPE),
      });
    }
    const body = request.body ?? null;
    if (body !== null && (request.method === 'GET' || request.method === 'HEAD')) {
      return encodeKernelResponse({
        decision: 'denied',
        ...denyNetFetch(NET_FETCH_SCOPE),
      });
    }
    // The URL was validated by the SDK validator (https, no credentials, DNS
    // grammar, canonical port); parsing cannot fail here.
    const parsed = new URL(request.url);
    const path = `${parsed.pathname}${parsed.search}`;
    if (path.length > MAX_FETCH_PATH_LENGTH) {
      return encodeKernelResponse({
        decision: 'denied',
        ...denyNetFetch(NET_FETCH_SCOPE),
      });
    }
    const controller = new globalThis.AbortController();
    /** @type {ReturnType<typeof setTimeout> | undefined} */
    let deadline;
    const deadlineExpired = new Promise((_resolve, reject) => {
      deadline = setTimeout(() => {
        // Abort first so transport listeners see the deadline, then reject.
        controller.abort();
        reject(new DeadlineExceeded());
      }, request.timeoutMs);
    });
    try {
      const result = await Promise.race([
        mediateFetch({
          url: request.url,
          method: request.method,
          ...(request.headers !== undefined ? { headers: request.headers } : {}),
          body,
          signal: controller.signal,
          allowRedirect: true,
        }),
        deadlineExpired,
      ]);
      if ('denial' in result) {
        return encodeKernelResponse({
          decision: 'denied',
          code: result.denial.code,
          decisionId: result.denial.decisionId,
          scope: result.denial.scope,
        });
      }
      let validated;
      try {
        validated = validateFetchResponse(result.effect);
      } catch (error) {
        if (error instanceof SchemaError) {
          // The effect already satisfied every bound; a validator rejection
          // here means the contract drifted. Fail closed, never clamp.
          return encodeKernelResponse({
            decision: 'denied',
            ...denyNetFetch(NET_FETCH_SCOPE),
          });
        }
        throw error;
      }
      if (Buffer.byteLength(JSON.stringify(validated), 'utf8') > MAX_KERNEL_PAYLOAD_BYTES) {
        // An effect that cannot fit the frozen envelope is rejected whole,
        // never truncated (ADR 0008 decision 2).
        return encodeKernelResponse({
          decision: 'denied',
          ...denyNetFetch(NET_FETCH_SCOPE),
        });
      }
      return encodeKernelResponse(validated);
    } finally {
      if (deadline !== undefined) {
        clearTimeout(deadline);
      }
    }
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
      if (request.method === 'net.fetch') {
        // Awaited so the outer fail-closed catch sees SDK validation failures
        // (protocol trap) and unexpected host faults (backend trap): the
        // guest always receives a bounded response, never a raw rejection.
        return await handleNetFetch(request.params);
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
    // A tripped breaker quarantines the live instance: event delivery into the
    // quarantined guest is denied with a journaled decision (ADR 0006: quarantine
    // denies every subsequent guest request; host event delivery stops with it).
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
