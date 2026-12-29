/**
 * Trusted pi host adapter.
 *
 * The adapter runs inside the pi process as a public extension. It revalidates the
 * wrapper-owned policy pack and adapter digest, boots one persistent kernel session,
 * registers only approved guest tools through `pi.registerTool`, mediates every
 * invocation through the shared supervisor, and disposes the guest on session shutdown.
 *
 * The guest never receives a pi object, extension context, event-bus reference, tool
 * handler, renderer, socket, secret, or timer. This module is host code; it makes no
 * capability-enforcement claim beyond the decisions recorded by the kernel supervisor.
 */

import { isAbsolute } from 'node:path';

import { verifyAdapterBundle } from '../../bootstrap/adapter-bundle.mjs';
import { createTraceWriter } from '../../bootstrap/trace.mjs';
import { appendHostEvidenceRecord, readHostEvidenceFile } from './host-evidence.mjs';
import { createQuickJSBackend } from '../kernel/quickjs/backend.mjs';
import { createKernelSupervisor } from '../kernel/supervisor.mjs';
import { createWasmtimeBackend } from '../kernel/wasmtime/backend.mjs';
import { createPolicyDecisionRecord } from '../policy/decision.mjs';
import { policyFail } from '../schema-error.mjs';
import { quarantineAdmissionDenialForPath } from '../tier2/quarantine-gate.mjs';
import {
  loadPolicyPack,
  readVerifiedPolicyEntryBytes,
  verifyAdapterDigest,
} from './policy-pack.mjs';
import { sanitizeToolResult } from './tool-result.mjs';

export const HOST_ADAPTER_IDENTITY = 'membrane-pi-host-adapter';
const SOURCE_PATH = '<membrane-host-adapter>';

const ENV_KEYS = new Set([
  'TONO_HOST',
  'TONO_LAUNCH_MODE',
  'TONO_RUN_ID',
  'TONO_TRACE_FILE',
  'TONO_POLICY_MANIFEST',
  'TONO_POLICY_LOCK',
  'TONO_GUEST_ARTIFACT',
  'TONO_POLICY_DIGEST',
  'TONO_QUARANTINE_FILE',
  'TONO_ADAPTER_DIGEST',
  'TONO_ADAPTER_BUNDLE_ROOT',
  'TONO_ADAPTER_BUNDLE_MANIFEST',
  'TONO_ADAPTER_BUNDLE_DIGEST',
  'TONO_KERNEL_BACKEND',
  'TONO_KERNEL_DAEMON',
  'TONO_HOST_EVIDENCE_FILE',
]);
const REQUIRED_ENV_KEYS = Object.freeze([
  'TONO_HOST',
  'TONO_LAUNCH_MODE',
  'TONO_RUN_ID',
  'TONO_TRACE_FILE',
  'TONO_POLICY_MANIFEST',
  'TONO_POLICY_LOCK',
  'TONO_GUEST_ARTIFACT',
  'TONO_POLICY_DIGEST',
  'TONO_QUARANTINE_FILE',
  'TONO_ADAPTER_DIGEST',
  'TONO_KERNEL_BACKEND',
]);
const RUN_ID_PATTERN = /^v1:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const SHA256_PATTERN = /^[0-9a-f]{64}$/;
const KERNEL_BACKENDS = new Set(['quickjs', 'wasmtime']);

/**
 * @typedef {Object} AdapterEnvironment
 * @property {'pi'} host
 * @property {'managed'} launchMode
 * @property {string} runId
 * @property {string} traceFile
 * @property {string} manifestPath
 * @property {string} lockPath
 * @property {string} entryPath
 * @property {string} policyDigest
 * @property {string} quarantineFile
 * @property {string} adapterDigest
 * @property {'quickjs' | 'wasmtime'} kernelBackend
 * @property {string | null} kernelDaemon
 * @property {string | null} hostEvidenceFile
 * @typedef {Object} AdapterConfig
 * @property {AdapterEnvironment} environment
 * @property {import('./policy-pack.mjs').PolicyPack} policy
 * @property {Uint8Array} entryBytes
 * @property {string} adapterDigest
 * @property {import('../kernel/supervisor.mjs').KernelBackend} backend
 */

/**
 * @param {unknown} value
 * @returns {value is Record<string, unknown>}
 */
function isPlainRecord(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * Read the manifest-approved hook subscription list from the validated capabilities.
 * ADR 0006: the adapter bridges a pi event only when the manifest approves that hook,
 * so a launch without hook approval never registers an event bridge. The value is read
 * defensively: a malformed group yields an empty list, never a widening.
 *
 * @param {Record<string, unknown>} capabilities
 * @returns {string[]}
 */
function readApprovedHookSubscriptions(capabilities) {
  const hooks = capabilities.hooks;
  if (!isPlainRecord(hooks)) {
    return [];
  }
  const subscribe = hooks.subscribe;
  if (!Array.isArray(subscribe)) {
    return [];
  }
  return subscribe.filter((entry) => typeof entry === 'string');
}

/**
 * @param {Record<string, string | undefined>} env
 * @param {string} key
 * @returns {string}
 */
function readEnvString(env, key) {
  const value = env[key];
  if (typeof value !== 'string' || value.length === 0) {
    throw policyFail(`adapter env.${key}`, 'must be a non-empty wrapper-owned value', value);
  }
  return value;
}

/**
 * @param {string} value
 * @param {string} field
 * @returns {string}
 */
function readAbsolutePath(value, field) {
  if (!isAbsolute(value)) {
    throw policyFail(field, 'must be an absolute wrapper-owned path', value);
  }
  return value;
}

/**
 * Validate the closed wrapper-owned adapter environment. Unknown `TONO_*` values and
 * caller-supplied identity overrides fail closed.
 *
 * @param {Record<string, string | undefined>} env
 * @returns {AdapterEnvironment}
 */
export function readAdapterEnvironment(env) {
  if (!isPlainRecord(env)) {
    throw policyFail('adapter env', 'must be a plain environment record', 'type mismatch');
  }
  for (const key of Object.keys(env)) {
    if (key.startsWith('TONO_') && !ENV_KEYS.has(key)) {
      throw policyFail(`adapter env.${key}`, 'is not a permitted wrapper-owned value', key);
    }
  }
  for (const key of REQUIRED_ENV_KEYS) {
    if (!Object.prototype.hasOwnProperty.call(env, key)) {
      throw policyFail(`adapter env.${key}`, 'is required', undefined);
    }
  }
  const host = readEnvString(env, 'TONO_HOST');
  if (host !== 'pi') {
    throw policyFail('adapter env.TONO_HOST', 'must equal pi', host);
  }
  const launchMode = readEnvString(env, 'TONO_LAUNCH_MODE');
  if (launchMode !== 'managed') {
    throw policyFail('adapter env.TONO_LAUNCH_MODE', 'must equal managed', launchMode);
  }
  const runId = readEnvString(env, 'TONO_RUN_ID');
  if (!RUN_ID_PATTERN.test(runId)) {
    throw policyFail('adapter env.TONO_RUN_ID', 'must be a wrapper-owned run identifier', runId);
  }
  const policyDigest = readEnvString(env, 'TONO_POLICY_DIGEST');
  if (!SHA256_PATTERN.test(policyDigest)) {
    throw policyFail(
      'adapter env.TONO_POLICY_DIGEST',
      'must be a lowercase SHA-256 digest',
      policyDigest,
    );
  }
  const adapterDigest = readEnvString(env, 'TONO_ADAPTER_DIGEST');
  if (!SHA256_PATTERN.test(adapterDigest)) {
    throw policyFail(
      'adapter env.TONO_ADAPTER_DIGEST',
      'must be a lowercase SHA-256 digest',
      adapterDigest,
    );
  }
  const quarantineFile = readAbsolutePath(
    readEnvString(env, 'TONO_QUARANTINE_FILE'),
    'adapter env.TONO_QUARANTINE_FILE',
  );
  const kernelBackend = readEnvString(env, 'TONO_KERNEL_BACKEND');
  if (!KERNEL_BACKENDS.has(kernelBackend)) {
    throw policyFail(
      'adapter env.TONO_KERNEL_BACKEND',
      'must be quickjs or wasmtime',
      kernelBackend,
    );
  }
  const kernelDaemon = env.TONO_KERNEL_DAEMON;
  if (kernelBackend === 'wasmtime') {
    if (typeof kernelDaemon !== 'string' || kernelDaemon.length === 0) {
      throw policyFail(
        'adapter env.TONO_KERNEL_DAEMON',
        'must be present for the wasmtime backend',
        kernelDaemon,
      );
    }
    readAbsolutePath(kernelDaemon, 'adapter env.TONO_KERNEL_DAEMON');
  } else if (kernelDaemon !== undefined) {
    throw policyFail(
      'adapter env.TONO_KERNEL_DAEMON',
      'must be absent for the quickjs backend',
      kernelDaemon,
    );
  }
  const hostEvidenceFile = env.TONO_HOST_EVIDENCE_FILE;
  if (hostEvidenceFile !== undefined) {
    if (hostEvidenceFile.length === 0) {
      throw policyFail(
        'adapter env.TONO_HOST_EVIDENCE_FILE',
        'must be a non-empty absolute path when set',
        hostEvidenceFile,
      );
    }
    readAbsolutePath(hostEvidenceFile, 'adapter env.TONO_HOST_EVIDENCE_FILE');
  }
  return Object.freeze({
    host: /** @type {'pi'} */ ('pi'),
    launchMode: /** @type {'managed'} */ ('managed'),
    runId,
    traceFile: readAbsolutePath(
      readEnvString(env, 'TONO_TRACE_FILE'),
      'adapter env.TONO_TRACE_FILE',
    ),
    manifestPath: readAbsolutePath(
      readEnvString(env, 'TONO_POLICY_MANIFEST'),
      'adapter env.TONO_POLICY_MANIFEST',
    ),
    lockPath: readAbsolutePath(
      readEnvString(env, 'TONO_POLICY_LOCK'),
      'adapter env.TONO_POLICY_LOCK',
    ),
    entryPath: readAbsolutePath(
      readEnvString(env, 'TONO_GUEST_ARTIFACT'),
      'adapter env.TONO_GUEST_ARTIFACT',
    ),
    policyDigest,
    quarantineFile,
    adapterDigest,
    kernelBackend: /** @type {'quickjs' | 'wasmtime'} */ (kernelBackend),
    kernelDaemon: kernelDaemon ?? null,
    hostEvidenceFile: hostEvidenceFile ?? null,
  });
}

/**
 * Validate the adapter's own module bytes and load the wrapper-owned policy pack. This
 * runs before any pi tool is registered or any guest is started.
 *
 * @param {{
 *   env: Record<string, string | undefined>,
 *   adapterBytes: Uint8Array,
 *   entryPath?: string,
 *   backendFactory?: (environment: AdapterEnvironment) => import('../kernel/supervisor.mjs').KernelBackend,
 * }} input
 * @returns {AdapterConfig}
 */
export function loadAdapterConfig(input) {
  const environment = readAdapterEnvironment(input.env);
  verifyAdapterDigest({
    adapterBytes: input.adapterBytes,
    expectedAdapterDigest: environment.adapterDigest,
  });
  const bundleValues = [
    input.env.TONO_ADAPTER_BUNDLE_ROOT,
    input.env.TONO_ADAPTER_BUNDLE_MANIFEST,
    input.env.TONO_ADAPTER_BUNDLE_DIGEST,
  ];
  const bundlePresent = bundleValues.filter((value) => value !== undefined).length;
  if (bundlePresent !== 0 && bundlePresent !== bundleValues.length) {
    throw policyFail(
      'adapter env bundle fields',
      'must be either all present or all absent',
      String(bundlePresent),
    );
  }
  if (bundlePresent === bundleValues.length) {
    if (input.entryPath === undefined) {
      throw policyFail(
        'adapter entrypoint path',
        'must be supplied when an adapter bundle is configured',
        'missing',
      );
    }
    verifyAdapterBundle({
      root: readAbsolutePath(
        /** @type {string} */ (input.env.TONO_ADAPTER_BUNDLE_ROOT),
        'adapter env.TONO_ADAPTER_BUNDLE_ROOT',
      ),
      manifestPath: readAbsolutePath(
        /** @type {string} */ (input.env.TONO_ADAPTER_BUNDLE_MANIFEST),
        'adapter env.TONO_ADAPTER_BUNDLE_MANIFEST',
      ),
      entryPath: readAbsolutePath(input.entryPath, 'adapter entrypoint path'),
      expectedBundleDigest: /** @type {string} */ (input.env.TONO_ADAPTER_BUNDLE_DIGEST),
    });
  }
  const policy = loadPolicyPack({
    manifestPath: environment.manifestPath,
    lockPath: environment.lockPath,
    entryPath: environment.entryPath,
    expectedPolicyDigest: environment.policyDigest,
  });
  // The admission path already read and verified the entry bytes; reusing them
  // avoids a second, unchecked read of the same path (TOCTOU).
  const entryBytes = readVerifiedPolicyEntryBytes(policy);
  // Re-check the durable quarantine store after pack admission and before any
  // kernel backend, supervisor, or pi tool is created. A malformed store throws
  // `E_SCHEMA_INVALID` at stage `lockfile`; an exact content-identity match
  // refuses with the frozen `E_GUEST_QUARANTINED` / stage `policy` denial.
  const quarantineDenial = quarantineAdmissionDenialForPath(policy, environment.quarantineFile);
  if (quarantineDenial !== null) {
    throw quarantineDenial;
  }
  const backend =
    input.backendFactory !== undefined
      ? input.backendFactory(environment)
      : environment.kernelBackend === 'quickjs'
        ? createQuickJSBackend({ persistent: true })
        : createWasmtimeBackend({
            daemonPath: /** @type {string} */ (environment.kernelDaemon),
            persistent: true,
          });
  return Object.freeze({
    environment,
    policy,
    entryBytes,
    adapterDigest: environment.adapterDigest,
    backend,
  });
}

/**
 * @param {unknown} pi
 */
function assertPiSurface(pi) {
  if (!isPlainRecord(pi)) {
    throw policyFail('pi extension API', 'must be the public pi extension object', 'type mismatch');
  }
  for (const method of ['on', 'registerTool', 'getAllTools']) {
    if (typeof pi[method] !== 'function') {
      throw policyFail(
        `pi extension API.${method}`,
        'must be exposed by the pinned public pi API',
        typeof pi[method],
      );
    }
  }
}

/**
 * @param {import('../kernel/supervisor.mjs').KernelSupervisorSnapshot} snapshot
 * @param {string[]} existingNames
 * @returns {ReadonlyArray<Readonly<Record<string, unknown>>>}
 */
function readRegistrations(snapshot, existingNames) {
  const taken = new Set(existingNames);
  const registrations = snapshot.toolRegistrations.map((entry) => {
    const name = entry.name;
    if (typeof name !== 'string') {
      throw policyFail('guest tool registration.name', 'must be a string', name);
    }
    if (taken.has(name)) {
      throw policyFail(
        'guest tool registration.name',
        'must not collide with an existing pi tool',
        name,
      );
    }
    taken.add(name);
    return entry;
  });
  return registrations;
}

const REGISTRATION_DENIAL_CODES = new Set(['E_RESERVED_TOOL', 'E_CAP_DENIED', 'E_TOOL_OWNERSHIP']);

/**
 * Map every denied supervisor `tools.register …` decision to the frozen wire code
 * recorded on its capability_denied trace. A denied registration decision without a
 * trace code is corrupted evidence and fails closed. Structural guest failures trap
 * in the supervisor and never appear here as policy denials.
 *
 * @param {import('../kernel/supervisor.mjs').KernelSupervisorSnapshot} snapshot
 * @returns {Array<{ decisionId: string, scope: string, code: string }>}
 */
function readRegistrationDenials(snapshot) {
  /** @type {Map<string, string>} */
  const codeByDecisionId = new Map();
  for (const trace of snapshot.traces) {
    if (
      trace.event === 'capability_denied' &&
      typeof trace.decisionId === 'string' &&
      typeof trace.code === 'string'
    ) {
      codeByDecisionId.set(trace.decisionId, trace.code);
    }
  }
  /** @type {Array<{ decisionId: string, scope: string, code: string }>} */
  const denials = [];
  for (const decision of snapshot.decisions) {
    if (decision.decision !== 'denied') {
      continue;
    }
    const scope = decision.scope;
    if (typeof scope !== 'string' || !scope.startsWith('tools.register')) {
      continue;
    }
    const decisionId = /** @type {string} */ (decision.decisionId);
    const code = codeByDecisionId.get(decisionId);
    if (typeof code !== 'string' || !REGISTRATION_DENIAL_CODES.has(code)) {
      throw policyFail(
        'host registration denial evidence.code',
        'must map every denied registration decision to a frozen wire code',
        code ?? null,
      );
    }
    denials.push({ decisionId, scope, code });
  }
  return denials;
}

/**
 * Activate the kernel session and register approved guest tools with pi.
 *
 * @param {{
 *   pi: any,
 *   config: AdapterConfig,
 *   trace?: ReturnType<typeof createTraceWriter>,
 * }} input
 */
export async function activatePiAdapter(input) {
  const { pi, config } = input;
  assertPiSurface(pi);
  const ownsTrace = input.trace === undefined;
  const trace =
    input.trace ??
    createTraceWriter(config.environment.traceFile, {
      runId: config.environment.runId,
      host: 'pi',
      launchMode: 'managed',
    });
  /** @type {{ filePath: string, runId: string, pluginId: string, instanceEpoch: number } | null} */
  let hostEvidence = null;
  try {
    trace.write({
      eventType: 'adapter_import',
      identity: HOST_ADAPTER_IDENTITY,
      sourcePath: SOURCE_PATH,
      artifactDigest: config.adapterDigest,
    });

    if (config.environment.hostEvidenceFile !== null) {
      // The epoch is derived from the records already in the wrapper-owned file, so a
      // host reload that re-imports this module cannot reuse an epoch. A malformed
      // existing file fails closed before any guest starts.
      const existing = readHostEvidenceFile(config.environment.hostEvidenceFile);
      hostEvidence = {
        filePath: config.environment.hostEvidenceFile,
        runId: config.environment.runId,
        pluginId: config.policy.pluginId,
        instanceEpoch: existing.nextEpoch,
      };
    }
  } catch (error) {
    // `createTraceWriter` opens the trace file immediately. If startup evidence cannot
    // be initialized, close that owned writer before rejecting so failed activations do
    // not retain a host file descriptor. No guest has started at this point.
    if (ownsTrace) {
      trace.close();
    }
    throw error;
  }
  /** @type {string[]} */
  let registeredToolNames = [];

  /** @type {import('../kernel/supervisor.mjs').KernelSupervisor | null} */
  let supervisor = null;
  let disposed = false;
  /** @type {Promise<void> | null} */
  let activationPromise = null;
  /** @type {Promise<import('../kernel/supervisor.mjs').KernelRunResult | null> | null} */
  let disposalPromise = null;

  function assertSessionActivatable() {
    if (disposed || disposalPromise !== null) {
      throw policyFail('host adapter session', 'must not start after disposal', 'disposed');
    }
  }

  async function activateSession() {
    assertSessionActivatable();
    if (activationPromise !== null) {
      return activationPromise;
    }
    activationPromise = activateSessionOnce();
    return activationPromise;
  }

  /**
   * ADR 0006 decision 4/5: render a committed, validated frame through the host-owned
   * text-safe pi sinks (statusline→setStatus, widget→setWidget(string[]),
   * notification→notify; panel is shadow-only). The frame is the guard-validated tree with
   * no escapes/control chars; the adapter flattens it to text and never forwards raw
   * content to pi beyond that text. A host-evidence `ui_frame_rendered` record (slot, sink,
   * byte length — no raw frame content) proves the adapter render path fired for a commit
   * and did not fire for a rejection.
   *
   * @param {Readonly<Record<string, unknown>>} frame
   */
  function renderUiFrame(frame) {
    const slot = typeof frame.slot === 'string' ? frame.slot : '';
    const nodes = Array.isArray(frame.nodes) ? frame.nodes : [];
    /** @type {string[]} */
    const lines = [];
    const flatten = (/** @type {unknown} */ node) => {
      if (!isPlainRecord(node)) return;
      if (node.kind === 'text' && typeof node.text === 'string') {
        lines.push(node.text);
      } else if (node.kind === 'label' && isPlainRecord(node.values)) {
        lines.push(JSON.stringify(node.values));
      } else if (node.kind === 'list' && Array.isArray(node.items)) {
        for (const item of node.items) flatten(item);
      } else if (node.kind === 'group' && Array.isArray(node.children)) {
        for (const child of node.children) flatten(child);
      } else if (node.kind === 'spacer') {
        lines.push(' '.repeat(Math.min(64, Math.max(1, Number(node.size) || 1))));
      }
    };
    for (const node of nodes) flatten(node);
    const text = lines.join('\n');
    const encoder = new globalThis.TextEncoder();
    const sink =
      slot === 'statusline'
        ? 'setStatus'
        : slot === 'widget'
          ? 'setWidget'
          : slot === 'notification'
            ? 'notify'
            : null;
    // Best-effort pi text-safe sink invocation; the host-evidence record below is the
    // authoritative render proof and never retains raw frame content.
    try {
      if (sink === 'setStatus' && typeof pi.setStatus === 'function') pi.setStatus(slot, text);
      else if (sink === 'setWidget' && typeof pi.setWidget === 'function')
        pi.setWidget(slot, [text]);
      else if (sink === 'notify' && typeof pi.notify === 'function') pi.notify(text);
    } catch {
      // A missing pi sink must not fail the committed decision; the render is recorded.
    }
    if (hostEvidence !== null) {
      appendHostEvidenceRecord(hostEvidence.filePath, {
        schema: 'membrane.host.evidence.v1',
        event: 'ui_frame_rendered',
        runId: hostEvidence.runId,
        pluginId: hostEvidence.pluginId,
        instanceEpoch: hostEvidence.instanceEpoch,
        slot,
        sink: sink ?? 'shadow-only',
        byteLength: encoder.encode(text).length,
        pid: process.pid,
        wallTimestamp: new Date().toISOString(),
      });
    }
  }

  async function activateSessionOnce() {
    assertSessionActivatable();
    const existingTools = /** @type {unknown[]} */ (pi.getAllTools());
    const existingNames = existingTools
      .map((tool) => (isPlainRecord(tool) ? tool.name : undefined))
      .filter((name) => typeof name === 'string');
    const candidate = createKernelSupervisor({
      identity: { pluginId: config.policy.pluginId, instanceEpoch: 1 },
      tier: config.policy.tier,
      manifestCapabilities: config.policy.capabilities,
      limits: /** @type {import('../kernel/supervisor.mjs').KernelLimits} */ (
        config.policy.capabilities.limits
      ),
      artifactBytes: config.entryBytes,
      artifactDigest: config.policy.entrySha256,
      backend: config.backend,
      keepAliveOnComplete: true,
      failureThreshold: 5,
      onUiCommitRender: renderUiFrame,
    });
    supervisor = candidate;
    try {
      await candidate.start();
      assertSessionActivatable();
      await candidate.run();
      assertSessionActivatable();
      const snapshot = candidate.snapshot();
      const supervisorDenials = readRegistrationDenials(snapshot);
      const existingNameSet = new Set(existingNames);
      const collisionDenials = snapshot.toolRegistrations
        .filter((entry) => typeof entry.name === 'string' && existingNameSet.has(entry.name))
        .map((entry) => {
          const decision = createPolicyDecisionRecord(
            'denied',
            `tools.register ${String(entry.name)}`,
          );
          return {
            decisionId: decision.decisionId,
            scope: decision.scope,
            code: 'E_TOOL_OWNERSHIP',
          };
        });
      /**
       * Record registration denials before any adapter tool effect. The kernel may
       * have committed approved names, but no adapter pi tool exists yet, so
       * `piToolNames` is the still-empty `registeredToolNames` list here.
       */
      const appendDenialEvidence = () => {
        if (hostEvidence === null) {
          return;
        }
        assertSessionActivatable();
        appendHostEvidenceRecord(hostEvidence.filePath, {
          schema: 'membrane.host.evidence.v1',
          event: 'host_tool_denied',
          runId: hostEvidence.runId,
          pluginId: hostEvidence.pluginId,
          instanceEpoch: hostEvidence.instanceEpoch,
          existingToolNames: existingNames,
          kernelToolNames: snapshot.toolRegistrations
            .map((entry) => entry.name)
            .filter((name) => typeof name === 'string'),
          piToolNames: registeredToolNames,
          denials: [...supervisorDenials, ...collisionDenials],
          pid: process.pid,
          wallTimestamp: new Date().toISOString(),
        });
      };
      if (collisionDenials.length > 0) {
        appendDenialEvidence();
      }
      const registrations = readRegistrations(snapshot, existingNames);
      if (supervisorDenials.length > 0) {
        appendDenialEvidence();
      }
      assertSessionActivatable();
      for (const registration of registrations) {
        assertSessionActivatable();
        const name = /** @type {string} */ (registration.name);
        const description =
          typeof registration.description === 'string' ? registration.description : name;
        const parameters = isPlainRecord(registration.parameters)
          ? registration.parameters
          : { type: 'object', properties: {} };
        pi.registerTool({
          name,
          label: name,
          description,
          parameters,
          execute: async (/** @type {string} */ _toolCallId, /** @type {unknown} */ params) => {
            const invoked = await candidate.invoke('tool.call', { name, arguments: params });
            if (!invoked.ok) {
              return {
                content: [
                  { type: 'text', text: `membrane tool call denied: ${String(invoked.code)}` },
                ],
                details: { code: invoked.code ?? 'unknown' },
                isError: true,
              };
            }
            let text;
            try {
              text = sanitizeToolResult(invoked.result);
            } catch {
              return {
                content: [
                  { type: 'text', text: 'membrane tool result rejected by the host bound' },
                ],
                details: { code: 'E_SCHEMA_INVALID' },
                isError: true,
              };
            }
            return {
              content: [{ type: 'text', text }],
              details: { decisionId: invoked.decisionId ?? null },
            };
          },
        });
        registeredToolNames.push(name);
      }
      assertSessionActivatable();
      trace.write({
        eventType: 'membrane_ready',
        identity: HOST_ADAPTER_IDENTITY,
        sourcePath: SOURCE_PATH,
        artifactDigest: config.adapterDigest,
      });
      if (hostEvidence) {
        appendHostEvidenceRecord(hostEvidence.filePath, {
          schema: 'membrane.host.evidence.v1',
          event: 'host_ready',
          runId: hostEvidence.runId,
          pluginId: hostEvidence.pluginId,
          instanceEpoch: hostEvidence.instanceEpoch,
          existingToolNames: existingNames,
          registeredToolNames,
          pid: process.pid,
          wallTimestamp: new Date().toISOString(),
        });
      }
    } catch (error) {
      await dispose();
      throw error;
    }
  }

  /**
   * @returns {Promise<import('../kernel/supervisor.mjs').KernelRunResult | null>}
   */
  function dispose() {
    if (disposalPromise !== null) {
      return disposalPromise;
    }
    disposed = true;
    disposalPromise = disposeOnce();
    return disposalPromise;
  }

  async function disposeOnce() {
    /** @type {import('../kernel/supervisor.mjs').KernelRunResult | null} */
    let result = null;
    /** @type {unknown} */
    let disposalError = null;
    if (supervisor !== null) {
      try {
        result = await supervisor.dispose();
      } catch (error) {
        disposalError = error;
      }
    }
    /** @type {unknown} */
    let evidenceError = null;
    if (hostEvidence) {
      try {
        appendHostEvidenceRecord(hostEvidence.filePath, {
          schema: 'membrane.host.evidence.v1',
          event: 'host_dispose',
          runId: hostEvidence.runId,
          pluginId: hostEvidence.pluginId,
          instanceEpoch: hostEvidence.instanceEpoch,
          registeredToolNames,
          retainedResources: result?.retainedResources ?? 0,
          finalRegistrations: result?.finalRegistrations ?? [],
          exitObserved: result?.exitObserved ?? false,
          trapClass: result?.trapClass ?? null,
          committedBeforeTrap: result?.committedBeforeTrap ?? [],
          capabilityDecisionIds: result?.capabilityDecisionIds ?? [],
          pid: process.pid,
          wallTimestamp: new Date().toISOString(),
        });
      } catch (error) {
        evidenceError = error;
      }
    }
    /** @type {unknown} */
    let traceError = null;
    try {
      trace.write({
        eventType: 'adapter_dispose',
        identity: HOST_ADAPTER_IDENTITY,
        sourcePath: SOURCE_PATH,
        artifactDigest: config.adapterDigest,
      });
    } catch (error) {
      traceError = error;
    }
    if (ownsTrace) {
      try {
        trace.close();
      } catch (error) {
        traceError ??= error;
      }
    }
    const failure = evidenceError ?? traceError ?? disposalError;
    if (failure !== null) {
      throw failure;
    }
    return result;
  }

  pi.on('session_start', async () => {
    await activateSession();
  });
  pi.on('session_shutdown', async () => {
    await dispose();
  });

  // ADR 0006 decision 1/2: bridge the pi tool_call event only when the manifest
  // approves the tool_call hook. The guest receives a frozen, host-stamped snapshot
  // through the kernel supervisor; pi's mutable event.input is never handed to the
  // guest, never mutated here, and a guest mutation intent is ignored (the supervisor
  // journals the denial and the adapter records it in the host-evidence file).
  const approvedHooks = readApprovedHookSubscriptions(config.policy.capabilities);
  if (approvedHooks.includes('tool_call')) {
    pi.on('tool_call', async (/** @type {any} */ event) => {
      if (supervisor === null || disposed) {
        return;
      }
      const published = await supervisor.publishEvent('tool_call', {
        toolName: event.toolName,
        arguments: event.input,
      });
      const mutationDenialId = published.mutationDenialDecisionId;
      if (
        published.ok &&
        typeof mutationDenialId === 'string' &&
        mutationDenialId.length > 0 &&
        hostEvidence !== null
      ) {
        appendHostEvidenceRecord(hostEvidence.filePath, {
          schema: 'membrane.host.evidence.v1',
          event: 'host_hook_denied',
          runId: hostEvidence.runId,
          pluginId: hostEvidence.pluginId,
          instanceEpoch: hostEvidence.instanceEpoch,
          hook: 'tool_call',
          denials: [
            {
              decisionId: mutationDenialId,
              scope: 'hooks.mutate tool_call',
              code: 'E_CAP_DENIED',
            },
          ],
          pid: process.pid,
          wallTimestamp: new Date().toISOString(),
        });
      }
      // The handler never mutates event.input and never returns a block result: the
      // tool proceeds with the original approved arguments.
    });
  }

  return Object.freeze({
    identity: HOST_ADAPTER_IDENTITY,
    policyDigest: config.policy.policyDigest,
    pluginId: config.policy.pluginId,
    tier: config.policy.tier,
    snapshot: () => (supervisor === null ? null : supervisor.snapshot()),
    activateSession,
    dispose,
  });
}

/**
 * Build the pi extension factory for one exact entrypoint byte sequence. The production
 * entrypoint passes its own module bytes; a trusted test harness can use a different
 * entrypoint while keeping the same wrapper-owned digest binding.
 *
 * @param {Uint8Array} adapterBytes
 * @param {string} [entryPath] absolute entrypoint path for import-closure verification
 * @returns {(pi: any) => Promise<void>}
 */
export function createPiExtensionEntrypoint(adapterBytes, entryPath) {
  if (!(adapterBytes instanceof Uint8Array) || adapterBytes.length === 0) {
    throw policyFail('adapter entrypoint bytes', 'must be a non-empty Uint8Array', 'type mismatch');
  }
  return async function membranePiHostAdapter(pi) {
    const config = loadAdapterConfig({ env: process.env, adapterBytes, entryPath });
    await activatePiAdapter({ pi, config });
  };
}
