import { Buffer } from 'node:buffer';
import { createHash } from 'node:crypto';

export const KERNEL_RUNTIME_DIGEST = 'a'.repeat(64);
export const KERNEL_IDENTITY = Object.freeze({ pluginId: 'kernel-fixture', instanceEpoch: 1 });
export const KERNEL_LIMITS = Object.freeze({
  memoryBytes: 8 * 1024 * 1024,
  initTimeoutMs: 1000,
  callTimeoutMs: 1000,
  fuelPerCall: 1000,
  maxInflightHostCalls: 4,
});
export const KERNEL_CAPABILITIES = Object.freeze({
  tools: Object.freeze({
    register: Object.freeze(['kernel_echo', 'kernel_sibling']),
    allowOverrideBuiltins: false,
  }),
  limits: Object.freeze({ ...KERNEL_LIMITS }),
});
export const KERNEL_ARTIFACT_BYTES = new Uint8Array(
  Buffer.from(
    'membraneRequest(\'{"frame":"membrane.kernel.v1","method":"capability.request","params":{"capability":"tools","target":"kernel_echo","pluginId":"kernel-fixture","instanceEpoch":1}}\');\n',
    'utf8',
  ),
);
export const KERNEL_ARTIFACT_DIGEST = createHash('sha256')
  .update(KERNEL_ARTIFACT_BYTES)
  .digest('hex');

/**
 * @param {Record<string, unknown>} payload
 * @returns {string}
 */
export function requestText(payload) {
  return JSON.stringify(payload);
}

export const GRANT_TOOLS_REQUEST = requestText({
  frame: 'membrane.kernel.v1',
  method: 'capability.request',
  params: {
    capability: 'tools',
    target: 'kernel_echo',
    pluginId: 'kernel-fixture',
    instanceEpoch: 1,
  },
});

export const DENY_NET_REQUEST = requestText({
  frame: 'membrane.kernel.v1',
  method: 'capability.request',
  params: {
    capability: 'net',
    target: 'not-approved.example.com:443',
    pluginId: 'kernel-fixture',
    instanceEpoch: 1,
  },
});

export const IDENTITY_MISMATCH_REQUEST = requestText({
  frame: 'membrane.kernel.v1',
  method: 'capability.request',
  params: {
    capability: 'tools',
    target: 'kernel_echo',
    pluginId: 'kernel-fixture',
    instanceEpoch: 99,
  },
});

export const TOOL_REGISTER_REQUEST = requestText({
  frame: 'membrane.kernel.v1',
  method: 'tool.register',
  params: {
    registrations: [
      {
        name: 'kernel_echo',
        description: 'fixture echo tool',
        parameters: { type: 'object' },
        pluginId: 'kernel-fixture',
        instanceEpoch: 1,
      },
    ],
  },
});

/**
 * @typedef {Object} FakeBackendOptions
 * @property {string[]} [requests]
 * @property {'complete' | 'trap'} [outcome]
 * @property {'fuel' | 'memory' | 'guest' | 'deadline' | 'protocol' | 'backend' | null} [trapClass]
 * @property {boolean} [disposeExitObserved]
 * @property {boolean} [neverFinish]
 * @property {boolean} [neverStart]
 * @property {(ready: import('../../src/membrane/kernel/supervisor.mjs').KernelBackendReady) => import('../../src/membrane/kernel/supervisor.mjs').KernelBackendReady} [mutateReady]
 * @property {(method: string, paramsJson: string) => Promise<{ ok: true, result: string } | { ok: false, code: string }> | { ok: true, result: string } | { ok: false, code: string }} [onInvoke]
 * @property {string} [backend]
 * @property {string} [version]
 * @property {string} [runtimeDigest]
 */

/**
 * @param {FakeBackendOptions} [options]
 * @returns {import('../../src/membrane/kernel/supervisor.mjs').KernelBackend & {
 *   getResponses: () => string[],
 *   getConfig: () => import('../../src/membrane/kernel/supervisor.mjs').KernelBackendConfig | null,
 *   getDisposeCalls: () => number,
 *   getDisposeReason: () => string | null,
 *   isDisposed: () => boolean,
 * }}
 */
export function createFakeBackend(options = {}) {
  const backend = options.backend ?? 'quickjs';
  const version = options.version ?? 'fake-1.0.0';
  const runtimeDigest = options.runtimeDigest ?? KERNEL_RUNTIME_DIGEST;
  /** @type {import('../../src/membrane/kernel/supervisor.mjs').KernelBackendConfig | null} */
  let config = null;
  /** @type {string[]} */
  const responses = [];
  let disposed = false;
  let disposeCalls = 0;
  /** @type {string | null} */
  let disposeReason = null;
  /** @type {Promise<import('../../src/membrane/kernel/supervisor.mjs').KernelBackendRunResult> | null} */
  let pendingRun = null;

  return {
    name: backend,
    version,
    runtimeDigest,
    /**
     * @param {import('../../src/membrane/kernel/supervisor.mjs').KernelBackendConfig} value
     */
    async start(value) {
      if (options.neverStart === true) {
        return /** @type {Promise<import('../../src/membrane/kernel/supervisor.mjs').KernelBackendReady>} */ (
          new Promise(() => {})
        );
      }
      config = value;
      /** @type {import('../../src/membrane/kernel/supervisor.mjs').KernelBackendReady} */
      const ready = {
        backend,
        backendVersion: version,
        runtimeDigest,
        instanceId: value.instanceId,
        pluginId: value.pluginId,
        instanceEpoch: value.instanceEpoch,
        artifactDigest: value.artifactDigest,
      };
      return options.mutateReady === undefined ? ready : options.mutateReady(ready);
    },
    async run() {
      if (config === null) {
        throw new Error('fake backend was not started');
      }
      if (options.neverFinish === true) {
        pendingRun = new Promise(() => {});
        return pendingRun;
      }
      for (const request of options.requests ?? []) {
        responses.push(await config.onRequest(request));
      }
      return {
        outcome: options.outcome ?? 'complete',
        trapClass: options.trapClass ?? null,
      };
    },
    /**
     * @param {string} method
     * @param {string} paramsJson
     */
    async invoke(method, paramsJson) {
      if (disposed) {
        return { ok: false, code: 'E_TRAP_DESTROYED' };
      }
      if (options.onInvoke !== undefined) {
        return options.onInvoke(method, paramsJson);
      }
      return {
        ok: true,
        result: JSON.stringify({
          frame: 'membrane.kernel.v1',
          method,
          result: { echoed: JSON.parse(paramsJson).params.arguments },
        }),
      };
    },
    /**
     * @param {string} reason
     */
    async dispose(reason) {
      disposeCalls += 1;
      disposeReason = reason;
      disposed = true;
      pendingRun = null;
      return { exitObserved: options.disposeExitObserved ?? true };
    },
    getResponses() {
      return [...responses];
    },
    getConfig() {
      return config;
    },
    getDisposeCalls() {
      return disposeCalls;
    },
    getDisposeReason() {
      return disposeReason;
    },
    isDisposed() {
      return disposed;
    },
  };
}

/**
 * @param {Partial<Parameters<typeof import('../../src/membrane/kernel/supervisor.mjs').createKernelSupervisor>[0]>} [overrides]
 */
export function supervisorOptions(overrides = {}) {
  return {
    identity: KERNEL_IDENTITY,
    tier: 1,
    manifestCapabilities: KERNEL_CAPABILITIES,
    limits: KERNEL_LIMITS,
    artifactBytes: KERNEL_ARTIFACT_BYTES,
    artifactDigest: KERNEL_ARTIFACT_DIGEST,
    backend: createFakeBackend(),
    instanceId: 'instance-fixture',
    failureThreshold: 3,
    ...overrides,
  };
}
