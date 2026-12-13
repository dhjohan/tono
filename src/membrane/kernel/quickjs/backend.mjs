/**
 * QuickJS-WASI worker backend adapter.
 *
 * One backend instance owns one worker and one guest epoch. The adapter verifies the
 * installed QuickJS WASM artifact digest before spawning, decodes the approved guest
 * artifact as UTF-8 text, installs a bounded SharedArrayBuffer request bridge, and
 * awaits observed worker exit during disposal.
 *
 * The adapter is a kernel transport and resource boundary. It does not decide a
 * capability; all guest requests return to the host supervisor. A worker is not an OS
 * sandbox, and this module makes no hardware-isolation claim.
 */

import { Buffer } from 'node:buffer';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { TextDecoder } from 'node:util';
import { Worker } from 'node:worker_threads';

import { kernelFail } from '../../schema-error.mjs';
import { MAX_KERNEL_PAYLOAD_BYTES } from '../diagnostics.mjs';
import {
  BRIDGE_BYTE_LENGTH,
  BRIDGE_REQUEST_LENGTH_INDEX,
  BRIDGE_REQUEST_OFFSET,
  BRIDGE_REQUEST_STATE_INDEX,
  BRIDGE_RESPONSE_LENGTH_INDEX,
  BRIDGE_RESPONSE_OFFSET,
  BRIDGE_RESPONSE_READY,
} from './bridge.mjs';

/** The exact installed QuickJS-WASM artifact digest from ADR 0004. */
export const QUICKJS_RUNTIME_DIGEST =
  '105c3bed22d457e43e3d1c3c1c6959fda62a8fe06f0fc8a985303c3a2be72232';

/** The exact adapter/runtime version label for evidence. */
export const QUICKJS_BACKEND_VERSION = 'quickjs-emscripten-core@0.32.0';

/**
 * @typedef {import('../supervisor.mjs').KernelBackend} KernelBackend
 * @typedef {import('../supervisor.mjs').KernelBackendConfig} KernelBackendConfig
 * @typedef {import('../supervisor.mjs').KernelBackendReady} KernelBackendReady
 * @typedef {import('../supervisor.mjs').KernelBackendRunResult} KernelBackendRunResult
 */

/**
 * @returns {string}
 */
function resolveRuntimeArtifactPath() {
  return fileURLToPath(import.meta.resolve('@jitl/quickjs-wasmfile-release-sync/wasm'));
}

/**
 * @param {Uint8Array} bytes
 * @returns {string}
 */
function decodeGuestSource(bytes) {
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    throw kernelFail('QuickJS guest artifact', 'must be valid UTF-8 source text', 'invalid UTF-8');
  }
}

/**
 * Verify the installed WASM artifact before any worker starts.
 *
 * @returns {void}
 */
export function assertQuickJSRuntimeArtifact() {
  let path;
  try {
    path = resolveRuntimeArtifactPath();
  } catch {
    throw kernelFail(
      'QuickJS runtime artifact',
      'must resolve from the locked @jitl/quickjs-wasmfile-release-sync package',
      'not installed',
    );
  }
  const digest = createHash('sha256').update(readFileSync(path)).digest('hex');
  if (digest !== QUICKJS_RUNTIME_DIGEST) {
    throw kernelFail('QuickJS runtime artifact', `must hash to ${QUICKJS_RUNTIME_DIGEST}`, digest);
  }
}

/**
 * Create one QuickJS backend definition. A new instance is created for each guest epoch
 * by the backend factory returned from `createQuickJSBackendFactory()`.
 *
 * @returns {KernelBackend}
 */
export function createQuickJSBackend() {
  assertQuickJSRuntimeArtifact();

  /** @type {Worker | null} */
  let worker = null;
  /** @type {KernelBackendConfig | null} */
  let config = null;
  /** @type {SharedArrayBuffer | null} */
  let bridgeBuffer = null;
  /** @type {Int32Array | null} */
  let control = null;
  let disposed = false;
  let runStarted = false;
  let exited = false;
  /** @type {NodeJS.Timeout | null} */
  let exitWaitTimer = null;
  /** @type {((result: KernelBackendRunResult) => void) | null} */
  let runResolve = null;
  /** @type {Promise<void>} */
  let rpcQueue = Promise.resolve();

  /**
   * @param {string} reason
   * @returns {Promise<{ exitObserved: boolean }>}
   */
  async function terminate(reason) {
    void reason;
    if (worker === null || exited) {
      return { exitObserved: exited };
    }
    const observed = new Promise((resolve) => {
      const timer = setTimeout(() => resolve(false), 3000);
      exitWaitTimer = timer;
      worker?.once('exit', () => {
        clearTimeout(timer);
        resolve(true);
      });
    });
    await worker.terminate();
    const result = await observed;
    exited = result;
    return { exitObserved: result };
  }

  /**
   * @param {KernelBackendConfig} value
   * @returns {Promise<KernelBackendReady>}
   */
  async function start(value) {
    if (config !== null) {
      throw kernelFail('QuickJS backend start', 'may be called exactly once', 'already started');
    }
    assertQuickJSRuntimeArtifact();
    config = value;
    const source = decodeGuestSource(value.artifactBytes);
    bridgeBuffer = new SharedArrayBuffer(BRIDGE_BYTE_LENGTH);
    control = new Int32Array(bridgeBuffer, 0, 4);

    const moduleUrl = new URL('./worker.mjs', import.meta.url);
    worker = new Worker(moduleUrl, {
      name: `membrane-quickjs-${value.pluginId}-${value.instanceEpoch}`,
      workerData: {
        source,
        memoryBytes: value.limits.memoryBytes,
        fuelPerCall: value.limits.fuelPerCall,
        bridgeBuffer,
      },
      resourceLimits: {
        maxOldGenerationSizeMb: Math.max(
          16,
          Math.ceil(value.limits.memoryBytes / (1024 * 1024)) * 2,
        ),
        maxYoungGenerationSizeMb: 8,
        stackSizeMb: 4,
      },
    });

    /** @type {(message: unknown) => void} */
    const onMessage = (message) => {
      if (typeof message !== 'object' || message === null) {
        return;
      }
      const record = /** @type {Record<string, unknown>} */ (message);
      switch (record.type) {
        case 'ready':
          readyResolve?.();
          break;
        case 'rpc':
          enqueueRpc();
          break;
        case 'complete':
          finishRun({ outcome: 'complete' });
          break;
        case 'trap':
          finishRun({
            outcome: 'trap',
            trapClass: /** @type {KernelBackendRunResult['trapClass']} */ (record.trapClass),
          });
          break;
        case 'init_error':
          readyReject?.(new Error('QuickJS worker initialization failed'));
          break;
        default:
          break;
      }
    };

    /** @type {((value?: unknown) => void) | null} */
    let readyResolve = null;
    /** @type {((reason?: unknown) => void) | null} */
    let readyReject = null;
    worker.on('message', onMessage);
    worker.once('error', (error) => {
      readyReject?.(error);
      finishRun({ outcome: 'trap', trapClass: 'backend' });
    });
    worker.once('exit', () => {
      exited = true;
      if (exitWaitTimer !== null) {
        clearTimeout(exitWaitTimer);
        exitWaitTimer = null;
      }
      if (!runStarted) {
        readyReject?.(new Error('QuickJS worker exited before readiness'));
      } else if (runResolve !== null) {
        finishRun({ outcome: 'trap', trapClass: 'backend' });
      }
    });

    await new Promise((resolve, reject) => {
      readyResolve = resolve;
      readyReject = reject;
      // If the worker exits before sending `ready`, the exit handler rejects above.
    });

    return {
      backend: 'quickjs',
      backendVersion: QUICKJS_BACKEND_VERSION,
      runtimeDigest: QUICKJS_RUNTIME_DIGEST,
      instanceId: value.instanceId,
      pluginId: value.pluginId,
      instanceEpoch: value.instanceEpoch,
      artifactDigest: value.artifactDigest,
    };
  }

  /**
   * @param {KernelBackendRunResult} result
   */
  function finishRun(result) {
    if (runResolve === null) {
      return;
    }
    const resolve = runResolve;
    runResolve = null;
    resolve(result);
  }

  function enqueueRpc() {
    rpcQueue = rpcQueue.then(
      async () => {
        if (disposed || config === null || control === null || bridgeBuffer === null) {
          return;
        }
        const requestLength = Atomics.load(control, BRIDGE_REQUEST_LENGTH_INDEX);
        if (
          !Number.isInteger(requestLength) ||
          requestLength < 0 ||
          requestLength > MAX_KERNEL_PAYLOAD_BYTES
        ) {
          writeResponse('{"error":{"code":"E_SCHEMA_INVALID","message":"invalid request"}}');
          finishRun({ outcome: 'trap', trapClass: 'protocol' });
          return;
        }
        let requestText;
        try {
          requestText = new TextDecoder('utf-8', { fatal: true }).decode(
            new Uint8Array(bridgeBuffer, BRIDGE_REQUEST_OFFSET, requestLength),
          );
        } catch {
          writeResponse('{"error":{"code":"E_SCHEMA_INVALID","message":"invalid request"}}');
          finishRun({ outcome: 'trap', trapClass: 'protocol' });
          return;
        }

        let responseText;
        try {
          responseText = await config.onRequest(requestText);
        } catch {
          responseText = '{"error":{"code":"E_SCHEMA_INVALID","message":"request rejected"}}';
          finishRun({ outcome: 'trap', trapClass: 'backend' });
        }
        writeResponse(responseText);
      },
      () => {
        finishRun({ outcome: 'trap', trapClass: 'backend' });
      },
    );
  }

  /**
   * @param {string} responseText
   */
  function writeResponse(responseText) {
    if (disposed || control === null || bridgeBuffer === null) {
      return;
    }
    const bytes = Buffer.from(responseText, 'utf8');
    if (bytes.length > MAX_KERNEL_PAYLOAD_BYTES) {
      finishRun({ outcome: 'trap', trapClass: 'protocol' });
      return;
    }
    new Uint8Array(bridgeBuffer, BRIDGE_RESPONSE_OFFSET, bytes.length).set(bytes);
    Atomics.store(control, BRIDGE_RESPONSE_LENGTH_INDEX, bytes.length);
    Atomics.store(control, BRIDGE_REQUEST_STATE_INDEX, BRIDGE_RESPONSE_READY);
    Atomics.notify(control, BRIDGE_REQUEST_STATE_INDEX);
  }

  /**
   * @returns {Promise<KernelBackendRunResult>}
   */
  async function run() {
    if (config === null || worker === null || disposed) {
      throw kernelFail('QuickJS backend run', 'requires a started live backend', 'not ready');
    }
    if (runStarted) {
      throw kernelFail('QuickJS backend run', 'may be called exactly once', 'already running');
    }
    runStarted = true;
    return new Promise((resolve) => {
      runResolve = resolve;
      worker?.postMessage({ type: 'run' });
    });
  }

  /**
   * @param {string} reason
   * @returns {Promise<{ exitObserved: boolean }>}
   */
  async function dispose(reason) {
    if (disposed) {
      return { exitObserved: exited };
    }
    disposed = true;
    finishRun({ outcome: 'trap', trapClass: 'backend' });
    return terminate(reason);
  }

  return Object.freeze({
    name: 'quickjs',
    version: QUICKJS_BACKEND_VERSION,
    runtimeDigest: QUICKJS_RUNTIME_DIGEST,
    start,
    run,
    dispose,
  });
}
