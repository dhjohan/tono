/**
 * Wasmtime daemon backend adapter.
 *
 * One backend instance owns one daemon process, one approved guest source artifact, and
 * one guest epoch. The daemon runs the pinned QuickJS-WASI reactor under Wasmtime; the
 * Node supervisor remains the only capability-decision layer.
 *
 * This adapter verifies the installed reactor digest, pins the wrapper-owned daemon
 * arguments, sends only bounded newline-JSON control messages, and reports observed
 * process exit. It is not an OS sandbox and makes no Tier 2 or supported-host claim.
 */

import { Buffer } from 'node:buffer';
import { spawn } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { readFileSync, unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import { TextDecoder } from 'node:util';
import { fileURLToPath } from 'node:url';

import { parseStrictJson } from '../../json/strict-json.mjs';
import { kernelFail } from '../../schema-error.mjs';
import { MAX_KERNEL_PAYLOAD_BYTES } from '../diagnostics.mjs';
import { encodeKernelError } from '../envelope.mjs';

/** The exact `quickjs-wasi` reactor artifact digest selected by ADR 0004. */
export const WASMTIME_RUNTIME_DIGEST =
  '4dc2ff0d041a35fa89e2b08158c4fd4b625aafd134a297eb8da33a99f776ee21';

/** Exact backend labels for evidence. */
export const WASMTIME_BACKEND_VERSION = 'wasmtime@51.0.2/quickjs-wasi@3.7.1/quickjs-ng@0.18.0';

/** Maximum daemon protocol line, including the JSON payload wrapper. */
export const MAX_WASMTIME_PROTOCOL_LINE_BYTES = 256 * 1024;

/**
 * @typedef {import('../supervisor.mjs').KernelBackend} KernelBackend
 * @typedef {import('../supervisor.mjs').KernelBackendConfig} KernelBackendConfig
 * @typedef {import('../supervisor.mjs').KernelBackendReady} KernelBackendReady
 * @typedef {import('../supervisor.mjs').KernelBackendRunResult} KernelBackendRunResult
 * @typedef {'fuel' | 'memory' | 'guest' | 'deadline' | 'protocol' | 'backend'} KernelTrapClass
 * @typedef {{ ok: true, result: string } | { ok: false, code: string, trapClass: KernelTrapClass }} GuestInvocationResult
 * @typedef {Object} WasmtimeBackendOptions
 * @property {string} daemonPath wrapper-owned executable path
 * @property {boolean} [baseline] direct negative-baseline mode; never used by protected evidence
 * @property {boolean} [persistent] keep the guest alive for host-to-guest calls
 */

/** Trap classes the daemon may report on a terminal invocation failure. */
const TRAP_CLASSES = new Set(['fuel', 'memory', 'guest', 'deadline', 'protocol', 'backend']);

/**
 * @returns {string}
 */
export function resolveWasmtimeRuntimeArtifactPath() {
  return fileURLToPath(import.meta.resolve('quickjs-wasi/quickjs.wasm'));
}

/**
 * Verify the installed QuickJS-WASI reactor before any daemon starts.
 *
 * @returns {void}
 */
export function assertWasmtimeRuntimeArtifact() {
  let path;
  try {
    path = resolveWasmtimeRuntimeArtifactPath();
  } catch {
    throw kernelFail(
      'Wasmtime runtime artifact',
      'must resolve from the locked quickjs-wasi package',
      'not installed',
    );
  }
  const digest = createHash('sha256').update(readFileSync(path)).digest('hex');
  if (digest !== WASMTIME_RUNTIME_DIGEST) {
    throw kernelFail(
      'Wasmtime runtime artifact',
      `must hash to ${WASMTIME_RUNTIME_DIGEST}`,
      digest,
    );
  }
}

/**
 * @param {Uint8Array} bytes
 * @returns {string}
 */
function decodeGuestSource(bytes) {
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    throw kernelFail('Wasmtime guest artifact', 'must be valid UTF-8 source text', 'invalid UTF-8');
  }
}

/**
 * @param {unknown} value
 * @returns {value is Record<string, unknown>}
 */
function isRecord(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * Create one Wasmtime daemon backend.
 *
 * @param {WasmtimeBackendOptions} options
 * @returns {KernelBackend}
 */
export function createWasmtimeBackend(options) {
  if (
    !isRecord(options) ||
    typeof options.daemonPath !== 'string' ||
    options.daemonPath.length === 0
  ) {
    throw kernelFail(
      'Wasmtime backend options.daemonPath',
      'must be a non-empty wrapper-owned path',
      options,
    );
  }
  assertWasmtimeRuntimeArtifact();
  const runtimePath = resolveWasmtimeRuntimeArtifactPath();
  const baseline = options.baseline === true;
  const persistent = options.persistent === true;

  /** @type {import('node:child_process').ChildProcessWithoutNullStreams | null} */
  let child = null;
  /** @type {import('node:readline').Interface | null} */
  let lines = null;
  /** @type {KernelBackendConfig | null} */
  let config = null;
  /** @type {string | null} */
  let guestPath = null;
  let disposed = false;
  let exitObserved = false;
  let readyDelivered = false;
  let runStarted = false;
  let bootComplete = false;
  /** @type {((result: KernelBackendRunResult) => void) | null} */
  let runResolve = null;
  /** @type {Promise<void>} */
  let rpcQueue = Promise.resolve();
  let stderrBytes = 0;
  let nextInvocationId = 1;
  /** @type {Map<number, { resolve: (value: GuestInvocationResult) => void }>} */
  const pendingInvocations = new Map();

  /**
   * @param {string} code
   * @param {KernelTrapClass} [trapClass]
   */
  function failPendingInvocations(code, trapClass = 'backend') {
    for (const pending of pendingInvocations.values()) {
      pending.resolve({ ok: false, code, trapClass });
    }
    pendingInvocations.clear();
  }

  /**
   * Close the daemon transport: end the readline interface and destroy every pipe so no
   * stream handle keeps the host event loop alive after the daemon is gone.
   */
  function closeTransport() {
    if (lines !== null) {
      lines.close();
      lines = null;
    }
    if (child !== null) {
      child.stdin.end();
      child.stdout.destroy();
      child.stderr.destroy();
    }
  }

  /**
   * @param {boolean} graceful ask a persistent daemon to exit through its dispose command
   */
  async function terminate(graceful) {
    if (child === null || exitObserved) {
      closeTransport();
      return { exitObserved };
    }
    const observed = new Promise((resolve) => {
      const timer = setTimeout(() => resolve(false), 3000);
      child?.once('exit', () => {
        clearTimeout(timer);
        resolve(true);
      });
    });
    if (graceful) {
      try {
        child.stdin.write(`${JSON.stringify({ type: 'dispose' })}\n`);
      } catch {
        child.kill();
      }
    } else {
      child.kill();
    }
    const result = await observed;
    if (!result) {
      child.kill();
    }
    exitObserved = exitObserved || result;
    closeTransport();
    return { exitObserved };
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

  /**
   * @param {string} line
   * @param {(value: KernelBackendReady) => void} readyResolve
   * @param {(reason: unknown) => void} readyReject
   */
  function handleLine(line, readyResolve, readyReject) {
    if (Buffer.byteLength(line, 'utf8') > MAX_WASMTIME_PROTOCOL_LINE_BYTES) {
      if (runStarted) {
        finishRun({ outcome: 'trap', trapClass: 'protocol' });
      } else {
        readyReject(new Error('daemon protocol line exceeded bound'));
      }
      void terminate(false);
      return;
    }
    /** @type {unknown} */
    let message;
    try {
      message = parseStrictJson(line, 'rpc');
    } catch {
      if (runStarted) {
        finishRun({ outcome: 'trap', trapClass: 'protocol' });
      } else {
        readyReject(new Error('daemon protocol line was not strict JSON'));
      }
      void terminate(false);
      return;
    }
    if (!isRecord(message) || typeof message.type !== 'string') {
      finishRun({ outcome: 'trap', trapClass: 'protocol' });
      return;
    }
    switch (message.type) {
      case 'ready': {
        if (readyDelivered) {
          finishRun({ outcome: 'trap', trapClass: 'protocol' });
          void terminate(false);
          return;
        }
        if (message.runtime !== 'quickjs-wasi@3.7.1' || message.quickjs !== '0.18.0') {
          readyReject(new Error('daemon runtime identity mismatch'));
          void terminate(false);
          return;
        }
        if (config === null) {
          readyReject(new Error('daemon became ready without configuration'));
          void terminate(false);
          return;
        }
        readyDelivered = true;
        readyResolve({
          backend: 'wasmtime',
          backendVersion: WASMTIME_BACKEND_VERSION,
          runtimeDigest: WASMTIME_RUNTIME_DIGEST,
          instanceId: config.instanceId,
          pluginId: config.pluginId,
          instanceEpoch: config.instanceEpoch,
          artifactDigest: config.artifactDigest,
        });
        return;
      }
      case 'call': {
        const callId = message.id;
        const payload = message.payload;
        if (
          typeof callId !== 'number' ||
          !Number.isSafeInteger(callId) ||
          callId < 1 ||
          typeof payload !== 'string' ||
          Buffer.byteLength(payload, 'utf8') > MAX_KERNEL_PAYLOAD_BYTES
        ) {
          finishRun({ outcome: 'trap', trapClass: 'protocol' });
          void terminate(false);
          return;
        }
        rpcQueue = rpcQueue.then(
          async () => {
            if (disposed || config === null || child === null) {
              return;
            }
            let response;
            try {
              response = await config.onRequest(payload);
            } catch {
              if (runResolve === null && persistent) {
                // The host side failed inside a live invocation, so the guest's
                // epoch can no longer be trusted: destroy it fail closed rather
                // than hand back a routine protocol error.
                failPendingInvocations('E_TRAP_DESTROYED', 'protocol');
                void terminate(false);
                return;
              }
              response = encodeKernelError('E_SCHEMA_INVALID');
              finishRun({ outcome: 'trap', trapClass: 'backend' });
            }
            if (Buffer.byteLength(response, 'utf8') > MAX_KERNEL_PAYLOAD_BYTES) {
              finishRun({ outcome: 'trap', trapClass: 'protocol' });
              void terminate(false);
              return;
            }
            const lineOut = `${JSON.stringify({ type: 'result', id: callId, payload: response })}\n`;
            if (Buffer.byteLength(lineOut, 'utf8') > MAX_WASMTIME_PROTOCOL_LINE_BYTES) {
              finishRun({ outcome: 'trap', trapClass: 'protocol' });
              void terminate(false);
              return;
            }
            try {
              child.stdin.write(lineOut);
            } catch {
              finishRun({ outcome: 'trap', trapClass: 'backend' });
            }
          },
          () => finishRun({ outcome: 'trap', trapClass: 'backend' }),
        );
        return;
      }
      case 'invocation': {
        const id = message.id;
        const result = message.result;
        if (typeof id !== 'number' || typeof result !== 'string') {
          failPendingInvocations('E_TRAP_DESTROYED');
          void terminate(false);
          return;
        }
        const pending = pendingInvocations.get(id);
        if (pending === undefined) {
          return;
        }
        pendingInvocations.delete(id);
        pending.resolve({ ok: true, result });
        return;
      }
      case 'invocation_error': {
        const id = message.id;
        if (typeof id !== 'number') {
          failPendingInvocations('E_TRAP_DESTROYED');
          void terminate(false);
          return;
        }
        const pending = pendingInvocations.get(id);
        if (pending === undefined) {
          return;
        }
        pendingInvocations.delete(id);
        pending.resolve({
          ok: false,
          code: typeof message.code === 'string' ? message.code : 'E_TRAP_DESTROYED',
          trapClass:
            typeof message.trapClass === 'string' && TRAP_CLASSES.has(message.trapClass)
              ? /** @type {KernelTrapClass} */ (message.trapClass)
              : 'backend',
        });
        return;
      }
      case 'complete':
        bootComplete = true;
        finishRun({ outcome: 'complete' });
        return;
      case 'trap': {
        const trapClass = message.trapClass;
        finishRun({
          outcome: 'trap',
          trapClass:
            trapClass === 'fuel' ||
            trapClass === 'memory' ||
            trapClass === 'guest' ||
            trapClass === 'deadline' ||
            trapClass === 'protocol' ||
            trapClass === 'backend'
              ? trapClass
              : 'backend',
        });
        return;
      }
      case 'init_error': {
        const detail =
          typeof message.message === 'string' && /^[A-Za-z0-9 _-]{1,128}$/.test(message.message)
            ? message.message
            : 'unknown';
        readyReject(new Error(`daemon initialization failed: ${detail}`));
        finishRun({ outcome: 'trap', trapClass: 'backend' });
        return;
      }
      default:
        finishRun({ outcome: 'trap', trapClass: 'protocol' });
        void terminate(false);
    }
  }

  /**
   * @param {KernelBackendConfig} value
   * @returns {Promise<KernelBackendReady>}
   */
  async function start(value) {
    if (config !== null) {
      throw kernelFail('Wasmtime backend start', 'may be called exactly once', 'already started');
    }
    assertWasmtimeRuntimeArtifact();
    config = value;
    const source = decodeGuestSource(value.artifactBytes);
    guestPath = join(tmpdir(), `membrane-kernel-${randomUUID()}.mjs`);
    try {
      writeFileSync(guestPath, source, { encoding: 'utf8', flag: 'wx', mode: 0o600 });

      const args = [
        '--runtime',
        runtimePath,
        '--runtime-sha256',
        WASMTIME_RUNTIME_DIGEST,
        '--guest',
        guestPath,
        '--guest-sha256',
        value.artifactDigest,
        '--memory-bytes',
        String(value.limits.memoryBytes),
        '--fuel',
        String(value.limits.fuelPerCall),
        '--timeout-ms',
        String(value.limits.callTimeoutMs),
      ];
      if (baseline) {
        args.push('--baseline');
      }
      if (persistent) {
        args.push('--persistent');
      }
      child = spawn(options.daemonPath, args, {
        env: {},
        windowsHide: true,
        stdio: ['pipe', 'pipe', 'pipe'],
      });
    } catch (error) {
      // A synchronous write or spawn failure never reaches the ready handshake, so the
      // temporary guest file must be removed here before the failure propagates.
      if (guestPath !== null) {
        try {
          unlinkSync(guestPath);
        } catch {
          // Best-effort local temporary cleanup; the startup failure is propagated.
        }
        guestPath = null;
      }
      throw error;
    }

    /** @type {((value: KernelBackendReady) => void) | null} */
    let readyResolve = null;
    /** @type {((reason: unknown) => void) | null} */
    let readyReject = null;
    lines = createInterface({ input: child.stdout });
    lines.on('line', (line) => {
      if (readyResolve !== null && readyReject !== null) {
        handleLine(line, readyResolve, readyReject);
      } else {
        handleLine(
          line,
          () => {},
          () => {},
        );
      }
    });
    child.stderr.on('data', (chunk) => {
      stderrBytes += chunk.length;
    });
    /**
     * A broken daemon pipe (for example EPIPE when disposal writes after the daemon
     * already exited on a guest trap) is a backend failure, never an unhandled
     * stream `error` event that would crash the host process. Exit remains the only
     * proof of termination; this handler only settles pending work as trapped.
     *
     * @param {Error} error
     */
    function handleTransportError(error) {
      if (readyReject !== null) {
        readyReject(error);
      }
      failPendingInvocations('E_TRAP_DESTROYED');
      finishRun({ outcome: 'trap', trapClass: 'backend' });
    }
    child.once('error', handleTransportError);
    child.stdin.on('error', handleTransportError);
    child.stdout.on('error', handleTransportError);
    child.stderr.on('error', handleTransportError);
    child.once('exit', (code) => {
      exitObserved = true;
      failPendingInvocations('E_TRAP_DESTROYED');
      if (readyReject !== null) {
        readyReject(new Error(`daemon exited before readiness (${String(code)})`));
      }
      if (runStarted) {
        finishRun({ outcome: 'trap', trapClass: 'backend' });
      }
    });
    const ready = await new Promise((resolve, reject) => {
      readyResolve = resolve;
      readyReject = reject;
    }).finally(() => {
      readyResolve = null;
      readyReject = null;
      if (guestPath !== null) {
        try {
          unlinkSync(guestPath);
        } catch {
          // The temporary file is best-effort local state; the daemon already read and
          // hash-verified the exact bytes before readiness.
        }
        guestPath = null;
      }
    });
    void stderrBytes;
    return /** @type {KernelBackendReady} */ (ready);
  }

  async function run() {
    if (config === null || child === null || disposed) {
      throw kernelFail('Wasmtime backend run', 'requires a started live backend', 'not ready');
    }
    if (runStarted) {
      throw kernelFail('Wasmtime backend run', 'may be called exactly once', 'already running');
    }
    runStarted = true;
    return new Promise((resolve) => {
      runResolve = resolve;
      try {
        child?.stdin.write(`${JSON.stringify({ type: 'run' })}\n`);
      } catch {
        finishRun({ outcome: 'trap', trapClass: 'backend' });
      }
    });
  }

  /**
   * Invoke one guest handler while the persistent daemon is live.
   *
   * @param {string} method
   * @param {string} paramsJson
   * @returns {Promise<GuestInvocationResult>}
   */
  async function invoke(method, paramsJson) {
    if (
      !persistent ||
      !bootComplete ||
      disposed ||
      child === null ||
      typeof method !== 'string' ||
      method.length < 1 ||
      method.length > 128 ||
      typeof paramsJson !== 'string'
    ) {
      return { ok: false, code: 'E_TRAP_DESTROYED', trapClass: 'backend' };
    }
    const id = nextInvocationId;
    nextInvocationId += 1;
    return new Promise((resolve) => {
      pendingInvocations.set(id, { resolve });
      try {
        child?.stdin.write(
          `${JSON.stringify({ type: 'invoke', id, method, params: paramsJson })}\n`,
        );
      } catch {
        pendingInvocations.delete(id);
        resolve({ ok: false, code: 'E_TRAP_DESTROYED', trapClass: 'backend' });
      }
    });
  }

  /**
   * @param {string} reason
   */
  async function dispose(reason) {
    void reason;
    if (disposed) {
      return { exitObserved };
    }
    disposed = true;
    failPendingInvocations('E_TRAP_DESTROYED');
    finishRun({ outcome: 'trap', trapClass: 'backend' });
    const result = await terminate(persistent && bootComplete);
    closeTransport();
    if (guestPath !== null) {
      try {
        unlinkSync(guestPath);
      } catch {
        // Best-effort local temporary cleanup; it is not guest cleanup evidence.
      }
      guestPath = null;
    }
    return result;
  }

  return Object.freeze({
    name: 'wasmtime',
    version: WASMTIME_BACKEND_VERSION,
    runtimeDigest: WASMTIME_RUNTIME_DIGEST,
    start,
    run,
    invoke,
    dispose,
  });
}
