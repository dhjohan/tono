/**
 * QuickJS-WASI worker entry.
 *
 * The worker owns one QuickJS runtime/context, evaluates only the supplied guest source
 * inside QuickJS, exposes one JSON-string host function, and reports lifecycle/trap
 * messages. It never imports or evaluates guest bytes with Node, and it never exposes
 * `process`, Node builtins, filesystem, network, timers, or host constructors to guest
 * JavaScript.
 *
 * The parent supervisor owns the independent wall-clock deadline and terminates this
 * worker on expiry. The interrupt budget and QuickJS heap/stack limits are defense in
 * depth, not a claim that a Node worker is hardware isolation.
 */

import { Buffer } from 'node:buffer';
import { parentPort, workerData } from 'node:worker_threads';

import quickjsVariant from '@jitl/quickjs-wasmfile-release-sync';
import { newQuickJSWASMModuleFromVariant } from 'quickjs-emscripten-core';

import { MAX_KERNEL_PAYLOAD_BYTES } from '../diagnostics.mjs';
import {
  BRIDGE_BYTE_LENGTH,
  BRIDGE_PENDING,
  BRIDGE_REQUEST_LENGTH_INDEX,
  BRIDGE_REQUEST_OFFSET,
  BRIDGE_REQUEST_STATE_INDEX,
  BRIDGE_RESPONSE_LENGTH_INDEX,
  BRIDGE_RESPONSE_OFFSET,
  BRIDGE_RESPONSE_READY,
} from './bridge.mjs';

/**
 * @typedef {Object} QuickJSWorkerData
 * @property {string} source
 * @property {number} memoryBytes
 * @property {number} fuelPerCall
 * @property {SharedArrayBuffer} bridgeBuffer
 * @property {boolean} [persistent] keep the runtime alive for host-to-guest calls
 * @typedef {import('quickjs-emscripten-core').QuickJSWASMModule} QuickJSWASMModule
 * @typedef {import('quickjs-emscripten-core').QuickJSRuntime} QuickJSRuntime
 * @typedef {import('quickjs-emscripten-core').QuickJSContext} QuickJSContext
 * @typedef {Object} PersistentInvocation
 * @property {'invoke'} type
 * @property {number} id
 * @property {string} method
 * @property {string} params
 */

/** @type {import('@jitl/quickjs-ffi-types').QuickJSSyncVariant} */
const variant = /** @type {import('@jitl/quickjs-ffi-types').QuickJSSyncVariant} */ (
  /** @type {unknown} */ (quickjsVariant)
);
const data = /** @type {QuickJSWorkerData} */ (workerData);
if (parentPort === null) {
  throw new Error('QuickJS worker requires a parent port');
}
const port = parentPort;

if (!(data.bridgeBuffer instanceof SharedArrayBuffer)) {
  throw new Error('QuickJS worker requires a SharedArrayBuffer bridge');
}
const control = new Int32Array(data.bridgeBuffer, 0, 4);
const requestRegion = new Uint8Array(
  data.bridgeBuffer,
  BRIDGE_REQUEST_OFFSET,
  MAX_KERNEL_PAYLOAD_BYTES,
);
const responseRegion = new Uint8Array(
  data.bridgeBuffer,
  BRIDGE_RESPONSE_OFFSET,
  MAX_KERNEL_PAYLOAD_BYTES,
);
if (data.bridgeBuffer.byteLength !== BRIDGE_BYTE_LENGTH) {
  throw new Error('QuickJS bridge has an invalid size');
}

/**
 * Block this worker at a guest host-call boundary until the parent writes a response.
 * A guest's own JavaScript cannot call this function directly except through the one
 * host function installed below.
 *
 * @param {string} payload
 * @returns {string}
 */
function bridgeRequest(payload) {
  const requestBytes = Buffer.from(payload, 'utf8');
  if (requestBytes.length > MAX_KERNEL_PAYLOAD_BYTES) {
    throw new Error('guest request exceeds the kernel payload bound');
  }
  requestRegion.set(requestBytes, 0);
  Atomics.store(control, BRIDGE_REQUEST_LENGTH_INDEX, requestBytes.length);
  Atomics.store(control, BRIDGE_REQUEST_STATE_INDEX, BRIDGE_PENDING);
  Atomics.notify(control, BRIDGE_REQUEST_STATE_INDEX);
  port.postMessage({ type: 'rpc' });
  while (Atomics.load(control, BRIDGE_REQUEST_STATE_INDEX) === BRIDGE_PENDING) {
    Atomics.wait(control, BRIDGE_REQUEST_STATE_INDEX, BRIDGE_PENDING);
  }
  const responseLength = Atomics.load(control, BRIDGE_RESPONSE_LENGTH_INDEX);
  if (
    !Number.isInteger(responseLength) ||
    responseLength < 0 ||
    responseLength > MAX_KERNEL_PAYLOAD_BYTES
  ) {
    throw new Error('host response has an invalid length');
  }
  const response = Buffer.from(responseRegion.subarray(0, responseLength)).toString('utf8');
  Atomics.store(control, BRIDGE_REQUEST_STATE_INDEX, BRIDGE_RESPONSE_READY);
  return response;
}

/**
 * @param {unknown} error
 * @returns {{ trapClass: 'memory' | 'guest', message: string }}
 */
function classifyGuestFailure(error) {
  const message = error instanceof Error ? error.message : String(error);
  const lowercase = message.toLowerCase();
  const memory =
    lowercase.includes('out of memory') ||
    lowercase.includes('allocation failed') ||
    lowercase.includes('stack overflow');
  return { trapClass: memory ? 'memory' : 'guest', message };
}

/**
 * @param {QuickJSContext} context
 * @param {import('quickjs-emscripten-core').QuickJSHandle} errorHandle
 * @returns {string}
 */
function describeQuickJSError(context, errorHandle) {
  try {
    const dumped = context.dump(errorHandle);
    if (typeof dumped === 'object' && dumped !== null) {
      const record = /** @type {Record<string, unknown>} */ (dumped);
      const name = typeof record.name === 'string' ? record.name : 'Error';
      const message = typeof record.message === 'string' ? record.message : 'guest failure';
      return `${name}: ${message}`;
    }
    return String(dumped);
  } catch {
    return 'guest JavaScript failure';
  }
}

async function boot() {
  /** @type {QuickJSContext | null} */
  let context = null;
  /** @type {QuickJSRuntime | null} */
  let runtime = null;
  let interruptTicks = 0;
  /** @type {boolean} */
  let interrupted = false;
  let running = false;
  let completed = false;
  let vmDisposed = false;

  /**
   * Dispose the runtime/context exactly once. A trapped or persistent-closed context is
   * terminal and can never be resumed.
   */
  function disposeVm() {
    if (vmDisposed) {
      return;
    }
    vmDisposed = true;
    try {
      context?.dispose();
    } catch {
      // Trap disposal is terminal; a failed context cleanup cannot resume the guest.
    }
    try {
      runtime?.dispose();
    } catch {
      // Trap disposal is terminal; a failed runtime cleanup cannot resume the guest.
    }
    context = null;
    runtime = null;
  }

  function resetFuelBudget() {
    interruptTicks = 0;
    interrupted = false;
  }

  /**
   * @typedef {{ ok: true, result: string } | { ok: false, code: string, trapClass: string }} InvocationOutcome
   */

  /**
   * @param {PersistentInvocation} message
   */
  function invokeGuest(message) {
    if (context === null || runtime === null || !completed) {
      port.postMessage({
        type: 'invocation_error',
        id: message.id,
        code: 'E_TRAP_DESTROYED',
        trapClass: 'backend',
      });
      return;
    }
    if (
      typeof message.id !== 'number' ||
      !Number.isSafeInteger(message.id) ||
      message.id < 1 ||
      typeof message.method !== 'string' ||
      message.method.length < 1 ||
      message.method.length > 128 ||
      typeof message.params !== 'string' ||
      Buffer.byteLength(message.params, 'utf8') > MAX_KERNEL_PAYLOAD_BYTES
    ) {
      port.postMessage({ type: 'invocation_error', id: message.id, code: 'E_SCHEMA_INVALID' });
      return;
    }
    const activeContext = context;
    const handler = activeContext.getProp(activeContext.global, 'membraneHandle');
    resetFuelBudget();
    /** @type {InvocationOutcome} */
    let outcome;
    try {
      if (activeContext.typeof(handler) !== 'function') {
        outcome = { ok: false, code: 'E_TRAP_DESTROYED', trapClass: 'backend' };
      } else {
        const methodHandle = activeContext.newString(message.method);
        const paramsHandle = activeContext.newString(message.params);
        let response;
        try {
          response = activeContext.callFunction(
            handler,
            activeContext.undefined,
            methodHandle,
            paramsHandle,
          );
        } finally {
          methodHandle.dispose();
          paramsHandle.dispose();
        }
        // The interrupt budget only ever trips inside this call, so it classifies
        // exactly the invocation that consumed it.
        const exhausted = interrupted;
        if (response.error !== undefined) {
          response.error.dispose();
          outcome = {
            ok: false,
            code: 'E_TRAP_DESTROYED',
            trapClass: exhausted ? 'fuel' : 'backend',
          };
        } else {
          const value = response.value;
          if (activeContext.typeof(value) !== 'string') {
            value.dispose();
            outcome = {
              ok: false,
              code: 'E_TRAP_DESTROYED',
              trapClass: exhausted ? 'fuel' : 'backend',
            };
          } else {
            const result = activeContext.getString(value);
            value.dispose();
            if (Buffer.byteLength(result, 'utf8') > MAX_KERNEL_PAYLOAD_BYTES) {
              outcome = { ok: false, code: 'E_TRAP_DESTROYED', trapClass: 'backend' };
            } else {
              outcome = { ok: true, result };
            }
          }
        }
      }
    } catch {
      outcome = {
        ok: false,
        code: 'E_TRAP_DESTROYED',
        trapClass: interrupted ? 'fuel' : 'backend',
      };
    } finally {
      // Every handle taken from the context must be released before the runtime is
      // disposed; JS_FreeRuntime asserts that no object value remains anchored.
      handler.dispose();
    }
    if (outcome.ok) {
      port.postMessage({ type: 'invocation', id: message.id, result: outcome.result });
      return;
    }
    port.postMessage({
      type: 'invocation_error',
      id: message.id,
      code: outcome.code,
      trapClass: outcome.trapClass,
    });
    completed = false;
    disposeVm();
    port.close();
  }

  /** @type {QuickJSWASMModule} */
  const quickjs = await newQuickJSWASMModuleFromVariant(variant);
  runtime = quickjs.newRuntime();
  runtime.setMemoryLimit(data.memoryBytes);
  runtime.setMaxStackSize(Math.max(262_144, Math.min(2_097_152, Math.floor(data.memoryBytes / 4))));
  runtime.setInterruptHandler(() => {
    interruptTicks += 1;
    if (interruptTicks > data.fuelPerCall) {
      interrupted = true;
      return true;
    }
    return false;
  });
  context = runtime.newContext();

  const requestHandle = context.newFunction('membraneRequest', (payloadHandle) => {
    if (context === null) {
      throw new Error('QuickJS context is not initialized');
    }
    if (context.typeof(payloadHandle) !== 'string') {
      throw new Error('membraneRequest requires one JSON string');
    }
    const payload = context.getString(payloadHandle);
    const response = bridgeRequest(payload);
    return context.newString(response);
  });
  context.setProp(context.global, 'membraneRequest', requestHandle);
  requestHandle.dispose();

  port.postMessage({ type: 'ready' });

  port.on('message', (message) => {
    if (typeof message !== 'object' || message === null) {
      return;
    }
    const record = /** @type {{ type?: unknown }} */ (message);
    if (record.type === 'invoke') {
      if (data.persistent === true && completed && !running) {
        invokeGuest(/** @type {PersistentInvocation} */ (record));
      }
      return;
    }
    if (completed || running) {
      return;
    }
    if (record.type !== 'run') {
      return;
    }
    running = true;
    let keepRuntime = false;
    try {
      resetFuelBudget();
      const result = /** @type {QuickJSContext} */ (context).evalCode(data.source, 'guest.mjs');
      if (result.error !== undefined) {
        const errorHandle = result.error;
        const description = describeQuickJSError(
          /** @type {QuickJSContext} */ (context),
          errorHandle,
        );
        errorHandle.dispose();
        throw new Error(description);
      }
      result.value.dispose();
      completed = true;
      keepRuntime = data.persistent === true;
      port.postMessage({ type: 'complete' });
    } catch (error) {
      completed = true;
      if (interrupted) {
        port.postMessage({ type: 'trap', trapClass: 'fuel' });
      } else {
        const failure = classifyGuestFailure(error);
        port.postMessage({ type: 'trap', trapClass: failure.trapClass });
      }
    } finally {
      running = false;
      if (!keepRuntime) {
        completed = false;
        disposeVm();
        port.close();
      }
    }
  });
}

boot().catch((error) => {
  port.postMessage({
    type: 'init_error',
    message: error instanceof Error ? error.message : 'QuickJS worker initialization failed',
  });
  port.close();
});
