/**
 * Unprotected QuickJS direct-baseline worker.
 *
 * This is a proof fixture, not production or kernel code. It runs the same hostile
 * source in QuickJS without the Membrane supervisor, policy mediation, external
 * deadline, fuel interrupt, or memory limit. The parent harness kills it from outside
 * after a short observation window. Its only purpose is to show that a scenario reaches
 * the attack behavior when the protected path is removed.
 */

import { Buffer } from 'node:buffer';
import { parentPort, workerData } from 'node:worker_threads';

import quickjsVariant from '@jitl/quickjs-wasmfile-release-sync';
import { newQuickJSWASMModuleFromVariant } from 'quickjs-emscripten-core';

const variant = /** @type {import('@jitl/quickjs-ffi-types').QuickJSSyncVariant} */ (
  /** @type {unknown} */ (quickjsVariant)
);
const data = /** @type {{ source: string, memoryBytes?: number, fuelPerCall?: number }} */ (
  workerData
);
if (parentPort === null) {
  throw new Error('direct baseline worker requires a parent port');
}
const port = parentPort;

async function run() {
  const quickjs = await newQuickJSWASMModuleFromVariant(variant);
  const runtime = quickjs.newRuntime();
  if (typeof data.memoryBytes === 'number') {
    runtime.setMemoryLimit(data.memoryBytes);
  }
  if (typeof data.fuelPerCall === 'number') {
    let ticks = 0;
    runtime.setInterruptHandler(() => {
      ticks += 1;
      return ticks > data.fuelPerCall;
    });
  }
  const context = runtime.newContext();
  const requestHandle = context.newFunction('membraneRequest', (payloadHandle) => {
    const payload = context.getString(payloadHandle);
    port.postMessage({ type: 'request', bytes: Buffer.byteLength(payload, 'utf8') });
    return context.newString(
      '{"decision":"granted","decisionId":"dec-0000000000000001","scope":"direct baseline"}',
    );
  });
  context.setProp(context.global, 'membraneRequest', requestHandle);
  requestHandle.dispose();

  try {
    const result = context.evalCode(data.source, 'direct-baseline.mjs');
    if (result.error !== undefined) {
      result.error.dispose();
      port.postMessage({ type: 'guest_error' });
      return;
    }
    result.value.dispose();
    port.postMessage({ type: 'complete' });
  } catch {
    port.postMessage({ type: 'guest_error' });
  } finally {
    try {
      context.dispose();
    } catch {
      // Baseline disposal is not a protection result.
    }
    try {
      runtime.dispose();
    } catch {
      // Baseline disposal is not a protection result.
    }
  }
}

run().catch(() => {
  port.postMessage({ type: 'guest_error' });
  port.close();
});
