/**
 * Wasmtime kernel-harness evidence runner.
 *
 * Builds the pinned daemon, runs direct negative baselines without supervisor limits,
 * then delegates to the shared evidence runner for admitted protected cases through
 * the Wasmtime daemon and QuickJS-WASI reactor. Raw reports stay under the ignored
 * `reports/kernel/raw/` path.
 */

import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  createWasmtimeBackend,
  WASMTIME_BACKEND_VERSION,
  WASMTIME_RUNTIME_DIGEST,
} from '../../src/membrane/kernel/wasmtime/backend.mjs';
import { ensureWasmtimeDaemon, rustVersion } from './build-wasmtime.mjs';
import { runKernelEvidence } from './evidence-runner.mjs';

const FIXTURE_ROOT = fileURLToPath(new URL('../../fixtures/kernel/', import.meta.url));

/** @typedef {import('./evidence-runner.mjs').DirectBaselineResult} DirectBaselineResult */

/**
 * @param {string} daemonPath
 * @param {string} artifact
 * @param {number} observationMs
 * @returns {Promise<DirectBaselineResult>}
 */
async function runDirectBaseline(daemonPath, artifact, observationMs) {
  const artifactBytes = new Uint8Array(readFileSync(join(FIXTURE_ROOT, artifact)));
  const artifactDigest = createHash('sha256').update(artifactBytes).digest('hex');
  let requestCount = 0;
  const backend = createWasmtimeBackend({ daemonPath, baseline: true });
  await backend.start({
    instanceId: `direct-${artifact.replaceAll('/', '-')}`,
    pluginId: 'kernel-fixture',
    instanceEpoch: 1,
    artifactBytes,
    artifactDigest,
    limits: {
      memoryBytes: 8 * 1024 * 1024,
      initTimeoutMs: 10_000,
      callTimeoutMs: 10_000,
      fuelPerCall: 50_000_000,
      maxInflightHostCalls: 4,
    },
    onRequest: async () => {
      requestCount += 1;
      return '{"decision":"granted","decisionId":"dec-0000000000000001","scope":"direct baseline"}';
    },
  });
  const runPromise = backend.run();
  const observation = await Promise.race([
    runPromise.then((result) => ({ type: /** @type {const} */ ('terminal'), result })),
    new Promise((resolve) =>
      setTimeout(() => resolve({ type: /** @type {const} */ ('active') }), observationMs),
    ),
  ]);
  /** @type {DirectBaselineResult['completion']} */
  let completion;
  if (observation.type === 'active') {
    completion = 'active';
  } else if (observation.result.outcome === 'complete') {
    completion = 'complete';
  } else if (observation.result.outcome === 'trap' && observation.result.trapClass === 'guest') {
    completion = 'guest_error';
  } else {
    completion = 'error';
  }
  runPromise.catch(() => undefined);
  const cleanup = await backend.dispose('baseline_complete');
  return {
    completion,
    requestCount,
    exitObserved: cleanup.exitObserved,
  };
}

/** @type {string} */
let daemonPath;
try {
  daemonPath = ensureWasmtimeDaemon();
} catch (error) {
  process.stderr.write(
    `wasmtime evidence build failed: ${error instanceof Error ? error.message : 'unknown error'}\n`,
  );
  process.exit(1);
}

await runKernelEvidence({
  backend: 'wasmtime',
  backendVersion: WASMTIME_BACKEND_VERSION,
  runtimeArtifactDigest: WASMTIME_RUNTIME_DIGEST,
  rustVersion: rustVersion(),
  reportPrefix: 'wasmtime',
  baselineCaseIdPrefix: 'KRN-WASM-DIRECT',
  persistentCaseId: 'KRN-WASM-PERSISTENT',
  runDirectBaseline: (artifact, observationMs) =>
    runDirectBaseline(daemonPath, artifact, observationMs),
  createScenarioBackend: () => createWasmtimeBackend({ daemonPath }),
  createPersistentBackend: () => createWasmtimeBackend({ daemonPath, persistent: true }),
});
