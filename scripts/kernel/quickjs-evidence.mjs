/**
 * QuickJS kernel-harness evidence runner.
 *
 * Runs direct negative baselines in sacrificial workers without supervisor limits,
 * then delegates to the shared evidence runner for admitted protected cases and the
 * persistent-session check. Raw reports stay under the ignored
 * `reports/kernel/raw/` path.
 */

import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Worker } from 'node:worker_threads';

import {
  createQuickJSBackend,
  QUICKJS_BACKEND_VERSION,
  QUICKJS_RUNTIME_DIGEST,
} from '../../src/membrane/kernel/quickjs/backend.mjs';
import { runKernelEvidence } from './evidence-runner.mjs';

const FIXTURE_ROOT = fileURLToPath(new URL('../../fixtures/kernel/', import.meta.url));
const BASELINE_WORKER_URL = new URL(
  '../../fixtures/kernel/direct/quickjs-baseline-worker.mjs',
  import.meta.url,
);

/** @typedef {import('./evidence-runner.mjs').DirectBaselineResult} DirectBaselineResult */

/**
 * @param {string} relativeArtifact
 * @param {number} observationMs
 * @returns {Promise<DirectBaselineResult>}
 */
async function runDirectBaseline(relativeArtifact, observationMs) {
  const fixturePath = join(FIXTURE_ROOT, relativeArtifact);
  const source = readFileSync(fixturePath, 'utf8');
  const worker = new Worker(BASELINE_WORKER_URL, {
    workerData: { source },
    resourceLimits: { maxOldGenerationSizeMb: 64, maxYoungGenerationSizeMb: 16, stackSizeMb: 4 },
    name: `membrane-direct-baseline-${relativeArtifact}`,
  });

  return new Promise((resolve) => {
    let requestCount = 0;
    let settled = false;
    /** @type {ReturnType<typeof setTimeout> | null} */
    let timer = null;

    /**
     * @param {'complete' | 'guest_error' | 'active' | 'error'} completion
     */
    const finish = async (completion) => {
      if (settled) {
        return;
      }
      settled = true;
      if (timer !== null) {
        clearTimeout(timer);
      }
      const exitPromise = new Promise((exitResolve) => {
        const exitTimer = setTimeout(() => exitResolve(false), 3000);
        worker.once('exit', () => {
          clearTimeout(exitTimer);
          exitResolve(true);
        });
      });
      await worker.terminate();
      const exitObserved = await exitPromise;
      resolve({ completion, requestCount, exitObserved });
    };

    worker.on('message', (message) => {
      if (typeof message !== 'object' || message === null) {
        return;
      }
      const record = /** @type {Record<string, unknown>} */ (message);
      if (record.type === 'request') {
        requestCount += 1;
        return;
      }
      if (record.type === 'complete') {
        void finish('complete');
        return;
      }
      if (record.type === 'guest_error') {
        void finish('guest_error');
      }
    });
    worker.once('error', () => {
      void finish('error');
    });
    worker.once('exit', () => {
      if (!settled) {
        void finish('error');
      }
    });
    timer = setTimeout(() => {
      void finish('active');
    }, observationMs);
  });
}

await runKernelEvidence({
  backend: 'quickjs',
  backendVersion: QUICKJS_BACKEND_VERSION,
  runtimeArtifactDigest: QUICKJS_RUNTIME_DIGEST,
  rustVersion: null,
  reportPrefix: 'quickjs',
  baselineCaseIdPrefix: 'KRN-QJS-DIRECT',
  persistentCaseId: 'KRN-QJS-PERSISTENT',
  runDirectBaseline,
  createScenarioBackend: () => createQuickJSBackend(),
  createPersistentBackend: () => createQuickJSBackend({ persistent: true }),
});
