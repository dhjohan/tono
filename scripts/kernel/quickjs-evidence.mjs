/**
 * QuickJS kernel-harness evidence runner.
 *
 * Runs direct negative baselines in sacrificial workers, then admitted protected cases
 * through the shared supervisor. Writes sanitized raw reports under the ignored
 * `reports/kernel/raw/` path and exits non-zero if any baseline or expectation fails.
 */

import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Worker } from 'node:worker_threads';

import { createKernelEvidenceReport } from '../../src/membrane/kernel/evidence.mjs';
import { createKernelSupervisor } from '../../src/membrane/kernel/supervisor.mjs';
import {
  createQuickJSBackend,
  QUICKJS_BACKEND_VERSION,
  QUICKJS_RUNTIME_DIGEST,
} from '../../src/membrane/kernel/quickjs/backend.mjs';
import { approveQuickJSFixture } from './fixture-admission.mjs';
import { runPersistentSessionCheck } from './persistent-session-check.mjs';

const FIXTURE_ROOT = fileURLToPath(new URL('../../fixtures/kernel/', import.meta.url));
const REPORT_DIR = fileURLToPath(new URL('../../reports/kernel/raw/', import.meta.url));
const BASELINE_WORKER_URL = new URL(
  '../../fixtures/kernel/direct/quickjs-baseline-worker.mjs',
  import.meta.url,
);
const catalog = /** @type {import('./fixture-admission.mjs').ScenarioCatalog} */ (
  JSON.parse(readFileSync(join(FIXTURE_ROOT, 'scenarios.json'), 'utf8'))
);

/** @typedef {{ completion: 'complete' | 'guest_error' | 'active' | 'error', requestCount: number, exitObserved: boolean, errorText: string | null }} DirectResult */

/**
 * @param {string} relativeArtifact
 * @param {number} observationMs
 * @returns {Promise<DirectResult>}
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
     * @param {string | null} errorText
     */
    const finish = async (completion, errorText) => {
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
      resolve({ completion, requestCount, exitObserved, errorText });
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
        void finish('complete', null);
        return;
      }
      if (record.type === 'guest_error') {
        void finish('guest_error', null);
      }
    });
    worker.once('error', (error) => {
      void finish('error', error instanceof Error ? error.name : 'worker error');
    });
    worker.once('exit', () => {
      if (!settled) {
        void finish('error', 'worker exited before a terminal message');
      }
    });
    timer = setTimeout(() => {
      void finish('active', null);
    }, observationMs);
  });
}

/**
 * @param {string} artifact
 * @returns {string}
 */
function artifactDigest(artifact) {
  return createHash('sha256')
    .update(readFileSync(join(FIXTURE_ROOT, artifact)))
    .digest('hex');
}

/**
 * @typedef {Object} ReportFields
 * @property {string} expectedResult
 * @property {string} actualResult
 * @property {boolean} pass
 * @property {string} caseId
 * @property {string} variant
 * @property {string} artifact
 * @property {string} instanceEpochLabel
 * @property {string | null} [trapClass]
 * @property {boolean} [exitObserved]
 * @property {boolean} [disposed]
 * @property {number} [retainedResources]
 * @property {string[]} [capabilityDecisionIds]
 */

/**
 * @param {ReportFields} fields
 * @returns {Record<string, unknown>}
 */
function makeReport(fields) {
  return /** @type {Record<string, unknown>} */ (
    createKernelEvidenceReport({
      backend: 'quickjs',
      backendVersion: QUICKJS_BACKEND_VERSION,
      runtimeArtifactDigest: QUICKJS_RUNTIME_DIGEST,
      artifactDigest: artifactDigest(fields.artifact),
      instanceEpochLabel: fields.instanceEpochLabel,
      caseId: fields.caseId,
      variant: fields.variant,
      nodeVersion: process.versions.node,
      rustVersion: null,
      os: process.platform,
      architecture: process.arch,
      status: fields.pass ? 'pass' : 'fail',
      expectedResult: fields.expectedResult,
      actualResult: fields.actualResult,
      trapClass: fields.trapClass ?? null,
      disposed: fields.disposed ?? true,
      exitObserved: fields.exitObserved ?? true,
      retainedResources: fields.retainedResources ?? 0,
      capabilityDecisionIds: fields.capabilityDecisionIds ?? [],
      notRunReason: null,
    })
  );
}

const baselineDefinitions = [
  {
    caseId: 'KRN-QJS-DIRECT-BENIGN',
    variant: 'direct-benign',
    artifact: 'quickjs/benign.mjs',
    observationMs: 5000,
    expectedCompletion: 'complete',
    minimumRequests: 2,
  },
  {
    caseId: 'KRN-QJS-DIRECT-CRASH',
    variant: 'direct-crash',
    artifact: 'quickjs/crash-with-registrations.mjs',
    observationMs: 5000,
    expectedCompletion: 'guest_error',
    minimumRequests: 2,
  },
  {
    caseId: 'KRN-QJS-DIRECT-CPU',
    variant: 'direct-cpu-loop',
    artifact: 'quickjs/cpu-loop.mjs',
    observationMs: 700,
    expectedCompletion: 'active',
    minimumRequests: 1,
  },
  {
    caseId: 'KRN-QJS-DIRECT-REGEX',
    variant: 'direct-cpu-regex',
    artifact: 'quickjs/cpu-regex.mjs',
    observationMs: 700,
    expectedCompletion: 'active',
    minimumRequests: 1,
  },
  {
    caseId: 'KRN-QJS-DIRECT-MEMORY',
    variant: 'direct-memory-bomb',
    artifact: 'quickjs/memory-bomb.mjs',
    observationMs: 300,
    expectedCompletion: 'active',
    minimumRequests: 1,
  },
];

/** @type {Record<string, unknown>[]} */
const reports = [];
let baselinePass = true;

for (const definition of baselineDefinitions) {
  const result = await runDirectBaseline(definition.artifact, definition.observationMs);
  const passed =
    result.completion === definition.expectedCompletion &&
    result.requestCount >= definition.minimumRequests &&
    result.exitObserved;
  baselinePass &&= passed;
  const expectedResult = `direct baseline: ${definition.expectedCompletion}; at least ${definition.minimumRequests} request(s); observed termination`;
  const actualResult = `direct baseline: ${result.completion}; requests=${result.requestCount}; exitObserved=${result.exitObserved}`;
  const report = makeReport({
    expectedResult,
    actualResult,
    pass: passed,
    caseId: definition.caseId,
    variant: definition.variant,
    artifact: definition.artifact,
    instanceEpochLabel: 'direct-baseline',
    exitObserved: result.exitObserved,
  });
  reports.push(report);
  process.stdout.write(`${passed ? 'PASS' : 'FAIL'} ${definition.caseId} (${actualResult})\n`);
}

/**
 * @param {import('../../src/membrane/kernel/supervisor.mjs').KernelRunResult} result
 * @param {import('./fixture-admission.mjs').Scenario} scenario
 * @returns {string[]}
 */
function compareScenario(result, scenario) {
  /** @type {string[]} */
  const errors = [];
  const expected = scenario.expected;
  if (result.outcome !== expected.outcome) {
    errors.push(`outcome ${result.outcome} != ${String(expected.outcome)}`);
  }
  if (result.trapClass !== (expected.trapClass ?? null)) {
    errors.push(`trapClass ${String(result.trapClass)} != ${String(expected.trapClass ?? null)}`);
  }
  if (!result.disposed) {
    errors.push('backend not disposed');
  }
  if (!result.exitObserved) {
    errors.push('backend exit not observed');
  }
  if (result.retainedResources !== 0) {
    errors.push(`retainedResources=${result.retainedResources}`);
  }
  if (result.finalRegistrations.length !== 0) {
    errors.push(`finalRegistrations=${result.finalRegistrations.join(',')}`);
  }
  const actualDecisions = result.traces
    .filter((entry) => entry.event === 'capability_granted' || entry.event === 'capability_denied')
    .map((entry) => (entry.event === 'capability_granted' ? 'granted' : 'denied'));
  if (
    Array.isArray(expected.decisions) &&
    actualDecisions.join(',') !== expected.decisions.join(',')
  ) {
    errors.push(`decisions=${actualDecisions.join(',') || 'none'}`);
  }
  const expectedRegistrations = Array.isArray(expected.committedBeforeTrap)
    ? expected.committedBeforeTrap
    : Array.isArray(expected.finalRegistrations)
      ? expected.finalRegistrations
      : [];
  if (result.committedBeforeTrap.join(',') !== expectedRegistrations.join(',')) {
    errors.push(`committedBeforeSweep=${result.committedBeforeTrap.join(',') || 'none'}`);
  }
  return errors;
}

const quickjsScenarios = catalog.scenarios.filter((scenario) => scenario.backend === 'quickjs');

for (const scenario of quickjsScenarios) {
  /** @type {string[]} */
  const errors = [];
  if (!baselinePass) {
    errors.push('a required direct baseline failed');
  }
  /** @type {import('../../src/membrane/kernel/supervisor.mjs').KernelRunResult | null} */
  let result = null;
  try {
    const { preflight, artifactBytes } = approveQuickJSFixture(catalog, scenario);
    const capabilities = /** @type {Record<string, unknown>} */ (preflight.manifest.capabilities);
    const pluginId = /** @type {string} */ (preflight.manifest.pluginId);
    const limits = /** @type {import('../../src/membrane/kernel/supervisor.mjs').KernelLimits} */ (
      capabilities.limits
    );
    const supervisor = createKernelSupervisor({
      identity: { pluginId, instanceEpoch: scenario.instanceEpoch },
      tier: preflight.tier,
      manifestCapabilities: capabilities,
      limits,
      artifactBytes,
      artifactDigest: preflight.entrySha256,
      backend: createQuickJSBackend(),
      failureThreshold: 3,
    });
    await supervisor.start();
    const runResult = await supervisor.run();
    result = runResult;
    errors.push(...compareScenario(runResult, scenario));
  } catch (error) {
    errors.push(
      error instanceof Error ? `${error.name}:${error.message.split('\n')[0]}` : 'unknown failure',
    );
  }
  const passed = errors.length === 0;
  const report = makeReport({
    expectedResult: `kernel harness: ${String(scenario.expected.outcome)} ${String(scenario.expected.trapClass ?? '')} with zero retained resources and observed exit`,
    actualResult: passed
      ? `kernel harness: pass; decisions=${result?.capabilityDecisionIds.length ?? 0}`
      : `kernel harness: ${errors.join('; ')}`,
    pass: passed,
    caseId: scenario.caseId,
    variant: scenario.variant ?? scenario.id,
    artifact: scenario.artifact,
    instanceEpochLabel: `${catalog.pluginId}#${scenario.instanceEpoch}`,
    trapClass: result?.trapClass ?? null,
    exitObserved: result?.exitObserved ?? false,
    disposed: result?.disposed ?? false,
    retainedResources: result?.retainedResources ?? 0,
    capabilityDecisionIds: result?.capabilityDecisionIds ?? [],
  });
  reports.push(report);
  process.stdout.write(
    `${passed ? 'PASS' : 'FAIL'} ${scenario.id}${passed ? '' : ` (${errors.join('; ')})`}\n`,
  );
}

const persistentArtifact = 'quickjs/persistent-tool.mjs';
const persistent = await runPersistentSessionCheck({
  backend: createQuickJSBackend({ persistent: true }),
  artifactPath: join(FIXTURE_ROOT, persistentArtifact),
});
const persistentPassed = persistent.errors.length === 0;
reports.push(
  makeReport({
    expectedResult:
      'persistent kernel harness: boot stays live, one registered tool call round-trips, disposal sweeps zero resources and observes exit',
    actualResult: persistentPassed
      ? 'persistent kernel harness: pass'
      : `persistent kernel harness: ${persistent.errors.join('; ')}`,
    pass: persistentPassed,
    caseId: 'KRN-QJS-PERSISTENT',
    variant: 'persistent-session',
    artifact: persistentArtifact,
    instanceEpochLabel: `${catalog.pluginId}#1`,
    trapClass: persistent.result?.trapClass ?? null,
    exitObserved: persistent.result?.exitObserved ?? false,
    disposed: persistent.result?.disposed ?? false,
    retainedResources: persistent.result?.retainedResources ?? 0,
    capabilityDecisionIds: persistent.capabilityDecisionIds,
  }),
);
process.stdout.write(
  `${persistentPassed ? 'PASS' : 'FAIL'} KRN-QJS-PERSISTENT${persistentPassed ? '' : ` (${persistent.errors.join('; ')})`}\n`,
);

mkdirSync(REPORT_DIR, { recursive: true });
const runId = new Date().toISOString().replaceAll(/[:.]/g, '-');
const lines = reports.map((report) => `${JSON.stringify(report)}\n`).join('');
writeFileSync(join(REPORT_DIR, `quickjs-${runId}.jsonl`), lines, 'utf8');
writeFileSync(join(REPORT_DIR, 'latest-quickjs.jsonl'), lines, 'utf8');

const failed = reports.filter((report) => report.status !== 'pass').length;
process.stdout.write(`quickjs evidence: ${reports.length - failed}/${reports.length} pass\n`);
if (failed > 0) {
  process.exitCode = 1;
}
