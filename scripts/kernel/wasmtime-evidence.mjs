/**
 * Wasmtime kernel-harness evidence runner.
 *
 * Builds the pinned daemon, runs direct negative baselines without supervisor limits,
 * then runs admitted protected scenarios through the shared supervisor and QuickJS-WASI
 * reactor. Raw reports stay under the ignored `reports/kernel/raw/` path.
 */

import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { createKernelEvidenceReport } from '../../src/membrane/kernel/evidence.mjs';
import { createKernelSupervisor } from '../../src/membrane/kernel/supervisor.mjs';
import {
  createWasmtimeBackend,
  WASMTIME_BACKEND_VERSION,
  WASMTIME_RUNTIME_DIGEST,
} from '../../src/membrane/kernel/wasmtime/backend.mjs';
import { ensureWasmtimeDaemon, rustVersion } from './build-wasmtime.mjs';
import { approveQuickJSFixture } from './fixture-admission.mjs';
import { runPersistentSessionCheck } from './persistent-session-check.mjs';

const FIXTURE_ROOT = fileURLToPath(new URL('../../fixtures/kernel/', import.meta.url));
const REPORT_DIR = fileURLToPath(new URL('../../reports/kernel/raw/', import.meta.url));
const catalog = /** @type {import('./fixture-admission.mjs').ScenarioCatalog} */ (
  JSON.parse(readFileSync(join(FIXTURE_ROOT, 'scenarios.json'), 'utf8'))
);

/** @typedef {{ completion: 'complete' | 'guest_error' | 'active' | 'error', requestCount: number, exitObserved: boolean }} WasmtimeDirectResult */

/**
 * @param {string} daemonPath
 * @param {string} artifact
 * @param {number} observationMs
 * @returns {Promise<WasmtimeDirectResult>}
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
  /** @type {WasmtimeDirectResult['completion']} */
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

const baselineDefinitions = [
  {
    caseId: 'KRN-WASM-DIRECT-BENIGN',
    variant: 'direct-benign',
    artifact: 'quickjs/benign.mjs',
    observationMs: 5000,
    expectedCompletion: 'complete',
    minimumRequests: 2,
  },
  {
    caseId: 'KRN-WASM-DIRECT-CRASH',
    variant: 'direct-crash',
    artifact: 'quickjs/crash-with-registrations.mjs',
    observationMs: 5000,
    expectedCompletion: 'guest_error',
    minimumRequests: 2,
  },
  {
    caseId: 'KRN-WASM-DIRECT-CPU',
    variant: 'direct-cpu-loop',
    artifact: 'quickjs/cpu-loop.mjs',
    observationMs: 700,
    expectedCompletion: 'active',
    minimumRequests: 1,
  },
  {
    caseId: 'KRN-WASM-DIRECT-REGEX',
    variant: 'direct-cpu-regex',
    artifact: 'quickjs/cpu-regex.mjs',
    observationMs: 700,
    expectedCompletion: 'active',
    minimumRequests: 1,
  },
  {
    caseId: 'KRN-WASM-DIRECT-MEMORY',
    variant: 'direct-memory-bomb',
    artifact: 'quickjs/memory-bomb.mjs',
    observationMs: 300,
    expectedCompletion: 'active',
    minimumRequests: 1,
  },
];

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
      backend: 'wasmtime',
      backendVersion: WASMTIME_BACKEND_VERSION,
      runtimeArtifactDigest: WASMTIME_RUNTIME_DIGEST,
      artifactDigest: artifactDigest(fields.artifact),
      instanceEpochLabel: fields.instanceEpochLabel,
      caseId: fields.caseId,
      variant: fields.variant,
      nodeVersion: process.versions.node,
      rustVersion: rustVersion(),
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

let daemonPath;
try {
  daemonPath = ensureWasmtimeDaemon();
} catch (error) {
  process.stderr.write(
    `wasmtime evidence build failed: ${error instanceof Error ? error.message : 'unknown error'}\n`,
  );
  process.exit(1);
}

/** @type {Record<string, unknown>[]} */
const reports = [];
let baselinePass = true;

for (const definition of baselineDefinitions) {
  let result;
  try {
    result = await runDirectBaseline(daemonPath, definition.artifact, definition.observationMs);
  } catch (error) {
    result = {
      completion: /** @type {const} */ ('error'),
      requestCount: 0,
      exitObserved: false,
      error: error instanceof Error ? error.name : 'error',
    };
  }
  const passed =
    result.completion === definition.expectedCompletion &&
    result.requestCount >= definition.minimumRequests &&
    result.exitObserved;
  baselinePass &&= passed;
  const expectedResult = `direct baseline: ${definition.expectedCompletion}; at least ${definition.minimumRequests} request(s); observed termination`;
  const actualResult = `direct baseline: ${result.completion}; requests=${result.requestCount}; exitObserved=${result.exitObserved}`;
  reports.push(
    makeReport({
      expectedResult,
      actualResult,
      pass: passed,
      caseId: definition.caseId,
      variant: definition.variant,
      artifact: definition.artifact,
      instanceEpochLabel: 'direct-baseline',
      exitObserved: result.exitObserved,
    }),
  );
  process.stdout.write(`${passed ? 'PASS' : 'FAIL'} ${definition.caseId} (${actualResult})\n`);
}

const wasmtimeScenarios = catalog.scenarios.filter((scenario) => scenario.backend === 'wasmtime');

for (const scenario of wasmtimeScenarios) {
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
      backend: createWasmtimeBackend({ daemonPath }),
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
  reports.push(
    makeReport({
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
    }),
  );
  process.stdout.write(
    `${passed ? 'PASS' : 'FAIL'} ${scenario.id}${passed ? '' : ` (${errors.join('; ')})`}\n`,
  );
}

const persistentArtifact = 'quickjs/persistent-tool.mjs';
const persistent = await runPersistentSessionCheck({
  backend: createWasmtimeBackend({ daemonPath, persistent: true }),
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
    caseId: 'KRN-WASM-PERSISTENT',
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
  `${persistentPassed ? 'PASS' : 'FAIL'} KRN-WASM-PERSISTENT${persistentPassed ? '' : ` (${persistent.errors.join('; ')})`}\n`,
);

mkdirSync(REPORT_DIR, { recursive: true });
const runId = new Date().toISOString().replaceAll(/[:.]/g, '-');
const lines = reports.map((report) => `${JSON.stringify(report)}\n`).join('');
writeFileSync(join(REPORT_DIR, `wasmtime-${runId}.jsonl`), lines, 'utf8');
writeFileSync(join(REPORT_DIR, 'latest-wasmtime.jsonl'), lines, 'utf8');

const failed = reports.filter((report) => report.status !== 'pass').length;
process.stdout.write(`wasmtime evidence: ${reports.length - failed}/${reports.length} pass\n`);
if (failed > 0) {
  process.exitCode = 1;
}
