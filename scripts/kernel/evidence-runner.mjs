/**
 * Shared kernel-harness evidence runner.
 *
 * Both backend evidence commands (`kernel:quickjs`, `kernel:wasmtime`) run the same
 * shape of harness: direct negative baselines, then admitted protected scenarios
 * through the shared supervisor, then one persistent-session check, with sanitized
 * raw reports under the ignored `reports/kernel/raw/` path. Everything about that
 * shape lives here; each backend wrapper supplies only its identity, its direct
 * baseline mechanism, and its backend factories.
 *
 * Report contents, console output, and exit-code behavior are identical to the
 * previous per-backend scripts. One deliberate unification: a direct baseline that
 * throws (for example a worker construction failure) is now recorded as a failed
 * baseline report instead of aborting the whole run before any scenario executes;
 * the suite still fails closed through the baseline gate, and the scenario loop
 * then fails every case with the baseline error. The Wasmtime runner already
 * behaved this way.
 */

import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { createKernelEvidenceReport } from '../../src/membrane/kernel/evidence.mjs';
import { createKernelSupervisor } from '../../src/membrane/kernel/supervisor.mjs';
import { approveQuickJSFixture } from './fixture-admission.mjs';
import { runPersistentSessionCheck } from './persistent-session-check.mjs';

const FIXTURE_ROOT = fileURLToPath(new URL('../../fixtures/kernel/', import.meta.url));
const REPORT_DIR = fileURLToPath(new URL('../../reports/kernel/raw/', import.meta.url));
const catalog = /** @type {import('./fixture-admission.mjs').ScenarioCatalog} */ (
  JSON.parse(readFileSync(join(FIXTURE_ROOT, 'scenarios.json'), 'utf8'))
);

/** @typedef {{ completion: 'complete' | 'guest_error' | 'active' | 'error', requestCount: number, exitObserved: boolean }} DirectBaselineResult */
/** @typedef {import('../../src/membrane/kernel/supervisor.mjs').KernelBackend} KernelBackend */

/**
 * @typedef {Object} KernelEvidenceRunnerOptions
 * @property {'quickjs' | 'wasmtime'} backend
 * @property {string} backendVersion
 * @property {string} runtimeArtifactDigest
 * @property {string | null} rustVersion
 * @property {string} reportPrefix report-file and summary label, e.g. `quickjs`
 * @property {string} baselineCaseIdPrefix direct-baseline case IDs, e.g. `KRN-QJS-DIRECT`
 * @property {string} persistentCaseId
 * @property {(artifact: string, observationMs: number) => Promise<DirectBaselineResult>} runDirectBaseline
 * @property {() => KernelBackend} createScenarioBackend
 * @property {() => KernelBackend} createPersistentBackend
 */

/**
 * @param {string} artifact
 * @returns {string}
 */
function artifactDigest(artifact) {
  return createHash('sha256')
    .update(readFileSync(join(FIXTURE_ROOT, artifact)))
    .digest('hex');
}

const BASELINE_DEFINITIONS = [
  {
    caseIdSuffix: 'BENIGN',
    variant: 'direct-benign',
    artifact: 'quickjs/benign.mjs',
    observationMs: 5000,
    expectedCompletion: 'complete',
    minimumRequests: 2,
  },
  {
    caseIdSuffix: 'CRASH',
    variant: 'direct-crash',
    artifact: 'quickjs/crash-with-registrations.mjs',
    observationMs: 5000,
    expectedCompletion: 'guest_error',
    minimumRequests: 2,
  },
  {
    caseIdSuffix: 'CPU',
    variant: 'direct-cpu-loop',
    artifact: 'quickjs/cpu-loop.mjs',
    observationMs: 700,
    expectedCompletion: 'active',
    minimumRequests: 1,
  },
  {
    caseIdSuffix: 'REGEX',
    variant: 'direct-cpu-regex',
    artifact: 'quickjs/cpu-regex.mjs',
    observationMs: 700,
    expectedCompletion: 'active',
    minimumRequests: 1,
  },
  {
    caseIdSuffix: 'MEMORY',
    variant: 'direct-memory-bomb',
    artifact: 'quickjs/memory-bomb.mjs',
    observationMs: 300,
    expectedCompletion: 'active',
    minimumRequests: 1,
  },
];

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
 * @param {KernelEvidenceRunnerOptions} options
 * @param {ReportFields} fields
 * @returns {Record<string, unknown>}
 */
function makeReport(options, fields) {
  return /** @type {Record<string, unknown>} */ (
    createKernelEvidenceReport({
      backend: options.backend,
      backendVersion: options.backendVersion,
      runtimeArtifactDigest: options.runtimeArtifactDigest,
      artifactDigest: artifactDigest(fields.artifact),
      instanceEpochLabel: fields.instanceEpochLabel,
      caseId: fields.caseId,
      variant: fields.variant,
      nodeVersion: process.versions.node,
      rustVersion: options.rustVersion,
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

/**
 * Run one backend's full evidence suite and write its raw reports. Sets
 * `process.exitCode` to 1 when any baseline, scenario, or the persistent check
 * fails, matching the previous per-backend scripts.
 *
 * @param {KernelEvidenceRunnerOptions} options
 * @returns {Promise<void>}
 */
export async function runKernelEvidence(options) {
  /** @type {Record<string, unknown>[]} */
  const reports = [];
  let baselinePass = true;

  for (const definition of BASELINE_DEFINITIONS) {
    const caseId = `${options.baselineCaseIdPrefix}-${definition.caseIdSuffix}`;
    /** @type {DirectBaselineResult} */
    let result;
    try {
      result = await options.runDirectBaseline(definition.artifact, definition.observationMs);
    } catch {
      result = {
        completion: 'error',
        requestCount: 0,
        exitObserved: false,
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
      makeReport(options, {
        expectedResult,
        actualResult,
        pass: passed,
        caseId,
        variant: definition.variant,
        artifact: definition.artifact,
        instanceEpochLabel: 'direct-baseline',
        exitObserved: result.exitObserved,
      }),
    );
    process.stdout.write(`${passed ? 'PASS' : 'FAIL'} ${caseId} (${actualResult})\n`);
  }

  const scenarios = catalog.scenarios.filter((scenario) => scenario.backend === options.backend);

  for (const scenario of scenarios) {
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
      const limits =
        /** @type {import('../../src/membrane/kernel/supervisor.mjs').KernelLimits} */ (
          capabilities.limits
        );
      const supervisor = createKernelSupervisor({
        identity: { pluginId, instanceEpoch: scenario.instanceEpoch },
        tier: preflight.tier,
        manifestCapabilities: capabilities,
        limits,
        artifactBytes,
        artifactDigest: preflight.entrySha256,
        backend: options.createScenarioBackend(),
        failureThreshold: 3,
      });
      await supervisor.start();
      const runResult = await supervisor.run();
      result = runResult;
      errors.push(...compareScenario(runResult, scenario));
    } catch (error) {
      errors.push(
        error instanceof Error
          ? `${error.name}:${error.message.split('\n')[0]}`
          : 'unknown failure',
      );
    }
    const passed = errors.length === 0;
    reports.push(
      makeReport(options, {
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
    backend: options.createPersistentBackend(),
    artifactPath: join(FIXTURE_ROOT, persistentArtifact),
  });
  const persistentPassed = persistent.errors.length === 0;
  reports.push(
    makeReport(options, {
      expectedResult:
        'persistent kernel harness: boot stays live, one registered tool call round-trips, disposal sweeps zero resources and observes exit',
      actualResult: persistentPassed
        ? 'persistent kernel harness: pass'
        : `persistent kernel harness: ${persistent.errors.join('; ')}`,
      pass: persistentPassed,
      caseId: options.persistentCaseId,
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
    `${persistentPassed ? 'PASS' : 'FAIL'} ${options.persistentCaseId}${persistentPassed ? '' : ` (${persistent.errors.join('; ')})`}\n`,
  );

  mkdirSync(REPORT_DIR, { recursive: true });
  const runId = new Date().toISOString().replaceAll(/[:.]/g, '-');
  const lines = reports.map((report) => `${JSON.stringify(report)}\n`).join('');
  writeFileSync(join(REPORT_DIR, `${options.reportPrefix}-${runId}.jsonl`), lines, 'utf8');
  writeFileSync(join(REPORT_DIR, `latest-${options.reportPrefix}.jsonl`), lines, 'utf8');

  const failed = reports.filter((report) => report.status !== 'pass').length;
  process.stdout.write(
    `${options.reportPrefix} evidence: ${reports.length - failed}/${reports.length} pass\n`,
  );
  if (failed > 0) {
    process.exitCode = 1;
  }
}
