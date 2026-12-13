/**
 * Cross-kernel parity harness.
 *
 * Runs each paired QuickJS and Wasmtime scenario through the same admission and host
 * supervisor, then compares normalized outcomes, decisions, scopes, effects, trace event
 * sequence, trap class, and disposal state. Generated IDs and timestamps are deliberately
 * excluded from the comparison.
 */

import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { isDeepStrictEqual } from 'node:util';

import { createKernelParityReport } from '../../src/membrane/kernel/evidence.mjs';
import { createKernelSupervisor } from '../../src/membrane/kernel/supervisor.mjs';
import {
  createQuickJSBackend,
  QUICKJS_RUNTIME_DIGEST,
} from '../../src/membrane/kernel/quickjs/backend.mjs';
import {
  createWasmtimeBackend,
  WASMTIME_RUNTIME_DIGEST,
} from '../../src/membrane/kernel/wasmtime/backend.mjs';
import { ensureWasmtimeDaemon, rustVersion } from './build-wasmtime.mjs';
import { approveQuickJSFixture } from './fixture-admission.mjs';

const FIXTURE_ROOT = fileURLToPath(new URL('../../fixtures/kernel/', import.meta.url));
const REPORT_DIR = fileURLToPath(new URL('../../reports/kernel/raw/', import.meta.url));
const catalog = /** @type {import('./fixture-admission.mjs').ScenarioCatalog} */ (
  JSON.parse(readFileSync(join(FIXTURE_ROOT, 'scenarios.json'), 'utf8'))
);

/**
 * @typedef {Object} NormalizedResult
 * @property {string} backend
 * @property {string} outcome
 * @property {string | null} trapClass
 * @property {{ decision: string, scope: string }[]} decisions
 * @property {string[]} traceEvents
 * @property {string[]} committedBeforeTrap
 * @property {string[]} finalRegistrations
 * @property {boolean} disposed
 * @property {boolean} exitObserved
 * @property {number} retainedResources
 * @property {string} runtimeDigest
 * @property {string} artifactDigest
 */

/**
 * @param {'quickjs' | 'wasmtime'} backendName
 * @param {import('./fixture-admission.mjs').Scenario} scenario
 * @param {string} daemonPath
 * @returns {Promise<NormalizedResult>}
 */
async function runOne(backendName, scenario, daemonPath) {
  const { preflight, artifactBytes } = approveQuickJSFixture(catalog, scenario);
  const capabilities = /** @type {Record<string, unknown>} */ (preflight.manifest.capabilities);
  const pluginId = /** @type {string} */ (preflight.manifest.pluginId);
  const limits = /** @type {import('../../src/membrane/kernel/supervisor.mjs').KernelLimits} */ (
    capabilities.limits
  );
  const backend =
    backendName === 'quickjs' ? createQuickJSBackend() : createWasmtimeBackend({ daemonPath });
  const supervisor = createKernelSupervisor({
    identity: { pluginId, instanceEpoch: scenario.instanceEpoch },
    tier: preflight.tier,
    manifestCapabilities: capabilities,
    limits,
    artifactBytes,
    artifactDigest: preflight.entrySha256,
    backend,
    failureThreshold: 3,
  });
  await supervisor.start();
  const result = await supervisor.run();
  const decisions = supervisor.snapshot().decisions.map((entry) => ({
    decision: /** @type {string} */ (entry.decision),
    scope: /** @type {string} */ (entry.scope),
  }));
  return {
    backend: backendName,
    outcome: result.outcome,
    trapClass: result.trapClass,
    decisions,
    traceEvents: result.traces.map((entry) => String(entry.event)),
    committedBeforeTrap: [...result.committedBeforeTrap],
    finalRegistrations: [...result.finalRegistrations],
    disposed: result.disposed,
    exitObserved: result.exitObserved,
    retainedResources: result.retainedResources,
    runtimeDigest: result.runtimeDigest,
    artifactDigest: result.artifactDigest,
  };
}

/**
 * @param {NormalizedResult} left
 * @param {NormalizedResult} right
 * @returns {string[]}
 */
function compareNormalized(left, right) {
  /** @type {string[]} */
  const differences = [];
  /** @type {Array<keyof NormalizedResult>} */
  const keys = [
    'outcome',
    'trapClass',
    'decisions',
    'traceEvents',
    'committedBeforeTrap',
    'finalRegistrations',
    'disposed',
    'exitObserved',
    'retainedResources',
    'artifactDigest',
  ];
  for (const key of keys) {
    if (!isDeepStrictEqual(left[key], right[key])) {
      differences.push(`${key}: ${JSON.stringify(left[key])} != ${JSON.stringify(right[key])}`);
    }
  }
  return differences;
}

/**
 * @param {NormalizedResult} result
 * @param {import('./fixture-admission.mjs').Scenario} scenario
 * @returns {string[]}
 */
function compareExpected(result, scenario) {
  /** @type {string[]} */
  const errors = [];
  if (result.outcome !== scenario.expected.outcome) {
    errors.push(`outcome ${result.outcome} != ${String(scenario.expected.outcome)}`);
  }
  if (result.trapClass !== (scenario.expected.trapClass ?? null)) {
    errors.push(
      `trapClass ${String(result.trapClass)} != ${String(scenario.expected.trapClass ?? null)}`,
    );
  }
  if (!result.disposed || !result.exitObserved) {
    errors.push('backend termination was not fully observed');
  }
  if (result.retainedResources !== 0 || result.finalRegistrations.length !== 0) {
    errors.push('retained resources were reported after sweep');
  }
  return errors;
}

const daemonPath = ensureWasmtimeDaemon();
/** @type {Map<string, import('./fixture-admission.mjs').Scenario[]>} */
const pairs = new Map();
for (const scenario of catalog.scenarios) {
  if (scenario.parityKey === undefined) {
    continue;
  }
  const entries = pairs.get(scenario.parityKey) ?? [];
  entries.push(scenario);
  pairs.set(scenario.parityKey, entries);
}
if (pairs.size < 10) {
  throw new Error('parity corpus is incomplete');
}

/** @type {Record<string, unknown>[]} */
const reports = [];
for (const [pairId, scenarios] of [...pairs.entries()].sort(([left], [right]) =>
  left.localeCompare(right),
)) {
  const quickjsScenario = scenarios.find((scenario) => scenario.backend === 'quickjs');
  const wasmtimeScenario = scenarios.find((scenario) => scenario.backend === 'wasmtime');
  /** @type {string[]} */
  const errors = [];
  let left = null;
  let right = null;
  try {
    if (quickjsScenario === undefined || wasmtimeScenario === undefined) {
      throw new Error('parity pair is missing a backend scenario');
    }
    left = await runOne('quickjs', quickjsScenario, daemonPath);
    right = await runOne('wasmtime', wasmtimeScenario, daemonPath);
    errors.push(...compareExpected(left, quickjsScenario));
    errors.push(...compareExpected(right, wasmtimeScenario));
    errors.push(...compareNormalized(left, right));
  } catch (error) {
    errors.push(error instanceof Error ? error.name : 'unknown failure');
  }
  const passed = errors.length === 0;
  const guestArtifactDigest = createHash('sha256')
    .update(
      readFileSync(
        join(
          FIXTURE_ROOT,
          quickjsScenario?.artifact ?? wasmtimeScenario?.artifact ?? 'quickjs/benign.mjs',
        ),
      ),
    )
    .digest('hex');
  const report = createKernelParityReport({
    pairId,
    leftBackend: 'quickjs',
    rightBackend: 'wasmtime',
    leftRuntimeArtifactDigest: QUICKJS_RUNTIME_DIGEST,
    rightRuntimeArtifactDigest: WASMTIME_RUNTIME_DIGEST,
    guestArtifactDigest,
    status: passed ? 'pass' : 'fail',
    expectedResult:
      'normalized decisions, scopes, effects, trace sequence, trap class, and disposal match',
    actualResult: passed
      ? `matched; outcome=${String(left?.outcome)}; decisions=${String(left?.decisions.length ?? 0)}`
      : errors.join('; ').slice(0, 1000),
    trapClass: left?.trapClass ?? null,
    decisionCount: left?.decisions.length ?? 0,
    disposed: left?.disposed === true && right?.disposed === true,
    exitObserved: left?.exitObserved === true && right?.exitObserved === true,
    retainedResources: Math.max(left?.retainedResources ?? 0, right?.retainedResources ?? 0),
    nodeVersion: process.versions.node,
    rustVersion: rustVersion(),
    os: process.platform,
    architecture: process.arch,
    notRunReason: null,
  });
  reports.push(report);
  process.stdout.write(
    `${passed ? 'PASS' : 'FAIL'} ${pairId}${passed ? '' : ` (${errors.join('; ')})`}\n`,
  );
}

mkdirSync(REPORT_DIR, { recursive: true });
const runId = new Date().toISOString().replaceAll(/[:.]/g, '-');
const lines = reports.map((report) => `${JSON.stringify(report)}\n`).join('');
writeFileSync(join(REPORT_DIR, `parity-${runId}.jsonl`), lines, 'utf8');
writeFileSync(join(REPORT_DIR, 'latest-parity.jsonl'), lines, 'utf8');
const failed = reports.filter((report) => report.status !== 'pass').length;
process.stdout.write(`kernel parity: ${reports.length - failed}/${reports.length} pass\n`);
if (failed > 0) {
  process.exitCode = 1;
}
