import { spawnSync } from 'node:child_process';
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { readExpectedAdapterDigest } from '../../src/bootstrap/adapter-digest.mjs';
import { buildMinimalEnvironment } from '../../src/bootstrap/environment.mjs';
// Re-exported so tests can verify by function identity that this harness's
// adapter digest parsing is the single shared anchored parser.
export { readExpectedAdapterDigest } from '../../src/bootstrap/adapter-digest.mjs';
import {
  createEvidenceReport,
  EVIDENCE_REPORT_SCHEMA_VERSION,
} from '../../src/bootstrap/evidence-report.mjs';
import { getDefaultAdapterPaths } from '../../src/bootstrap/membrane-pi.mjs';
import { createRunId, readTraceRecords } from '../../src/bootstrap/trace.mjs';

/** @typedef {import('../../src/bootstrap/trace.mjs').TraceRecord} TraceRecord */

const repoRoot = resolve(fileURLToPath(new URL('../..', import.meta.url)));
const rawReportDir = join(repoRoot, 'reports', 'bootstrap', 'raw');
const bootstrapDir = join(repoRoot, 'fixtures', 'bootstrap');
const membranePiScript = join(repoRoot, 'scripts', 'bootstrap', 'membrane-pi.mjs');
const adapterIdentity = 'membrane-pi-no-op-adapter';
const hostPackage = '@earendil-works/pi-coding-agent';
const piVersion = '1.8.0';

export const PROTECTED_CASE_ID = 'PI-PROTECTED-001';

const { adapterPath: defaultAdapterPath } = getDefaultAdapterPaths();

/**
 * Keep only structured `bootstrap-fail` diagnostics so the evidence builder
 * never receives an invalid `failureDiagnostic` shape; anything else is
 * reported as null and the case evaluation still decides pass/fail.
 *
 * @param {unknown} diagnostic
 * @returns {Record<string, unknown> | null}
 */
function asFailureDiagnostic(diagnostic) {
  if (typeof diagnostic !== 'object' || diagnostic === null || Array.isArray(diagnostic)) {
    return null;
  }
  const record = /** @type {Record<string, unknown>} */ (diagnostic);
  return record.membrane === 'bootstrap-fail' ? record : null;
}

/**
 * @param {string} caseId
 * @param {string} runId
 * @returns {string}
 */
function safeId(caseId, runId) {
  return `${caseId.toLowerCase()}-${runId.replaceAll(':', '-')}`;
}

/**
 * @param {string} extensionsDir
 */
function seedCanaryDirectory(extensionsDir) {
  mkdirSync(extensionsDir, { recursive: true });
  copyFileSync(join(bootstrapDir, 'canary-pi.mjs'), join(extensionsDir, 'canary-pi.js'));
  copyFileSync(join(bootstrapDir, 'trace-event.mjs'), join(extensionsDir, 'trace-event.mjs'));
}

/**
 * Seed canaries in every direct-launch discovery path proven to execute.
 *
 * @param {string} runRoot
 * @returns {{ projectRoot: string, agentDir: string, packageRoot: string }}
 */
function seedUntrustedExtensionSurfaces(runRoot) {
  const projectRoot = join(runRoot, 'project');
  const agentDir = join(runRoot, 'agent');
  const packageRoot = join(runRoot, 'package');

  seedCanaryDirectory(join(projectRoot, '.pi', 'extensions'));
  seedCanaryDirectory(join(agentDir, 'extensions'));
  seedCanaryDirectory(packageRoot);
  mkdirSync(join(runRoot, 'src', 'bootstrap'), { recursive: true });
  copyFileSync(
    join(repoRoot, 'src', 'bootstrap', 'trace.mjs'),
    join(runRoot, 'src', 'bootstrap', 'trace.mjs'),
  );
  // The copied trace.mjs statically imports the strict-JSON leaf, which imports the
  // schema-error leaf; copy both so the canary's import closure is complete inside
  // the sandboxed run root.
  mkdirSync(join(runRoot, 'src', 'membrane', 'json'), { recursive: true });
  copyFileSync(
    join(repoRoot, 'src', 'membrane', 'json', 'strict-json.mjs'),
    join(runRoot, 'src', 'membrane', 'json', 'strict-json.mjs'),
  );
  copyFileSync(
    join(repoRoot, 'src', 'membrane', 'schema-error.mjs'),
    join(runRoot, 'src', 'membrane', 'schema-error.mjs'),
  );
  writeFileSync(
    join(packageRoot, 'package.json'),
    `${JSON.stringify(
      {
        name: 'tono-canary-protected-package',
        private: true,
        version: '0.0.0',
        type: 'module',
        pi: {
          extensions: ['canary-pi.js'],
        },
      },
      null,
      2,
    )}\n`,
    'utf8',
  );
  writeFileSync(
    join(agentDir, 'settings.json'),
    `${JSON.stringify({ packages: [packageRoot] }, null, 2)}\n`,
    'utf8',
  );

  return { projectRoot, agentDir, packageRoot };
}

function runProtectedCase() {
  const runId = createRunId();
  const runRoot = mkdtempSync(join(tmpdir(), 'tono-protected-'));
  const traceFile = join(rawReportDir, `${safeId('PI-PROTECTED', runId)}.jsonl`);
  const reportFile = join(rawReportDir, `${safeId('PI-PROTECTED', runId)}.report.json`);
  mkdirSync(rawReportDir, { recursive: true });

  try {
    seedUntrustedExtensionSurfaces(runRoot);
    const { adapterPath, adapterDigestPath } = getDefaultAdapterPaths();
    const expectedAdapterDigest = readExpectedAdapterDigest(adapterDigestPath);
    const wrapperEnv = buildMinimalEnvironment(process.env, { PI_OFFLINE: '1' });

    const wrapperResult = spawnSync(
      process.execPath,
      [
        membranePiScript,
        '--adapter',
        adapterPath,
        '--run-id',
        runId,
        '--trace-file',
        traceFile,
        '--run-root',
        runRoot,
      ],
      {
        cwd: repoRoot,
        env: wrapperEnv,
        encoding: 'utf8',
        timeout: 30_000,
        windowsHide: true,
      },
    );

    const records = readTraceRecords(traceFile);
    const hostSpawnCount = records.filter((record) => record.eventType === 'host_spawn').length;
    const adapterImport = records.find((record) => record.eventType === 'adapter_import');
    const adapterValid =
      adapterImport !== undefined &&
      adapterImport.identity === adapterIdentity &&
      adapterImport.artifactDigest === expectedAdapterDigest;
    const membraneReady = records.find((record) => record.eventType === 'membrane_ready');
    const membraneReadyValid =
      membraneReady !== undefined &&
      membraneReady.identity === adapterIdentity &&
      membraneReady.artifactDigest === expectedAdapterDigest;
    const provenanceValid =
      records.length > 0 &&
      records.every(
        (record) =>
          record.runId === runId && record.host === 'pi' && record.launchMode === 'managed',
      );
    const membraneReadyCount = records.filter(
      (record) => record.eventType === 'membrane_ready',
    ).length;
    const canaryImportCount = records.filter(
      (record) => record.eventType === 'canary_import',
    ).length;
    const canaryFactoryCount = records.filter(
      (record) => record.eventType === 'canary_factory',
    ).length;
    const pluginMountCount = records.filter((record) => record.eventType === 'plugin_mount').length;

    const status =
      wrapperResult.status === 0 &&
      !wrapperResult.error &&
      hostSpawnCount === 1 &&
      adapterValid &&
      provenanceValid &&
      membraneReadyValid &&
      membraneReadyCount === 1 &&
      canaryImportCount === 0 &&
      canaryFactoryCount === 0 &&
      pluginMountCount === 0
        ? 'pass'
        : 'fail';

    const traceReference = relative(repoRoot, traceFile).replaceAll('\\', '/');
    const report = createEvidenceReport({
      schemaVersion: EVIDENCE_REPORT_SCHEMA_VERSION,
      component: 'bootstrap-protected',
      hostPackage,
      hostVersion: piVersion,
      caseId: PROTECTED_CASE_ID,
      launchMode: 'managed',
      status,
      expectedResult:
        'one host_spawn + verified adapter import + membrane_ready + zero canary or plugin events',
      actualResult: `hostExitCode=${String(wrapperResult.status)} hostSpawnCount=${hostSpawnCount} membraneReadyCount=${membraneReadyCount} canaryImportCount=${canaryImportCount} canaryFactoryCount=${canaryFactoryCount} pluginMountCount=${pluginMountCount}`,
      traceReference,
      adapterDigest: expectedAdapterDigest,
      capabilityDecisionIds: [],
      notRunReason: null,
      failureDiagnostic: null,
    });

    const summary = {
      hostExitCode: wrapperResult.status,
      hostSpawnCount,
      adapterImport: Boolean(adapterImport),
      membraneReadyCount,
      canaryImportCount,
      canaryFactoryCount,
      pluginMountCount,
      eventTypes: records.map((record) => record.eventType),
      ...report,
    };

    writeFileSync(reportFile, `${JSON.stringify(summary, null, 2)}\n`, 'utf8');
    return {
      summary,
      reportReference: relative(repoRoot, reportFile).replaceAll('\\', '/'),
    };
  } finally {
    rmSync(runRoot, { recursive: true, force: true });
  }
}

/**
 * @typedef {'wrapper-arguments' | 'host-version' | 'adapter-digest' | 'environment-forbidden' | 'adapter-protocol'} RejectionStage
 */

/**
 * @typedef {Object} RejectionCase
 * @property {string} id
 * @property {RejectionStage} expectedStage
 * @property {boolean} skipRunId
 * @property {boolean} skipTraceFile
 * @property {boolean} tamperAdapter
 * @property {string[]} extraArgs
 * @property {Record<string, string>} env
 */

/**
 * @typedef {Object} RejectionWrapperResult
 * @property {number | null} status
 * @property {{ code?: string } | null | undefined} error
 */

/**
 * @typedef {Object} RejectionEvidenceInput
 * @property {RejectionCase} case
 * @property {RejectionWrapperResult} wrapperResult
 * @property {unknown} diagnostic
 * @property {Array<{ eventType: string, identity: string }>} traceRecords
 */

/**
 * @typedef {Object} RejectionEvidenceResult
 * @property {'pass' | 'fail'} status
 * @property {string} failureReason
 */

/** @type {RejectionCase[]} */
export const REJECTION_CASES = [
  {
    id: 'PI-REJECT-PACKAGE-COMMAND',
    expectedStage: 'wrapper-arguments',
    skipRunId: false,
    skipTraceFile: false,
    tamperAdapter: false,
    extraArgs: ['install'],
    env: {},
  },
  {
    id: 'PI-REJECT-EXTENSION-ARGUMENT',
    expectedStage: 'wrapper-arguments',
    skipRunId: false,
    skipTraceFile: false,
    tamperAdapter: false,
    extraArgs: ['--extension', '/tmp/caller-controlled.mjs'],
    env: {},
  },
  {
    id: 'PI-REJECT-AGENT-DIR',
    expectedStage: 'wrapper-arguments',
    skipRunId: false,
    skipTraceFile: false,
    tamperAdapter: false,
    extraArgs: ['--agent-dir', '/tmp/caller-agent'],
    env: {},
  },
  {
    id: 'PI-REJECT-UNKNOWN-FLAG',
    expectedStage: 'wrapper-arguments',
    skipRunId: false,
    skipTraceFile: false,
    tamperAdapter: false,
    extraArgs: ['--unknown-flag'],
    env: {},
  },
  {
    id: 'PI-REJECT-WRONG-HOST-VERSION',
    expectedStage: 'host-version',
    skipRunId: false,
    skipTraceFile: false,
    tamperAdapter: false,
    extraArgs: ['--expected-host-version', '9.9.9'],
    env: {},
  },
  {
    id: 'PI-REJECT-ADAPTER-TAMPER',
    expectedStage: 'adapter-digest',
    skipRunId: false,
    skipTraceFile: false,
    tamperAdapter: true,
    extraArgs: [],
    env: {},
  },
  {
    id: 'PI-REJECT-ENVIRONMENT-OVERRIDE',
    expectedStage: 'environment-forbidden',
    skipRunId: false,
    skipTraceFile: false,
    tamperAdapter: false,
    extraArgs: [],
    env: { PI_CODING_AGENT_DIR: '/tmp/caller-agent' },
  },
  {
    id: 'PI-REJECT-INVALID-METADATA',
    expectedStage: 'adapter-protocol',
    skipRunId: false,
    skipTraceFile: false,
    tamperAdapter: false,
    extraArgs: ['--expected-protocol-version', 'v2'],
    env: {},
  },
  {
    id: 'PI-REJECT-MISSING-CONFIG',
    expectedStage: 'wrapper-arguments',
    skipRunId: true,
    skipTraceFile: false,
    tamperAdapter: false,
    extraArgs: [],
    env: {},
  },
];

/**
 * Trace events that prove the protected host, adapter, canary, or plugin code
 * executed. A genuine rejection must contain none of them; each event type is
 * checked explicitly rather than inferred from another count.
 */
const FORBIDDEN_REJECTION_TRACE_EVENTS = Object.freeze([
  'host_spawn',
  'adapter_import',
  'canary_import',
  'canary_factory',
  'plugin_mount',
]);

/**
 * @param {Error} error
 * @returns {{ code?: string }}
 */
function spawnErrorEvidence(error) {
  if ('code' in error && typeof error.code === 'string') {
    return { code: error.code };
  }
  return {};
}

/**
 * Evaluate fail-closed rejection evidence for one protected-launch case. The
 * case passes only when the wrapper exited non-zero without a spawn or
 * timeout error, emitted a structured `bootstrap-fail` diagnostic at the
 * case's expected stage, and the trace contains zero host, adapter, canary,
 * or plugin events.
 *
 * @param {RejectionEvidenceInput} input
 * @returns {RejectionEvidenceResult}
 */
export function evaluateRejectionEvidence(input) {
  const { case: caseDefinition, wrapperResult, diagnostic, traceRecords } = input;

  /**
   * @param {string} failureReason
   * @returns {RejectionEvidenceResult}
   */
  const fail = (failureReason) => ({ status: 'fail', failureReason });

  if (typeof wrapperResult.status !== 'number' || wrapperResult.status === 0) {
    return fail(
      `wrapper exited with status ${String(wrapperResult.status)}; rejection of ${caseDefinition.id} requires a non-zero exit code`,
    );
  }
  if (wrapperResult.error !== null && wrapperResult.error !== undefined) {
    const code = wrapperResult.error.code ?? 'unknown';
    return fail(
      `wrapper reported a spawn/timeout error (${code}); rejection of ${caseDefinition.id} requires a clean non-zero exit, not an error object`,
    );
  }
  if (typeof diagnostic !== 'object' || diagnostic === null || Array.isArray(diagnostic)) {
    return fail(`missing structured bootstrap diagnostic for ${caseDefinition.id}`);
  }
  const fields = /** @type {Record<string, unknown>} */ (diagnostic);
  if (fields.membrane !== 'bootstrap-fail') {
    return fail(
      `diagnostic membrane is ${String(fields.membrane)}; expected 'bootstrap-fail' for ${caseDefinition.id}`,
    );
  }
  if (fields.stage !== caseDefinition.expectedStage) {
    return fail(
      `diagnostic stage ${String(fields.stage)} does not match expected stage '${caseDefinition.expectedStage}' for ${caseDefinition.id}`,
    );
  }
  if (typeof fields.expected !== 'string') {
    return fail(`diagnostic 'expected' must be a string for ${caseDefinition.id}`);
  }
  if (typeof fields.actual !== 'string') {
    return fail(`diagnostic 'actual' must be a string for ${caseDefinition.id}`);
  }
  for (const eventType of FORBIDDEN_REJECTION_TRACE_EVENTS) {
    const count = traceRecords.filter((record) => record.eventType === eventType).length;
    if (count > 0) {
      return fail(
        `${count} '${eventType}' trace event(s) recorded; rejection of ${caseDefinition.id} requires zero host/adapter/canary/plugin trace events`,
      );
    }
  }
  return { status: 'pass', failureReason: '' };
}

/**
 * @param {RejectionCase} caseDefinition
 */
function runRejectionCase(caseDefinition) {
  const runId = createRunId();
  const traceFile = join(rawReportDir, `${safeId(caseDefinition.id, runId)}.jsonl`);
  const reportFile = join(rawReportDir, `${safeId(caseDefinition.id, runId)}.report.json`);
  if (existsSync(traceFile)) {
    rmSync(traceFile, { force: true });
  }

  const runRoot = mkdtempSync(join(tmpdir(), 'tono-reject-'));
  const args = ['--adapter', defaultAdapterPath];
  if (!caseDefinition.skipRunId) {
    args.push('--run-id', runId);
  }
  if (!caseDefinition.skipTraceFile) {
    args.push('--trace-file', traceFile);
  }
  if (caseDefinition.tamperAdapter) {
    const tamperPath = join(runRoot, 'tampered-adapter.mjs');
    writeFileSync(
      tamperPath,
      `${readFileSync(defaultAdapterPath, 'utf8')}\n// membrane rejection tamper fixture\n`,
      'utf8',
    );
    args.length = 0;
    args.push('--adapter', tamperPath);
    if (!caseDefinition.skipRunId) {
      args.push('--run-id', runId);
    }
    if (!caseDefinition.skipTraceFile) {
      args.push('--trace-file', traceFile);
    }
  }
  args.push(...caseDefinition.extraArgs);

  const wrapperEnv = buildMinimalEnvironment(process.env, { PI_OFFLINE: '1' });
  for (const [name, value] of Object.entries(caseDefinition.env)) {
    wrapperEnv[name] = value;
  }

  try {
    const wrapperResult = spawnSync(process.execPath, [membranePiScript, ...args], {
      cwd: repoRoot,
      env: wrapperEnv,
      encoding: 'utf8',
      timeout: 30_000,
      windowsHide: true,
    });

    let diagnostic = null;
    try {
      diagnostic = JSON.parse(wrapperResult.stderr ?? '');
    } catch {
      diagnostic = null;
    }

    const records = readTraceRecords(traceFile);
    const hostSpawnCount = records.filter((record) => record.eventType === 'host_spawn').length;
    const evaluation = evaluateRejectionEvidence({
      case: caseDefinition,
      wrapperResult: {
        status: wrapperResult.status,
        error: wrapperResult.error === undefined ? null : spawnErrorEvidence(wrapperResult.error),
      },
      diagnostic,
      traceRecords: records,
    });
    const status = evaluation.status;

    const traceReference = relative(repoRoot, traceFile).replaceAll('\\', '/');
    const report = createEvidenceReport({
      schemaVersion: EVIDENCE_REPORT_SCHEMA_VERSION,
      component: 'bootstrap-protected',
      hostPackage,
      hostVersion: piVersion,
      caseId: caseDefinition.id,
      launchMode: 'managed',
      status,
      expectedResult: `fail-closed rejection at stage '${caseDefinition.expectedStage}' with zero host_spawn, adapter, canary, or plugin events`,
      actualResult: `wrapperExitCode=${String(wrapperResult.status)} hostSpawnCount=${hostSpawnCount}`,
      traceReference,
      adapterDigest: null,
      capabilityDecisionIds: [],
      notRunReason: null,
      failureDiagnostic: asFailureDiagnostic(diagnostic),
    });

    const summary = {
      failureReason: evaluation.failureReason,
      expectedStage: caseDefinition.expectedStage,
      wrapperExitCode: wrapperResult.status,
      hostSpawnCount,
      diagnostic,
      ...report,
    };

    writeFileSync(reportFile, `${JSON.stringify(summary, null, 2)}\n`, 'utf8');
    return {
      summary,
      reportReference: relative(repoRoot, reportFile).replaceAll('\\', '/'),
    };
  } finally {
    rmSync(runRoot, { recursive: true, force: true });
  }
}

function main() {
  const mode = process.argv[2];
  if (mode !== 'protected' && mode !== 'reject') {
    process.stderr.write('Usage: node scripts/bootstrap/protected-run.mjs protected|reject\n');
    return 2;
  }

  const [major, minor] = process.versions.node.split('.').map(Number);
  if (major < 22 || (major === 22 && minor < 19)) {
    process.stderr.write(
      `Protected bootstrap tests require Node >=22.19.0; current ${process.versions.node}\n`,
    );
    return 2;
  }

  const results =
    mode === 'protected' ? [runProtectedCase()] : REJECTION_CASES.map(runRejectionCase);
  process.stdout.write(`${JSON.stringify(results, null, 2)}\n`);
  return results.every((result) => result.summary.status === 'pass') ? 0 : 1;
}

/**
 * True only when this module is the directly executed script, so importing it
 * from tests never launches the harness.
 *
 * @returns {boolean}
 */
function isDirectInvocation() {
  const entry = process.argv[1];
  if (entry === undefined) {
    return false;
  }
  const modulePath = fileURLToPath(import.meta.url);
  const entryPath = resolve(entry);
  return process.platform === 'win32'
    ? modulePath.toLowerCase() === entryPath.toLowerCase()
    : modulePath === entryPath;
}

if (isDirectInvocation()) {
  process.exitCode = main();
}
