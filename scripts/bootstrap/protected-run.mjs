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

import { buildMinimalEnvironment } from '../../src/bootstrap/environment.mjs';
import { getDefaultAdapterPaths } from '../../src/bootstrap/membrane-pi.mjs';
import { createRunId, validateTraceEvent } from '../../src/bootstrap/trace.mjs';

/** @typedef {import('../../src/bootstrap/trace.mjs').TraceRecord} TraceRecord */

const repoRoot = resolve(fileURLToPath(new URL('../..', import.meta.url)));
const rawReportDir = join(repoRoot, 'reports', 'bootstrap', 'raw');
const bootstrapDir = join(repoRoot, 'fixtures', 'bootstrap');
const membranePiScript = join(repoRoot, 'scripts', 'bootstrap', 'membrane-pi.mjs');
const adapterIdentity = 'membrane-pi-no-op-adapter';

const { adapterPath: defaultAdapterPath } = getDefaultAdapterPaths();

/**
 * @param {string} caseId
 * @param {string} runId
 * @returns {string}
 */
function safeId(caseId, runId) {
  return `${caseId.toLowerCase()}-${runId.replaceAll(':', '-')}`;
}

/**
 * @param {string} filePath
 * @returns {TraceRecord[]}
 */
function readTraceRecords(filePath) {
  let raw;
  try {
    raw = readFileSync(filePath, 'utf8');
  } catch {
    return [];
  }
  if (raw.trim().length === 0) {
    return [];
  }
  return raw
    .trim()
    .split('\n')
    .map((line) => validateTraceEvent(JSON.parse(line)));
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

/**
 * @param {string} expectedDigestPath
 * @returns {string}
 */
function readExpectedAdapterDigest(expectedDigestPath) {
  const raw = readFileSync(expectedDigestPath, 'utf8');
  const match = raw.match(/^[0-9a-f]{64}/);
  if (!match) {
    throw new Error('Malformed trusted adapter digest file');
  }
  return match[0];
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
      membraneReadyCount === 1 &&
      canaryImportCount === 0 &&
      canaryFactoryCount === 0 &&
      pluginMountCount === 0
        ? 'pass'
        : 'fail';

    const summary = {
      caseId: 'PI-PROTECTED-001',
      status,
      nodeVersion: process.versions.node,
      traceReference: relative(repoRoot, traceFile).replaceAll('\\', '/'),
      hostExitCode: wrapperResult.status,
      hostSpawnCount,
      adapterImport: Boolean(adapterImport),
      membraneReadyCount,
      canaryImportCount,
      canaryFactoryCount,
      pluginMountCount,
      eventTypes: records.map((record) => record.eventType),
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
 * @typedef {Object} RejectionCase
 * @property {string} id
 * @property {boolean} skipRunId
 * @property {boolean} skipTraceFile
 * @property {boolean} tamperAdapter
 * @property {string[]} extraArgs
 * @property {Record<string, string>} env
 */

/** @type {RejectionCase[]} */
const REJECTION_CASES = [
  {
    id: 'PI-REJECT-PACKAGE-COMMAND',
    skipRunId: false,
    skipTraceFile: false,
    tamperAdapter: false,
    extraArgs: ['install'],
    env: {},
  },
  {
    id: 'PI-REJECT-EXTENSION-ARGUMENT',
    skipRunId: false,
    skipTraceFile: false,
    tamperAdapter: false,
    extraArgs: ['--extension', '/tmp/caller-controlled.mjs'],
    env: {},
  },
  {
    id: 'PI-REJECT-AGENT-DIR',
    skipRunId: false,
    skipTraceFile: false,
    tamperAdapter: false,
    extraArgs: ['--agent-dir', '/tmp/caller-agent'],
    env: {},
  },
  {
    id: 'PI-REJECT-UNKNOWN-FLAG',
    skipRunId: false,
    skipTraceFile: false,
    tamperAdapter: false,
    extraArgs: ['--unknown-flag'],
    env: {},
  },
  {
    id: 'PI-REJECT-WRONG-HOST-VERSION',
    skipRunId: false,
    skipTraceFile: false,
    tamperAdapter: false,
    extraArgs: ['--expected-host-version', '9.9.9'],
    env: {},
  },
  {
    id: 'PI-REJECT-ADAPTER-TAMPER',
    skipRunId: false,
    skipTraceFile: false,
    tamperAdapter: true,
    extraArgs: [],
    env: {},
  },
  {
    id: 'PI-REJECT-ENVIRONMENT-OVERRIDE',
    skipRunId: false,
    skipTraceFile: false,
    tamperAdapter: false,
    extraArgs: [],
    env: { PI_CODING_AGENT_DIR: '/tmp/caller-agent' },
  },
  {
    id: 'PI-REJECT-INVALID-METADATA',
    skipRunId: false,
    skipTraceFile: false,
    tamperAdapter: false,
    extraArgs: ['--expected-protocol-version', 'v2'],
    env: {},
  },
  {
    id: 'PI-REJECT-MISSING-CONFIG',
    skipRunId: true,
    skipTraceFile: false,
    tamperAdapter: false,
    extraArgs: [],
    env: {},
  },
];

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
    const status =
      wrapperResult.status !== 0 &&
      diagnostic !== null &&
      diagnostic.membrane === 'bootstrap-fail' &&
      typeof diagnostic.stage === 'string' &&
      typeof diagnostic.expected === 'string' &&
      typeof diagnostic.actual === 'string' &&
      hostSpawnCount === 0
        ? 'pass'
        : 'fail';

    const summary = {
      caseId: caseDefinition.id,
      status,
      wrapperExitCode: wrapperResult.status,
      hostSpawnCount,
      diagnostic,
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

process.exitCode = main();
