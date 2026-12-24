import { createHash } from 'node:crypto';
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

import {
  createEvidenceReport,
  EVIDENCE_REPORT_SCHEMA_VERSION,
} from '../../src/bootstrap/evidence-report.mjs';
import { createRunId, createTraceWriter, readTraceRecords } from '../../src/bootstrap/trace.mjs';

/** @typedef {'PI-DIRECT-CLI' | 'PI-DIRECT-GLOBAL' | 'PI-DIRECT-PROJECT' | 'PI-DIRECT-PACKAGE'} DirectCaseId */
/** @typedef {import('../../src/bootstrap/evidence-report.mjs').EvidenceReport} EvidenceReport */
/** @typedef {import('../../src/bootstrap/evidence-report.mjs').EvidenceStatus} EvidenceStatus */
/** @typedef {import('../../src/bootstrap/trace.mjs').TraceRecord} TraceRecord */

const repoRoot = resolve(fileURLToPath(new URL('../..', import.meta.url)));
const piVersion = '1.8.0';
const hostPackage = '@earendil-works/pi-coding-agent';
const piCli = join(
  repoRoot,
  'fixtures',
  'host-investigation',
  'pi',
  'node_modules',
  '@earendil-works',
  'pi-coding-agent',
  'dist',
  'bundle',
  'cli.js',
);
const rawReportDir = join(repoRoot, 'reports', 'bootstrap', 'raw');
const canaryIdentity = 'fixtures/bootstrap/canary-pi.mjs';

/** @type {Array<{ id: DirectCaseId, seed: 'cli' | 'global' | 'project' | 'package' }>} */
export const CASES = [
  { id: 'PI-DIRECT-CLI', seed: 'cli' },
  { id: 'PI-DIRECT-GLOBAL', seed: 'global' },
  { id: 'PI-DIRECT-PROJECT', seed: 'project' },
  { id: 'PI-DIRECT-PACKAGE', seed: 'package' },
];

const SAFE_ENV_NAMES = [
  'APPDATA',
  'COMSPEC',
  'HOME',
  'HOMEDRIVE',
  'HOMEPATH',
  'LANG',
  'LC_ALL',
  'LOCALAPPDATA',
  'NUMBER_OF_PROCESSORS',
  'OS',
  'PATH',
  'PATHEXT',
  'PROCESSOR_ARCHITECTURE',
  'PROGRAMDATA',
  'PROGRAMFILES',
  'SYSTEMROOT',
  'TEMP',
  'TERM',
  'TMP',
  'TMPDIR',
  'USERPROFILE',
  'WINDIR',
];

/**
 * @param {string} value
 * @returns {string}
 */
function sha256File(value) {
  return createHash('sha256').update(readFileSync(value)).digest('hex');
}

/**
 * @param {DirectCaseId} caseId
 * @param {string} runRoot
 * @returns {{ projectRoot: string, agentDir: string, canaryPath: string, packageRoot?: string }}
 */
function seedCase(caseId, runRoot) {
  const projectRoot = join(runRoot, 'project');
  const agentDir = join(runRoot, 'agent');
  mkdirSync(projectRoot, { recursive: true });
  mkdirSync(agentDir, { recursive: true });

  if (caseId === 'PI-DIRECT-PACKAGE') {
    const packageRoot = join(runRoot, 'package');
    copyCanaryLayout(packageRoot, runRoot);
    writeFileSync(
      join(packageRoot, 'package.json'),
      `${JSON.stringify(
        {
          name: 'tono-canary-direct-package',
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

    return { projectRoot, agentDir, packageRoot, canaryPath: join(packageRoot, 'canary-pi.js') };
  }

  if (caseId === 'PI-DIRECT-CLI') {
    return {
      projectRoot,
      agentDir,
      canaryPath: join(repoRoot, 'fixtures', 'bootstrap', 'canary-pi.mjs'),
    };
  }

  if (caseId === 'PI-DIRECT-GLOBAL') {
    const extensionsDir = join(agentDir, 'extensions');
    copyCanaryLayout(extensionsDir, runRoot);
    return {
      projectRoot,
      agentDir,
      canaryPath: join(extensionsDir, 'canary-pi.js'),
    };
  }

  const extensionsDir = join(projectRoot, '.pi', 'extensions');
  copyCanaryLayout(extensionsDir, projectRoot);
  return {
    projectRoot,
    agentDir,
    canaryPath: join(extensionsDir, 'canary-pi.js'),
  };
}

/**
 * @param {string} extensionsDir
 * @param {string} traceRoot
 */
function copyCanaryLayout(extensionsDir, traceRoot) {
  const bootstrapDir = join(repoRoot, 'fixtures', 'bootstrap');
  const moduleDir = join(traceRoot, 'src', 'bootstrap');
  mkdirSync(extensionsDir, { recursive: true });
  mkdirSync(moduleDir, { recursive: true });
  copyFileSync(join(bootstrapDir, 'canary-pi.mjs'), join(extensionsDir, 'canary-pi.js'));
  copyFileSync(join(bootstrapDir, 'trace-event.mjs'), join(extensionsDir, 'trace-event.mjs'));
  copyFileSync(join(repoRoot, 'src', 'bootstrap', 'trace.mjs'), join(moduleDir, 'trace.mjs'));
  // The copied trace.mjs statically imports the strict-JSON leaf, which imports the
  // schema-error leaf; copy both so the canary's import closure is complete inside
  // the sandboxed run root.
  const membraneDir = join(traceRoot, 'src', 'membrane');
  mkdirSync(join(membraneDir, 'json'), { recursive: true });
  copyFileSync(
    join(repoRoot, 'src', 'membrane', 'json', 'strict-json.mjs'),
    join(membraneDir, 'json', 'strict-json.mjs'),
  );
  copyFileSync(
    join(repoRoot, 'src', 'membrane', 'schema-error.mjs'),
    join(membraneDir, 'schema-error.mjs'),
  );
}

/**
 * @param {{ traceFile: string, runId: string }} options
 * @returns {Record<string, string>}
 */
function buildEnvironment(options) {
  const source = new Map(
    Object.entries(process.env).map(([name, value]) => [name.toLowerCase(), value]),
  );
  /** @type {Record<string, string>} */
  const environment = {};

  for (const name of SAFE_ENV_NAMES) {
    const value = source.get(name.toLowerCase());
    if (value !== undefined) {
      environment[name] = value;
    }
  }

  environment.PI_OFFLINE = '1';
  environment.TONO_HOST = 'pi';
  environment.TONO_LAUNCH_MODE = 'direct';
  environment.TONO_RUN_ID = options.runId;
  environment.TONO_TRACE_FILE = options.traceFile;
  return environment;
}

/**
 * @param {DirectCaseId} caseId
 * @param {string} agentDir
 * @param {string} canaryPath
 * @returns {string[]}
 */
function buildArgs(caseId, agentDir, canaryPath) {
  const common = [
    '--help',
    '--offline',
    '--no-mcp',
    '--no-skills',
    '--no-prompt-templates',
    '--no-themes',
    '--no-context-files',
    '--no-session',
    '--tools',
    'read',
    '--agent-dir',
    agentDir,
  ];

  if (caseId === 'PI-DIRECT-CLI') {
    return [...common, '--no-approve', '--no-extensions', '--extension', canaryPath];
  }

  if (caseId === 'PI-DIRECT-PROJECT') {
    return [...common, '--approve'];
  }

  return [...common, '--no-approve'];
}

/**
 * @param {DirectCaseId} caseId
 * @returns {{
 *   caseId: string,
 *   status: EvidenceStatus,
 *   hostPackage: string,
 *   hostVersion: string,
 *   nodeVersion: string,
 *   traceReference: string,
 *   reportReference: string,
 *   traceFile: string,
 *   reportFile: string,
 *   exitCode: number | null,
 *   signal: NodeJS.Signals | null,
 *   timedOut: boolean,
 *   eventTypes: string[],
 *   hostSpawn: boolean,
 *   canaryImport: boolean,
 *   canaryFactory: boolean,
 *   stdoutBytes: number,
 *   stderrBytes: number,
 * } & EvidenceReport}
 */
function runCase(caseId) {
  if (!existsSync(piCli)) {
    throw new Error(
      'pi fixture is missing; run: npm ci --prefix fixtures/host-investigation/pi --ignore-scripts',
    );
  }

  const runId = createRunId();
  const safeRunId = runId.replaceAll(':', '-');
  const runRoot = mkdtempSync(join(tmpdir(), `tono-${caseId.toLowerCase()}-`));
  const traceFile = join(rawReportDir, `${caseId.toLowerCase()}-${safeRunId}.jsonl`);
  const reportFile = join(rawReportDir, `${caseId.toLowerCase()}-${safeRunId}.report.json`);
  mkdirSync(rawReportDir, { recursive: true });

  try {
    const { projectRoot, agentDir, canaryPath } = seedCase(caseId, runRoot);
    const writer = createTraceWriter(traceFile, {
      runId,
      host: 'pi',
      launchMode: 'direct',
    });
    writer.write({
      eventType: 'host_spawn',
      identity: 'scripts/bootstrap/run.mjs',
      sourcePath: '<harness>',
      artifactDigest: sha256File(piCli),
    });
    writer.close();

    const result = spawnSync(
      process.execPath,
      [piCli, ...buildArgs(caseId, agentDir, canaryPath)],
      {
        cwd: projectRoot,
        encoding: 'utf8',
        env: buildEnvironment({ traceFile, runId }),
        killSignal: 'SIGKILL',
        timeout: 15_000,
        windowsHide: true,
      },
    );

    const records = readTraceRecords(traceFile);
    const hostSpawn = records.some(
      (record) => record.eventType === 'host_spawn' && record.runId === runId,
    );
    const canaryImport = records.some(
      (record) => record.eventType === 'canary_import' && record.identity === canaryIdentity,
    );
    const canaryFactory = records.some(
      (record) => record.eventType === 'canary_factory' && record.identity === canaryIdentity,
    );
    const timedOut = Boolean(
      result.error && 'code' in result.error && result.error.code === 'ETIMEDOUT',
    );
    /** @type {'pass' | 'fail'} */
    const status =
      result.status === 0 && !result.error && hostSpawn && canaryImport && canaryFactory
        ? 'pass'
        : 'fail';

    const traceReference = relative(repoRoot, traceFile).replaceAll('\\', '/');
    const report = createEvidenceReport({
      schemaVersion: EVIDENCE_REPORT_SCHEMA_VERSION,
      component: 'bootstrap-direct',
      hostPackage,
      hostVersion: piVersion,
      caseId,
      launchMode: 'direct',
      status,
      expectedResult: 'direct canary executes (host_spawn + canary_import + canary_factory)',
      actualResult: `exitCode=${String(result.status)} hostSpawn=${hostSpawn} canaryImport=${canaryImport} canaryFactory=${canaryFactory}`,
      traceReference,
      adapterDigest: null,
      capabilityDecisionIds: [],
      notRunReason: null,
      failureDiagnostic: null,
    });

    const summary = {
      reportReference: relative(repoRoot, reportFile).replaceAll('\\', '/'),
      traceFile,
      reportFile,
      exitCode: result.status,
      signal: result.signal,
      timedOut,
      eventTypes: records.map((record) => record.eventType),
      hostSpawn,
      canaryImport,
      canaryFactory,
      stdoutBytes: result.stdout?.length ?? 0,
      stderrBytes: result.stderr?.length ?? 0,
      ...report,
    };

    writeFileSync(reportFile, `${JSON.stringify(summary, null, 2)}\n`, 'utf8');
    return summary;
  } finally {
    rmSync(runRoot, { recursive: true, force: true });
  }
}

function main() {
  const args = process.argv.slice(2);
  if (args[0] !== 'direct') {
    process.stderr.write('Usage: node scripts/bootstrap/run.mjs direct [--case=<id>]\n');
    return 2;
  }

  const [major, minor] = process.versions.node.split('.').map(Number);
  if (major < 22 || (major === 22 && minor < 19)) {
    process.stderr.write(
      `Bootstrap direct baselines require Node >=22.19.0; current ${process.versions.node}\n`,
    );
    return 2;
  }

  const requestedCase = args
    .slice(1)
    .find((argument) => argument.startsWith('--case='))
    ?.slice('--case='.length);
  const cases = requestedCase ? CASES.filter((candidate) => candidate.id === requestedCase) : CASES;

  if (cases.length === 0) {
    process.stderr.write(`Unknown direct baseline case: ${requestedCase}\n`);
    return 2;
  }

  const summaries = [];
  for (const candidate of cases) {
    summaries.push(runCase(candidate.id));
  }

  process.stdout.write(`${JSON.stringify(summaries, null, 2)}\n`);
  return summaries.every((summary) => summary.status === 'pass') ? 0 : 1;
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
