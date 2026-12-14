import { spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { isAbsolute, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { loadPolicyPack } from '../membrane/host/policy-pack.mjs';
import { verifyAdapterBundle } from './adapter-bundle.mjs';
import { fail } from './bootstrap-error.mjs';
import { readExpectedAdapterDigest } from './adapter-digest.mjs';
import { buildMinimalEnvironment, forbiddenEnvironmentDiagnostic } from './environment.mjs';
import { createTraceWriter } from './trace.mjs';

// Re-exported so tests can verify by function identity that this module's
// adapter digest parsing is the single shared anchored parser.
export { readExpectedAdapterDigest } from './adapter-digest.mjs';

// Re-exported from the dependency-leaf error module so existing importers keep
// working without forming an import cycle.
export { createBootstrapFailure, fail, MembraneBootstrapError } from './bootstrap-error.mjs';

/** @typedef {import('./bootstrap-error.mjs').MembraneDiagnostic} MembraneDiagnostic */

export const MEMBRANE_BOOTSTRAP_PROTOCOL_VERSION = 'v1';
const DEFAULT_HOST_VERSION = '1.8.0';
const HOST_PACKAGE = '@earendil-works/pi-coding-agent';
const RUN_ID_PATTERN = /^v1:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

const repoRoot = resolve(fileURLToPath(new URL('../..', import.meta.url)));
const fixtureRoot = join(repoRoot, 'fixtures', 'host-investigation', 'pi');
const hostPackageRoot = join(fixtureRoot, 'node_modules', '@earendil-works', 'pi-coding-agent');
const hostPackageJsonPath = join(hostPackageRoot, 'package.json');
const hostPackageLockPath = join(fixtureRoot, 'package-lock.json');
const piCliPath = join(hostPackageRoot, 'dist', 'bundle', 'cli.js');
const defaultAdapterDigestPath = join(repoRoot, 'fixtures', 'bootstrap', 'no-op-adapter-pi.sha256');
const defaultAdapterPath = join(repoRoot, 'fixtures', 'bootstrap', 'no-op-adapter-pi.mjs');

/**
 * @param {string} filePath
 * @returns {string}
 */
export function sha256File(filePath) {
  return createHash('sha256').update(readFileSync(filePath)).digest('hex');
}

/**
 * @param {unknown} value
 * @param {string} stage
 * @param {string} field
 * @returns {string}
 */
function assertString(value, stage, field) {
  if (typeof value !== 'string' || value.length === 0) {
    fail(stage, `non-empty ${field}`, String(value));
  }
  return value;
}

/**
 * @param {unknown} value
 * @param {string} field
 */
function assertAbsolutePath(value, field) {
  if (typeof value !== 'string' || !isAbsolute(value)) {
    fail('path-not-absolute', `absolute ${field}`, String(value));
  }
  return value;
}

/**
 * @param {string} filePath
 * @returns {unknown}
 */
function readJson(filePath) {
  return JSON.parse(readFileSync(filePath, 'utf8'));
}

/**
 * @param {string} expectedHostVersion
 */
function assertHostInstallation(expectedHostVersion) {
  if (!existsSync(hostPackageJsonPath) || !existsSync(hostPackageLockPath)) {
    fail('host-installation', 'pinned fixture installation', 'missing fixture node_modules');
  }

  const installed = /** @type {{ name?: string, version?: string }} */ (
    readJson(hostPackageJsonPath)
  );
  const lock = /** @type {{ packages?: Record<string, { version?: string }> }} */ (
    readJson(hostPackageLockPath)
  );
  const lockedHost = lock.packages?.['node_modules/@earendil-works/pi-coding-agent'];

  if (installed.name !== HOST_PACKAGE || installed.version !== expectedHostVersion) {
    fail(
      'host-version',
      `${HOST_PACKAGE}@${expectedHostVersion}`,
      `${String(installed.name)}@${String(installed.version)}`,
    );
  }

  if (!lockedHost || lockedHost.version !== expectedHostVersion) {
    fail(
      'host-lockfile',
      `${HOST_PACKAGE}@${expectedHostVersion} in lockfile`,
      lockedHost?.version ? String(lockedHost.version) : 'missing lockfile entry',
    );
  }

  if (!existsSync(piCliPath)) {
    fail('host-executable', 'pi bundle executable', 'missing dist/bundle/cli.js');
  }

  return {
    hostPackage: HOST_PACKAGE,
    hostVersion: expectedHostVersion,
    piCliPath,
    piDigest: sha256File(piCliPath),
  };
}

/**
 * @param {string} [expectedAdapterDigestPath]
 * @returns {string}
 */
function readExpectedAdapterDigestFile(expectedAdapterDigestPath) {
  return readExpectedAdapterDigest(expectedAdapterDigestPath ?? defaultAdapterDigestPath);
}

/**
 * @typedef {Object} ProtectedLaunchInput
 * @property {string} adapterPath
 * @property {string} runId
 * @property {string} traceFile
 * @property {string} [expectedHostVersion]
 * @property {string} [expectedProtocolVersion]
 * @property {string} [expectedAdapterDigest]
 * @property {string} [expectedAdapterDigestPath]
 * @property {string} [runRoot]
 * @property {'help' | 'rpc'} [mode]
 * @property {string} [hostEvidencePath]
 * @property {Record<string, string | undefined>} [environment]
 * @property {PolicyPackInput} [policyPack]
 * @property {AdapterBundleInput} [adapterBundle]
 * @typedef {Object} AdapterBundleInput
 * @property {string} manifestPath
 * @property {string} bundleDigest
 * @typedef {Object} PolicyPackInput
 * @property {string} manifestPath
 * @property {string} lockPath
 * @property {string} entryPath
 * @property {string} policyDigest
 * @property {'quickjs' | 'wasmtime'} [kernelBackend]
 * @property {string} [kernelDaemon]
 */

/**
 * @typedef {Object} ProtectedLaunchPlan
 * @property {string} runId
 * @property {string} hostPackage
 * @property {string} hostVersion
 * @property {string} protocolVersion
 * @property {string} adapterPath
 * @property {string} adapterDigest
 * @property {string} piCliPath
 * @property {string} piDigest
 * @property {string} runRoot
 * @property {string} projectRoot
 * @property {string} agentDir
 * @property {string} sessionDir
 * @property {string} traceFile
 * @property {'help' | 'rpc'} mode
 * @property {string | null} policyDigest
 * @property {string | null} adapterBundleDigest
 * @property {string | null} hostEvidencePath
 * @property {string[]} protectedArgs
 * @property {Record<string, string>} protectedEnv
 */

/**
 * Validate all trusted bootstrap inputs and build the wrapper-owned launch.
 *
 * @param {ProtectedLaunchInput} input
 * @returns {ProtectedLaunchPlan}
 */
export function createProtectedPlan(input) {
  const adapterPath = assertAbsolutePath(input.adapterPath, 'adapterPath');
  const runId = assertString(input.runId, 'run-id', 'runId');
  const traceFile = assertAbsolutePath(input.traceFile, 'traceFile');
  const expectedHostVersion = input.expectedHostVersion ?? DEFAULT_HOST_VERSION;
  const expectedProtocolVersion =
    input.expectedProtocolVersion ?? MEMBRANE_BOOTSTRAP_PROTOCOL_VERSION;
  const environment = input.environment ?? process.env;
  const mode = input.mode ?? 'help';

  if (mode !== 'help' && mode !== 'rpc') {
    fail('launch-mode', 'help or rpc', mode);
  }

  if (!RUN_ID_PATTERN.test(runId)) {
    fail('run-id', 'run-id matching Membrane bootstrap epoch v4 UUID', runId);
  }

  const host = assertHostInstallation(expectedHostVersion);
  const expectedAdapterDigest =
    input.expectedAdapterDigest ?? readExpectedAdapterDigestFile(input.expectedAdapterDigestPath);

  if (!existsSync(adapterPath)) {
    fail('adapter-file', 'existing trusted adapter file', 'missing adapter file');
  }

  const adapterDigest = sha256File(adapterPath);
  if (adapterDigest !== expectedAdapterDigest) {
    fail('adapter-digest', expectedAdapterDigest, adapterDigest);
  }

  let adapterBundle = null;
  /** @type {string | null} */
  let adapterBundleManifestPath = null;
  if (input.adapterBundle !== undefined) {
    const manifestPath = assertAbsolutePath(
      input.adapterBundle.manifestPath,
      'adapterBundle.manifestPath',
    );
    if (
      typeof input.adapterBundle.bundleDigest !== 'string' ||
      !/^[0-9a-f]{64}$/.test(input.adapterBundle.bundleDigest)
    ) {
      fail(
        'adapter-bundle-digest',
        'lowercase SHA-256 adapter bundle digest',
        String(input.adapterBundle.bundleDigest),
      );
    }
    adapterBundle = verifyAdapterBundle({
      root: repoRoot,
      manifestPath,
      entryPath: adapterPath,
      expectedBundleDigest: input.adapterBundle.bundleDigest,
    });
    adapterBundleManifestPath = manifestPath;
  }

  if (expectedProtocolVersion !== MEMBRANE_BOOTSTRAP_PROTOCOL_VERSION) {
    fail('adapter-protocol', MEMBRANE_BOOTSTRAP_PROTOCOL_VERSION, expectedProtocolVersion);
  }

  const forbidden = forbiddenEnvironmentDiagnostic(environment);
  if (forbidden) {
    fail(forbidden.stage, forbidden.expected, forbidden.actual);
  }

  const runRoot = input.runRoot
    ? assertAbsolutePath(input.runRoot, 'runRoot')
    : mkdtempSync(join(tmpdir(), 'membrane-pi-'));
  mkdirSync(runRoot, { recursive: true });

  const projectRoot = join(runRoot, 'project');
  const agentDir = join(runRoot, 'agent');
  const sessionDir = join(runRoot, 'session');
  mkdirSync(projectRoot, { recursive: true });
  mkdirSync(agentDir, { recursive: true });
  mkdirSync(sessionDir, { recursive: true });

  /** @type {string | null} */
  let hostEvidencePath = null;
  if (input.hostEvidencePath !== undefined) {
    hostEvidencePath = assertAbsolutePath(input.hostEvidencePath, 'hostEvidencePath');
  }

  /** @type {Record<string, string>} */
  const adapterEnvironment = {
    TONO_ADAPTER_DIGEST: adapterDigest,
  };
  if (hostEvidencePath !== null) {
    adapterEnvironment.TONO_HOST_EVIDENCE_FILE = hostEvidencePath;
  }
  if (adapterBundle !== null && adapterBundleManifestPath !== null) {
    adapterEnvironment.TONO_ADAPTER_BUNDLE_ROOT = repoRoot;
    adapterEnvironment.TONO_ADAPTER_BUNDLE_MANIFEST = adapterBundleManifestPath;
    adapterEnvironment.TONO_ADAPTER_BUNDLE_DIGEST = adapterBundle.bundleDigest;
  }
  /** @type {string[]} */
  const approvedToolNames = ['read'];
  let policyDigest = null;
  if (input.policyPack !== undefined) {
    const manifestPath = assertAbsolutePath(
      input.policyPack.manifestPath,
      'policyPack.manifestPath',
    );
    const lockPath = assertAbsolutePath(input.policyPack.lockPath, 'policyPack.lockPath');
    const entryPath = assertAbsolutePath(input.policyPack.entryPath, 'policyPack.entryPath');
    if (
      typeof input.policyPack.policyDigest !== 'string' ||
      !/^[0-9a-f]{64}$/.test(input.policyPack.policyDigest)
    ) {
      fail(
        'policy-digest',
        'lowercase SHA-256 policy digest',
        String(input.policyPack.policyDigest),
      );
    }
    const kernelBackend = input.policyPack.kernelBackend ?? 'quickjs';
    if (kernelBackend !== 'quickjs' && kernelBackend !== 'wasmtime') {
      fail('kernel-backend', 'quickjs or wasmtime', String(kernelBackend));
    }
    const kernelDaemon =
      input.policyPack.kernelDaemon === undefined
        ? null
        : assertAbsolutePath(input.policyPack.kernelDaemon, 'policyPack.kernelDaemon');
    if (kernelBackend === 'wasmtime' && kernelDaemon === null) {
      fail('kernel-daemon', 'absolute Wasmtime daemon path', 'missing');
    }
    if (kernelBackend === 'quickjs' && kernelDaemon !== null) {
      fail('kernel-daemon', 'no Wasmtime daemon for the quickjs backend', kernelDaemon);
    }
    const policy = loadPolicyPack({
      manifestPath,
      lockPath,
      entryPath,
      expectedPolicyDigest: input.policyPack.policyDigest,
    });
    policyDigest = policy.policyDigest;
    adapterEnvironment.TONO_POLICY_MANIFEST = manifestPath;
    adapterEnvironment.TONO_POLICY_LOCK = lockPath;
    adapterEnvironment.TONO_GUEST_ARTIFACT = entryPath;
    adapterEnvironment.TONO_POLICY_DIGEST = policyDigest;
    adapterEnvironment.TONO_KERNEL_BACKEND = kernelBackend;
    if (kernelDaemon !== null) {
      adapterEnvironment.TONO_KERNEL_DAEMON = kernelDaemon;
    }
    const tools = policy.capabilities.tools;
    if (typeof tools === 'object' && tools !== null && !Array.isArray(tools)) {
      const register = /** @type {Record<string, unknown>} */ (tools).register;
      if (Array.isArray(register)) {
        for (const name of register) {
          if (typeof name === 'string' && !approvedToolNames.includes(name)) {
            approvedToolNames.push(name);
          }
        }
      }
    }
  }

  const protectedArgs = [
    ...(mode === 'rpc' ? ['--mode', 'rpc'] : ['--help', '--no-session']),
    '--no-extensions',
    '--no-approve',
    '--offline',
    '--no-mcp',
    '--no-skills',
    '--no-prompt-templates',
    '--no-themes',
    '--no-context-files',
    '--tools',
    approvedToolNames.join(','),
    '--agent-dir',
    agentDir,
    '--session-dir',
    sessionDir,
    '--extension',
    adapterPath,
  ];

  const protectedEnv = buildMinimalEnvironment(environment, {
    PI_OFFLINE: '1',
    TONO_HOST: 'pi',
    TONO_LAUNCH_MODE: 'managed',
    TONO_RUN_ID: runId,
    TONO_TRACE_FILE: traceFile,
    ...adapterEnvironment,
  });

  return {
    runId,
    hostPackage: host.hostPackage,
    hostVersion: host.hostVersion,
    protocolVersion: MEMBRANE_BOOTSTRAP_PROTOCOL_VERSION,
    adapterPath,
    adapterDigest,
    piCliPath: host.piCliPath,
    piDigest: host.piDigest,
    runRoot,
    projectRoot,
    agentDir,
    sessionDir,
    traceFile,
    mode,
    policyDigest,
    adapterBundleDigest: adapterBundle?.bundleDigest ?? null,
    hostEvidencePath,
    protectedArgs,
    protectedEnv,
  };
}

/**
 * Emit wrapper-owned `host_spawn` immediately before host creation.
 *
 * @param {ProtectedLaunchPlan} plan
 */
function writeHostSpawn(plan) {
  const writer = createTraceWriter(plan.traceFile, {
    runId: plan.runId,
    host: 'pi',
    launchMode: 'managed',
  });
  writer.write({
    eventType: 'host_spawn',
    identity: 'membrane-pi',
    sourcePath: '<wrapper>',
    artifactDigest: plan.piDigest,
  });
  writer.close();
}

/**
 * Start a protected RPC host with pipe-backed stdio for lifecycle automation.
 *
 * @param {ProtectedLaunchPlan} plan
 */
export function startProtectedPi(plan) {
  writeHostSpawn(plan);
  return spawn(process.execPath, [plan.piCliPath, ...plan.protectedArgs], {
    cwd: plan.projectRoot,
    env: plan.protectedEnv,
    stdio: ['pipe', 'pipe', 'pipe'],
    windowsHide: true,
  });
}

/**
 * Start one protected host and wait for it to exit.
 *
 * @param {ProtectedLaunchPlan} plan
 */
export function launchProtectedPi(plan) {
  writeHostSpawn(plan);
  return spawnSync(process.execPath, [plan.piCliPath, ...plan.protectedArgs], {
    cwd: plan.projectRoot,
    env: plan.protectedEnv,
    encoding: 'utf8',
    killSignal: 'SIGKILL',
    timeout: 20_000,
    windowsHide: true,
  });
}

/**
 * @param {ProtectedLaunchInput} input
 */
export function runProtectedLaunch(input) {
  const plan = createProtectedPlan(input);
  const result = launchProtectedPi(plan);
  return { plan, result };
}

/**
 * @returns {{ adapterPath: string, adapterDigestPath: string }}
 */
export function getDefaultAdapterPaths() {
  return {
    adapterPath: defaultAdapterPath,
    adapterDigestPath: defaultAdapterDigestPath,
  };
}
