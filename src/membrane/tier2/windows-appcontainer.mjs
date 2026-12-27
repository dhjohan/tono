/**
 * Windows Tier 2 AppContainer launch boundary. The Rust binary remains the
 * OS-specific confinement mechanism; this module is the only membrane path
 * that invokes it and requires an admitted one-use launch authorization.
 */

import { Buffer } from 'node:buffer';
import childProcess from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { mkdtempSync, readFileSync, realpathSync, rmSync, statSync } from 'node:fs';
import { isAbsolute, join } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { TextDecoder } from 'node:util';

import {
  WINDOWS_APPCONTAINER_PROFILE,
  assertTier2LaunchAuthorization,
  authorizeTier2Launch,
  createTier2PolicyPack,
} from '../host/tier2-policy-pack.mjs';
import { quarantineAdmissionDenialForPath } from './quarantine-gate.mjs';
import { parseStrictJson } from '../json/strict-json.mjs';
import { createTier2Lifecycle } from '../host/tier2-lifecycle.mjs';
import {
  canonicalTier2Runtime,
  readTier2Environment,
  requireQuarantinePath,
  stageTier2Launch,
} from './launch-root.mjs';
import { waitForChildClose, waitForChildSpawn } from './child-process.mjs';
import { verifyLauncherExecutable } from './launcher-pin.mjs';

const DEFAULT_LAUNCHER = fileURLToPath(
  new URL(
    '../../../runtime/tier2-appcontainer/target/debug/tono-tier2-appcontainer.exe',
    import.meta.url,
  ),
);
const MAX_OUTPUT_BYTES = 65536;
const MAX_CONTROL_BYTES = 8192;

const CONTROL_DISPOSITIONS = new Set(['natural', 'timeout', 'output-limit']);
const CONTROL_KEYS = new Set([
  'disposition',
  'exitCode',
  'peakJobMemoryBytes',
  'peakProcessMemoryBytes',
  'totalUserTime100ns',
  'totalKernelTime100ns',
  'totalProcesses',
  'totalTerminatedProcesses',
  'profileDeleted',
]);

/**
 * @typedef {Object} Tier2LauncherControl
 * @property {'natural' | 'timeout' | 'output-limit'} disposition
 * @property {number} exitCode
 * @property {number} peakJobMemoryBytes
 * @property {number} peakProcessMemoryBytes
 * @property {number} totalUserTime100ns
 * @property {number} totalKernelTime100ns
 * @property {number} totalProcesses
 * @property {number} totalTerminatedProcesses
 * @property {boolean} profileDeleted whether the per-launch AppContainer profile was deleted
 */

/**
 * Parse and validate the wrapper-owned control file the launcher writes as its
 * final act. The schema is closed: a disposition from a fixed vocabulary and
 * non-negative integer counters, nothing else.
 *
 * @param {string} text
 * @returns {Tier2LauncherControl}
 */
export function parseTier2LauncherControl(text) {
  /** @type {import('../json/strict-json.mjs').StrictJsonValue} */
  let parsed;
  try {
    parsed = parseStrictJson(text, 'lockfile');
  } catch (error) {
    throw new Error('Tier 2 launcher control file is not strict JSON', { cause: error });
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new Error('Tier 2 launcher control file must be a JSON object');
  }
  const record = /** @type {Record<string, unknown>} */ (parsed);
  // The schema is closed: unexpected keys are rejected so a launcher that
  // smuggles extra fields cannot pass as honest.
  for (const key of Object.keys(record)) {
    if (!CONTROL_KEYS.has(key)) {
      throw new Error(`Tier 2 launcher control has an unexpected field: ${key}`);
    }
  }
  for (const key of CONTROL_KEYS) {
    if (!Object.prototype.hasOwnProperty.call(record, key)) {
      throw new Error(`Tier 2 launcher control is missing field: ${key}`);
    }
  }
  if (typeof record.disposition !== 'string' || !CONTROL_DISPOSITIONS.has(record.disposition)) {
    throw new Error('Tier 2 launcher control disposition is not a known value');
  }
  /** @param {string} name @returns {number} */
  const counter = (name) => {
    const value = record[name];
    if (
      typeof value !== 'number' ||
      !Number.isFinite(value) ||
      !Number.isSafeInteger(value) ||
      value < 0
    ) {
      throw new Error(`Tier 2 launcher control field ${name} must be a non-negative safe integer`);
    }
    return value;
  };
  return {
    disposition: /** @type {'natural' | 'timeout' | 'output-limit'} */ (record.disposition),
    exitCode: counter('exitCode'),
    peakJobMemoryBytes: counter('peakJobMemoryBytes'),
    peakProcessMemoryBytes: counter('peakProcessMemoryBytes'),
    totalUserTime100ns: counter('totalUserTime100ns'),
    totalKernelTime100ns: counter('totalKernelTime100ns'),
    totalProcesses: counter('totalProcesses'),
    totalTerminatedProcesses: counter('totalTerminatedProcesses'),
    profileDeleted: (() => {
      const value = record.profileDeleted;
      if (typeof value !== 'boolean') {
        throw new Error('Tier 2 launcher control field profileDeleted must be a boolean');
      }
      return value;
    })(),
  };
}

/**
 * @typedef {Object} WindowsTier2RunResult
 * @property {'exited' | 'timeout' | 'output-limit' | 'malformed-output'} status
 * @property {number | null} exitCode
 * @property {string | null} signal
 * @property {string} stdout
 * @property {string} stderr
 * @property {number} durationMs
 * @property {boolean} observedExit
 * @property {string} launcherExecutableSha256 digest of the exact executable that was spawned
 * @property {Tier2LauncherControl | null} control launcher-reported disposition and Job Object accounting, or null when the control file was missing/invalid
 * @property {string | null} controlError why the control file could not be honoured, if it was not
 */

/**
 * @param {string} executable
 * @returns {string}
 */
function canonicalLauncher(executable) {
  if (!isAbsolute(executable)) {
    throw new Error('Tier 2 AppContainer launcher path must be absolute');
  }
  const canonical = realpathSync.native(executable);
  if (!statSync(canonical).isFile()) {
    throw new Error('Tier 2 AppContainer launcher must be a regular file');
  }
  return canonical;
}

/**
 * Run one authorized artifact closure under AppContainer. This is the backend
 * stage: it consumes a branded one-use authorization directly and is not a
 * managed launch entry point. The mandatory quarantine admission gate is
 * enforced by the integrated `launchWindowsTier2` entry point before any
 * authorization is issued or consumed.
 *
 * @param {unknown} authorization
 * @param {{ launcherPath?: string, launcherPinPath?: string, environment?: Record<string, string>, inheritableCanaryPath?: string, lifecycle?: import('../host/tier2-lifecycle.mjs').Tier2LifecycleOptions }} [options]
 * @param {{ platform?: string, arch?: string }} [host]
 * @returns {Promise<WindowsTier2RunResult>}
 */
export async function runWindowsAppContainer(authorization, options = {}, host = {}) {
  const admitted = assertTier2LaunchAuthorization(authorization, 'win32');
  const lifecycle = createTier2Lifecycle(options.lifecycle);
  lifecycle?.consentGranted(admitted);
  const platform = host.platform ?? process.platform;
  const arch = host.arch ?? process.arch;
  if (platform !== 'win32' || arch !== 'x64') {
    throw new Error(`Tier 2 AppContainer launcher requires win32 x64; found ${platform} ${arch}`);
  }
  const launcherPath = canonicalLauncher(options.launcherPath ?? DEFAULT_LAUNCHER);
  // Pre-spawn binding: the exact bytes about to be spawned must match the
  // wrapper-pinned digest, or no launch happens at all.
  const launcherExecutableSha256 = verifyLauncherExecutable(launcherPath, options.launcherPinPath);
  const runtimePath = canonicalTier2Runtime(process.execPath);
  const environment = readTier2Environment(options.environment);
  const staged = stageTier2Launch(authorization, 'win32');
  const controlDir = mkdtempSync(join(tmpdir(), 'tono-tier2-control-'));
  const controlPath = join(controlDir, 'control.json');
  const startedAt = Date.now();
  try {
    // Per-launch profile: the digest prefix binds it to the approved policy,
    // the random suffix makes every launch unique so profiles can never
    // accumulate or be pre-created. The launcher deletes it on exit.
    const profileName = `tono-tier2-${admitted.tier2PolicyDigest.slice(0, 16)}-${randomBytes(8).toString('hex')}`;
    const args = [
      'run',
      '--profile-name',
      profileName,
      '--sandbox-root',
      staged.rootDir,
      '--guest-dir',
      staged.guestDir,
      '--writable-dir',
      staged.writableDir,
      '--timeout-ms',
      String(admitted.timeoutMs),
      '--memory-bytes',
      String(admitted.memoryBytes),
      '--cpu-seconds',
      String(admitted.cpuSeconds),
      '--max-output-bytes',
      String(MAX_OUTPUT_BYTES),
      '--control-file',
      controlPath,
    ];
    if (options.inheritableCanaryPath !== undefined) {
      args.push('--inheritable-canary', canonicalTier2Runtime(options.inheritableCanaryPath));
    }
    for (const [key, value] of Object.entries(environment)) {
      args.push('--env', `${key}=${value}`);
    }
    args.push(
      '--',
      runtimePath,
      '--preserve-symlinks',
      '--preserve-symlinks-main',
      staged.entryPath,
    );

    const child = childProcess.spawn(launcherPath, args, {
      stdio: ['ignore', 'pipe', 'pipe'],
      env: {},
      shell: false,
      windowsHide: true,
    });
    let observed = false;
    let spawned = false;
    try {
      /** @type {Buffer[]} */
      const stdoutChunks = [];
      /** @type {Buffer[]} */
      const stderrChunks = [];
      let retainedBytes = 0;
      /** @type {Error | null} */
      let pipeError = null;
      /**
       * @param {Buffer} chunk
       * @param {Buffer[]} chunks
       */
      function collect(chunk, chunks) {
        retainedBytes += chunk.length;
        if (retainedBytes <= MAX_OUTPUT_BYTES * 2) {
          chunks.push(chunk);
        } else {
          child.kill();
        }
      }
      child.stdout?.on('data', (/** @type {Buffer} */ chunk) => collect(chunk, stdoutChunks));
      child.stderr?.on('data', (/** @type {Buffer} */ chunk) => collect(chunk, stderrChunks));
      child.stdout?.on('error', (error) => {
        pipeError ??= new Error('stdout pipe failed', { cause: error });
      });
      child.stderr?.on('error', (error) => {
        pipeError ??= new Error('stderr pipe failed', { cause: error });
      });

      // The start event is published only after the OS confirms the spawn;
      // a failed spawn must surface as a rejected launch, never as a started
      // process.
      await waitForChildSpawn(child);
      spawned = true;
      try {
        lifecycle?.processStarted(admitted);
      } catch (error) {
        // Publisher failure must not strand a live child: signal it now and
        // let the outer catch reap it before the error propagates. No
        // process_stopped is published for a run that never started cleanly.
        child.kill();
        throw error;
      }
      const closed = await new Promise((resolve, reject) => {
        child.once('error', reject);
        child.once('close', (exitCode, signal) => {
          observed = true;
          resolve({ exitCode, signal });
        });
      });
      /** @type {Tier2LauncherControl | null} */
      let control = null;
      /** @type {string | null} */
      let controlError = null;
      try {
        const rawControl = readFileSync(controlPath);
        if (rawControl.length > MAX_CONTROL_BYTES) {
          throw new Error('Tier 2 launcher control file exceeds the size bound');
        }
        control = parseTier2LauncherControl(rawControl.toString('utf8'));
      } catch (error) {
        controlError = error instanceof Error ? error.message : String(error);
      }
      /** @type {WindowsTier2RunResult['status']} */
      let status =
        control === null
          ? closed.exitCode === 124
            ? 'timeout'
            : closed.exitCode === 125
              ? 'output-limit'
              : 'exited'
          : control.disposition === 'natural'
            ? 'exited'
            : control.disposition;
      let stdout = '';
      let stderr = '';
      try {
        stdout = new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(stdoutChunks));
        stderr = new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(stderrChunks));
      } catch {
        status = 'malformed-output';
      }
      const result = {
        status,
        exitCode: closed.exitCode,
        signal: closed.signal,
        stdout,
        stderr,
        durationMs: Date.now() - startedAt,
        observedExit: true,
        launcherExecutableSha256,
        control,
        controlError,
      };
      if (pipeError !== null) {
        throw pipeError;
      }
      lifecycle?.processStopped(admitted, result.status);
      return result;
    } catch (error) {
      if (!observed && spawned) {
        child.kill();
        await waitForChildClose(child, 5000);
      }
      throw error;
    }
  } finally {
    staged.cleanup();
    rmSync(controlDir, { recursive: true, force: true });
  }
}

/**
 * Options for the integrated launch. `quarantinePath` is mandatory: the
 * quarantine admission gate runs on every launch and refuses to proceed
 * without an absolute wrapper-owned store path.
 *
 * @typedef {Object} WindowsTier2LaunchOptions
 * @property {string} quarantinePath wrapper-owned trusted quarantine store path;
 *   required and absolute; never supplied by the guest or a caller of the
 *   launch contract
 * @property {string} [launcherPath] explicit wrapper-owned launcher executable
 * @property {string} [launcherPinPath] explicit wrapper-owned launcher pin file
 * @property {Record<string, string>} [environment] explicit wrapper allowlisted env
 * @property {string} [inheritableCanaryPath] wrapper-owned inheritable canary for
 *   descriptor-hygiene evidence
 * @property {import('../host/tier2-lifecycle.mjs').Tier2LifecycleOptions} [lifecycle]
 */

/**
 * Integrated admission + authorization + AppContainer launch. Consent failures
 * throw before the launcher path is resolved or any subprocess is spawned, and
 * the mandatory quarantine gate runs before authorization consumption or any
 * spawn.
 *
 * @param {Parameters<typeof createTier2PolicyPack>[0]} packInput
 * @param {WindowsTier2LaunchOptions} options
 * @param {{ platform?: string, arch?: string }} [host]
 * @returns {Promise<WindowsTier2RunResult>}
 */
export async function launchWindowsTier2(packInput, options, host = {}) {
  const pack = createTier2PolicyPack(packInput);
  // Mandatory admission gate: after approval/identity/closure/profile
  // validation and before authorization consumption, launcher staging, or any
  // spawn. The wrapper-owned store path is required and absolute; a matching
  // quarantine refuses with E_GUEST_QUARANTINED at stage policy, a malformed
  // store refuses with E_SCHEMA_INVALID at stage lockfile, and a missing or
  // relative path refuses with E_SCHEMA_INVALID at stage policy. An omitted or
  // null options record is refused the same way: optional access yields
  // `undefined`, which requireQuarantinePath rejects before the store is read.
  requireQuarantinePath(options?.quarantinePath);
  const denial = quarantineAdmissionDenialForPath(pack, options.quarantinePath);
  if (denial !== null) {
    throw denial;
  }
  return runWindowsAppContainer(authorizeTier2Launch(pack), options, host);
}

export const WINDOWS_APPCONTAINER_LAUNCHER_PROFILE = WINDOWS_APPCONTAINER_PROFILE;
