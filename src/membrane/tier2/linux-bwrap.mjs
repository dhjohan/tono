/**
 * Linux Tier 2 bubblewrap launcher (`docs/tier2-os-sandbox-spec.md` §4.1).
 * Every spawn consumes a branded one-use authorization and stages the exact
 * approved artifact closure. Callers cannot supply a guest directory, guest
 * executable, argv, or resource budget.
 */

import { Buffer } from 'node:buffer';
import childProcess from 'node:child_process';
import { closeSync, mkdtempSync, openSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { TextDecoder } from 'node:util';

import {
  LINUX_BWRAP_PROFILE,
  assertTier2LaunchAuthorization,
  authorizeTier2Launch,
  createTier2PolicyPack,
} from '../host/tier2-policy-pack.mjs';
import { createTier2Lifecycle } from '../host/tier2-lifecycle.mjs';
import {
  canonicalTier2Runtime,
  readTier2Environment,
  requireQuarantinePath,
  stageTier2Launch,
} from './launch-root.mjs';
import {
  createLinuxCgroup,
  disposeLinuxCgroup,
  killLinuxCgroup,
  linuxCgroupCpuStat,
  linuxCgroupMemoryCurrent,
  linuxCgroupProcessIds,
} from './linux-cgroup.mjs';
import { buildLinuxSeccompFilter } from './seccomp-filter.mjs';
import { waitForChildClose, waitForChildSpawn } from './child-process.mjs';
import { quarantineAdmissionDenialForPath } from './quarantine-gate.mjs';

export const BWRAP_PINNED_VERSION = '0.9.0';
export const BWRAP_PINNED_PACKAGE_REVISION = '0.9.0-1ubuntu0.3';
/**
 * @param {AbortSignal | undefined} signal
 * @returns {boolean}
 */
function isAbortRequested(signal) {
  return signal?.aborted === true;
}

const SECCOMP_FD = 3;
const MAX_OUTPUT_BYTES = 65536;
export const GUEST_MOUNT = '/guest';
export const RUNTIME_MOUNT = '/runtime/node';

/**
 * @typedef {Object} LinuxBwrapRunOptions
 * @property {Record<string, string>} [environment] explicit wrapper allowlisted env
 * @property {AbortSignal} [signal] wrapper-initiated terminal disposal
 * @property {import('../host/tier2-lifecycle.mjs').Tier2LifecycleOptions} [lifecycle]
 */

/**
 * Options for the integrated launch. `quarantinePath` is mandatory: the
 * quarantine admission gate runs on every launch and refuses to proceed
 * without an absolute wrapper-owned store path.
 *
 * @typedef {Object} LinuxTier2LaunchOptions
 * @property {string} quarantinePath wrapper-owned trusted quarantine store path;
 *   required and absolute; never supplied by the guest or a caller of the
 *   launch contract
 * @property {Record<string, string>} [environment] explicit wrapper allowlisted env
 * @property {AbortSignal} [signal] wrapper-initiated terminal disposal
 * @property {import('../host/tier2-lifecycle.mjs').Tier2LifecycleOptions} [lifecycle]
 */

/**
 * @typedef {Object} LinuxBwrapBuildOptions
 * @property {string[]} argv wrapper-owned guest argv
 * @property {string} guestDir staged wrapper-owned guest directory
 * @property {string} runtimePath canonical wrapper runtime executable
 * @property {Record<string, string>} [environment]
 * @property {number} memoryBytes approved memory budget
 * @property {number} cpuSeconds approved CPU budget
 */

/**
 * @typedef {Object} LinuxBwrapRunResult
 * @property {'exited' | 'timeout' | 'output-limit' | 'malformed-output' | 'disposed' | 'memory-limit'} status
 * @property {number | null} exitCode
 * @property {string | null} signal
 * @property {string} stdout
 * @property {string} stderr
 * @property {number} durationMs
 * @property {boolean} observedExit
 * @property {boolean} observedTreeExit
 * @property {number} cgroupPeakMemoryBytes
 * @property {number} cgroupPeakProcesses
 * @property {number[]} cgroupProcessIds
 * @property {import('./linux-cgroup.mjs').LinuxCgroupCpuStat | null} cgroupCpuStat
 */

/**
 * @returns {string | null}
 */
export function readBwrapVersion() {
  const result = childProcess.spawnSync('/usr/bin/bwrap', ['--version'], {
    encoding: 'utf8',
    timeout: 5000,
  });
  if (result.error !== undefined || result.status !== 0) {
    return null;
  }
  return String(result.stdout).trim();
}

/**
 * @returns {string | null}
 */
export function readBwrapPackageRevision() {
  const result = childProcess.spawnSync(
    '/usr/bin/dpkg-query',
    ['-W', '-f=${Version}', 'bubblewrap'],
    { encoding: 'utf8', timeout: 5000 },
  );
  if (result.error !== undefined || result.status !== 0) {
    return null;
  }
  return String(result.stdout).trim();
}

/**
 * @param {string | null} revision
 */
export function assertPinnedBwrapPackageRevision(revision) {
  if (revision !== BWRAP_PINNED_PACKAGE_REVISION) {
    throw new Error(
      `bubblewrap package ${BWRAP_PINNED_PACKAGE_REVISION} is required; found: ${revision ?? 'unavailable'}`,
    );
  }
  return revision;
}

/**
 * @param {string | null} versionString
 * @returns {string}
 */
export function assertPinnedBwrapVersion(versionString) {
  if (versionString !== `bubblewrap ${BWRAP_PINNED_VERSION}`) {
    throw new Error(
      `bubblewrap ${BWRAP_PINNED_VERSION} is required (ADR 0005); found: ${versionString ?? 'unavailable'}`,
    );
  }
  return versionString;
}

/**
 * @param {LinuxBwrapBuildOptions} options
 * @returns {string[]}
 */
function wrapWithLimits(options) {
  return [
    '/usr/bin/prlimit',
    `--cpu=${options.cpuSeconds}`,
    '--nofile=1024',
    '--nproc=64',
    '--fsize=16777216',
    '--',
    ...options.argv,
  ];
}

/**
 * Build the bubblewrap argument vector for one staged authorized run.
 *
 * @param {LinuxBwrapBuildOptions} options
 * @returns {string[]}
 */
export function buildLinuxBwrapArgs(options) {
  const args = [
    '--die-with-parent',
    '--new-session',
    '--unshare-user',
    '--unshare-pid',
    '--unshare-net',
    '--unshare-ipc',
    '--unshare-uts',
    '--clearenv',
    '--setenv',
    'PATH',
    '/usr/bin:/bin',
  ];
  const environment = options.environment ?? {};
  for (const key of Object.keys(environment).sort()) {
    args.push('--setenv', key, environment[key]);
  }
  args.push(
    '--ro-bind',
    '/usr',
    '/usr',
    '--symlink',
    'usr/lib',
    '/lib',
    '--symlink',
    'usr/lib64',
    '/lib64',
    '--symlink',
    'usr/bin',
    '/bin',
    '--symlink',
    'usr/sbin',
    '/sbin',
    '--size',
    '1048576',
    '--tmpfs',
    '/etc',
    '--ro-bind-try',
    '/etc/ld.so.cache',
    '/etc/ld.so.cache',
    '--ro-bind-try',
    '/etc/alternatives',
    '/etc/alternatives',
    '--proc',
    '/proc',
    '--size',
    '1048576',
    '--tmpfs',
    '/dev',
    '--dev-bind',
    '/dev/null',
    '/dev/null',
    '--dev-bind',
    '/dev/zero',
    '/dev/zero',
    '--dev-bind',
    '/dev/urandom',
    '/dev/urandom',
    '--symlink',
    '/proc/self/fd',
    '/dev/fd',
    '--size',
    String(Math.min(options.memoryBytes, 64 * 1024 * 1024)),
    '--tmpfs',
    '/tmp',
    '--ro-bind',
    options.runtimePath,
    RUNTIME_MOUNT,
    '--ro-bind',
    options.guestDir,
    GUEST_MOUNT,
    '--chdir',
    GUEST_MOUNT,
    '--seccomp',
    String(SECCOMP_FD),
    '--',
    ...wrapWithLimits(options),
  );
  return args;
}

/**
 * @param {Uint8Array} bytes
 * @param {boolean} [fatal] when false, truncated multi-byte sequences at the
 *   output cap decode with the replacement character instead of throwing
 * @returns {string}
 */
function decodeOutput(bytes, fatal = true) {
  return new TextDecoder('utf-8', { fatal }).decode(bytes);
}

/**
 * Build a trusted shell attachment that writes its own pid before `exec`, so
 * the sandbox and every descendant are in the cgroup before guest code starts.
 *
 * @param {string} cgroupPath
 * @param {string[]} bwrapArgs
 * @returns {string[]}
 */
export function buildLinuxCgroupShellArgs(cgroupPath, bwrapArgs) {
  return [
    '-c',
    'printf "%s\\n" "$$" > "$1/cgroup.procs" || exit 126\nshift\nexec "$@"',
    'tier2-cgroup',
    cgroupPath,
    '/usr/bin/bwrap',
    ...bwrapArgs,
  ];
}

/**
 * Run one authorized artifact closure under bubblewrap + seccomp.
 *
 * @param {unknown} authorization
 * @param {LinuxBwrapRunOptions} [options]
 * @param {{ platform?: string, arch?: string }} [host]
 * @returns {Promise<LinuxBwrapRunResult>}
 */
async function runLinuxBwrap(authorization, options = {}, host = {}) {
  const admitted = assertTier2LaunchAuthorization(authorization, 'linux');
  const lifecycle = createTier2Lifecycle(options.lifecycle);
  lifecycle?.consentGranted(admitted);
  const platform = host.platform ?? process.platform;
  const arch = host.arch ?? process.arch;
  if (platform !== 'linux' || arch !== 'x64') {
    throw new Error(
      `Tier 2 linux bubblewrap launcher requires linux x64; found ${platform} ${arch}`,
    );
  }
  assertPinnedBwrapVersion(readBwrapVersion());
  assertPinnedBwrapPackageRevision(readBwrapPackageRevision());
  const runtimePath = canonicalTier2Runtime(process.execPath);
  const environment = readTier2Environment(options.environment);
  const startedAt = Date.now();
  /** @type {import('./launch-root.mjs').StagedTier2Launch | null} */
  let staged = null;
  /** @type {string | null} */
  let filterDir = null;
  let filterFd = -1;
  /** @type {ReturnType<typeof createLinuxCgroup> | null} */
  let cgroup = null;
  try {
    staged = stageTier2Launch(authorization, 'linux');
    filterDir = mkdtempSync(join(tmpdir(), 'tono-tier2-seccomp-'));
    const filterPath = join(filterDir, 'seccomp.bpf');
    writeFileSync(filterPath, buildLinuxSeccompFilter(), { flag: 'wx', mode: 0o600 });
    filterFd = openSync(filterPath, 'r');
    if (isAbortRequested(options.signal)) {
      throw new Error('Tier 2 launch disposed before host_spawn');
    }
    cgroup = createLinuxCgroup(admitted.memoryBytes, admitted.cpuSeconds, admitted.timeoutMs);
    const cgroupPath = cgroup.path;
    const entryArgument = `${GUEST_MOUNT}/${admitted.entryPath}`;
    /** @type {Buffer[]} */
    const stdoutChunks = [];
    /** @type {Buffer[]} */
    const stderrChunks = [];
    /** @type {NodeJS.Timeout | undefined} */
    let samplingTimer;
    let cgroupPeakMemoryBytes = 0;
    let cgroupPeakProcesses = 0;
    /** @type {Set<number>} */
    const cgroupProcessIds = new Set();
    let outputBytes = 0;
    let outputLimitHit = false;
    let timedOut = false;
    let disposed = false;
    let memoryLimitHit = false;
    /** @type {Error | null} */
    let backgroundError = null;
    /**
     * @param {string} reason
     */
    const terminate = (reason) => {
      if (reason === 'timeout') {
        timedOut = true;
      } else if (reason === 'disposed') {
        disposed = true;
      } else if (reason === 'memory-limit') {
        memoryLimitHit = true;
      }
      if (child.exitCode === null && child.signalCode === null && !child.kill('SIGKILL')) {
        backgroundError ??= new Error('failed to signal the bubblewrap supervisor');
      }
      try {
        killLinuxCgroup(cgroupPath);
      } catch (error) {
        backgroundError ??= error instanceof Error ? error : new Error(String(error));
      }
    };
    const sampleCgroup = () => {
      try {
        const currentBytes = linuxCgroupMemoryCurrent(cgroupPath);
        cgroupPeakMemoryBytes = Math.max(cgroupPeakMemoryBytes, currentBytes);
        const processIds = linuxCgroupProcessIds(cgroupPath);
        for (const processId of processIds) {
          cgroupProcessIds.add(processId);
        }
        cgroupPeakProcesses = Math.max(cgroupPeakProcesses, processIds.length);
        if (currentBytes >= admitted.memoryBytes) {
          terminate('memory-limit');
          return;
        }
        samplingTimer = setTimeout(sampleCgroup, 10);
      } catch {
        // The run is already completing/disposal has removed the cgroup. Any
        // other read failure is fatal below and cannot be reported as evidence.
        backgroundError ??= new Error('cgroup resource observation failed');
      }
    };
    /**
     * @param {Buffer} chunk
     * @param {Buffer[]} chunks
     */
    const collect = (chunk, chunks) => {
      const remaining = MAX_OUTPUT_BYTES - outputBytes;
      outputBytes += chunk.length;
      if (outputBytes > MAX_OUTPUT_BYTES) {
        if (remaining > 0) {
          chunks.push(chunk.subarray(0, remaining));
        }
        if (!outputLimitHit) {
          outputLimitHit = true;
          terminate('output-limit');
        }
        return;
      }
      chunks.push(chunk);
    };
    const child = childProcess.spawn(
      '/bin/sh',
      buildLinuxCgroupShellArgs(
        cgroupPath,
        buildLinuxBwrapArgs({
          guestDir: staged.guestDir,
          runtimePath,
          argv: [RUNTIME_MOUNT, entryArgument],
          environment,
          memoryBytes: admitted.memoryBytes,
          cpuSeconds: admitted.cpuSeconds,
        }),
      ),
      {
        stdio: ['ignore', 'pipe', 'pipe', filterFd],
        env: {},
        shell: false,
      },
    );
    closeSync(filterFd);
    filterFd = -1;
    child.stdout?.on('data', (/** @type {Buffer} */ chunk) => collect(chunk, stdoutChunks));
    child.stderr?.on('data', (/** @type {Buffer} */ chunk) => collect(chunk, stderrChunks));
    child.stdout?.on('error', () => {
      backgroundError ??= new Error('stdout pipe failed');
    });
    child.stderr?.on('error', () => {
      backgroundError ??= new Error('stderr pipe failed');
    });

    // Attach the completion listeners before awaiting the spawn handshake:
    // a child that exits immediately must not close before the promise
    // observes it, which would otherwise stall until the watchdog expires.
    /** @type {Promise<{ code: number | null, signal: string | null }>} */
    const completionPromise = new Promise((resolve, reject) => {
      child.once('error', reject);
      child.once('close', (code, signal) => resolve({ code, signal }));
    });

    // The start event is published only after the OS confirms the spawn;
    // a failed spawn must surface as a rejected launch, never as a started
    // process.
    await waitForChildSpawn(child);
    if (isAbortRequested(options.signal)) {
      terminate('disposed');
      await waitForChildClose(child, 5000);
      throw new Error('Tier 2 launch disposed before the child started');
    }
    try {
      lifecycle?.processStarted(admitted);
    } catch (error) {
      // Publisher failure must not strand a live child or leave dangling
      // timers: kill the whole tree, reap, then propagate the failure.
      terminate('disposed');
      await waitForChildClose(child, 5000);
      throw error;
    }

    sampleCgroup();
    const timer = setTimeout(() => terminate('timeout'), admitted.timeoutMs);
    const onAbort = () => terminate('disposed');
    options.signal?.addEventListener('abort', onAbort, { once: true });
    if (isAbortRequested(options.signal)) {
      onAbort();
    }

    /** @type {NodeJS.Timeout | undefined} */
    let watchdog;
    const watchdogFailure = new Promise((_, reject) => {
      watchdog = setTimeout(() => {
        backgroundError ??= new Error('secondary bubblewrap close deadline expired');
        terminate('disposed');
        reject(backgroundError);
      }, admitted.timeoutMs + 5000);
    });
    const completion = await Promise.race([completionPromise, watchdogFailure]).finally(() => {
      clearTimeout(timer);
      if (watchdog !== undefined) {
        clearTimeout(watchdog);
      }
      options.signal?.removeEventListener('abort', onAbort);
      if (samplingTimer !== undefined) {
        clearTimeout(samplingTimer);
      }
    });
    if (backgroundError !== null) {
      throw backgroundError;
    }

    /** @type {LinuxBwrapRunResult['status']} */
    let status = outputLimitHit
      ? 'output-limit'
      : memoryLimitHit
        ? 'memory-limit'
        : timedOut
          ? 'timeout'
          : disposed
            ? 'disposed'
            : 'exited';
    let stdout = '';
    let stderr = '';
    try {
      stdout = decodeOutput(Buffer.concat(stdoutChunks), !outputLimitHit);
      stderr = decodeOutput(Buffer.concat(stderrChunks), !outputLimitHit);
    } catch {
      // An output cap can split a multi-byte sequence at the truncation point;
      // that is the output limit, not a malformed guest protocol.
      status = outputLimitHit ? 'output-limit' : 'malformed-output';
      if (!outputLimitHit) {
        terminate('disposed');
      }
    }
    let cgroupCpuStat = null;
    try {
      cgroupCpuStat = linuxCgroupCpuStat(cgroupPath);
    } catch {
      // CpuStat is evidence, not a control; a read failure is reported as
      // absent rather than invented, and the evidence harness fails closed.
      cgroupCpuStat = null;
    }
    // Hand the cgroup to the disposal below exactly once: the finally block
    // must not re-enter disposal (each attempt costs a bounded settle wait).
    const cgroupToDispose = cgroup;
    cgroup = null;
    await disposeLinuxCgroup(cgroupToDispose.path);
    lifecycle?.processStopped(admitted, status);
    return {
      status,
      exitCode: /** @type {number | null} */ (completion.code),
      signal: /** @type {string | null} */ (completion.signal),
      stdout,
      stderr,
      durationMs: Date.now() - startedAt,
      observedExit: true,
      observedTreeExit: true,
      cgroupPeakMemoryBytes,
      cgroupPeakProcesses,
      cgroupProcessIds: [...cgroupProcessIds],
      cgroupCpuStat,
    };
  } finally {
    try {
      if (cgroup !== null) {
        await disposeLinuxCgroup(cgroup.path);
      }
    } finally {
      if (filterFd >= 0) {
        closeSync(filterFd);
      }
      if (filterDir !== null) {
        rmSync(filterDir, { recursive: true, force: true });
      }
      staged?.cleanup();
    }
  }
}

/**
 * Integrated admission + authorization + bubblewrap launch. Consent failures
 * occur before backend discovery or any subprocess creation, and the mandatory
 * quarantine gate runs before authorization consumption or any spawn.
 *
 * @param {Parameters<typeof createTier2PolicyPack>[0]} packInput
 * @param {LinuxTier2LaunchOptions} options
 * @param {{ platform?: string, arch?: string }} [host]
 * @returns {Promise<LinuxBwrapRunResult>}
 */
export async function launchLinuxTier2(packInput, options, host = {}) {
  const pack = createTier2PolicyPack(packInput);
  // Mandatory admission gate: after approval/identity/closure/profile
  // validation and before authorization consumption, backend staging, or any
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
  return runLinuxBwrap(authorizeTier2Launch(pack), options, host);
}

export const LINUX_BWRAP_LAUNCHER_PROFILE = LINUX_BWRAP_PROFILE;
