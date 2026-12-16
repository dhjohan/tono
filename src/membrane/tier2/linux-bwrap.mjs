/**
 * Linux Tier 2 bubblewrap launcher (`docs/tier2-os-sandbox-spec.md` §4.1,
 * ADR 0005 §2).
 *
 * `node:child_process` is allowlisted for this file only, by the same
 * reviewed-boundary discipline ADR 0004 applied to the Wasmtime launcher.
 * The launcher is the only code path that may create a Tier 2 subprocess on
 * Linux, and it fails closed at every step: wrong platform, missing or
 * version-mismatched `bwrap`, non-absolute guest directory, or an unbuildable
 * seccomp filter all refuse before any spawn. Admission itself (consent,
 * digests, tier) is the policy pack's job; this launcher consumes an already
 * admitted argv and confines it.
 *
 * Confinement is defense in depth around the subprocess, never a capability
 * grant: namespaces are unshared, the network namespace has no connectivity,
 * the environment is scrubbed to `PATH` plus caller-listed entries, only the
 * approved guest directory and the read-only system paths are bound, output
 * is capped, and a supervisor deadline kills the whole namespace tree
 * (`--die-with-parent` plus PID-namespace init exit) with the exit observed.
 */

import { Buffer } from 'node:buffer';
import { spawn, spawnSync } from 'node:child_process';
import { closeSync, existsSync, mkdtempSync, openSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { isAbsolute, join } from 'node:path';

import { LINUX_BWRAP_PROFILE } from '../host/tier2-policy-pack.mjs';
import { buildLinuxSeccompFilter } from './seccomp-filter.mjs';

/** Pinned bubblewrap upstream version prefix (ADR 0005 §2). */
export const BWRAP_PINNED_VERSION = '0.9.0';

/** FD number the seccomp filter occupies in the bubblewrap child. */
const SECCOMP_FD = 3;

/** In-sandbox mount point for the approved guest directory. */
export const GUEST_MOUNT = '/guest';

/**
 * @typedef {Object} LinuxBwrapRunOptions
 * @property {string[]} argv wrapper-owned guest argv (argv[0] absolute)
 * @property {string} guestDir absolute host guest directory, bound read-only
 * @property {Record<string, string>} [environment] extra allowlisted env
 * @property {number} [timeoutMs] supervisor deadline outside guest control
 * @property {number} [maxOutputBytes] combined stdout/stderr cap
 * @property {number} [memoryBytes] RLIMIT_AS via prlimit when set
 * @property {number} [cpuSeconds] RLIMIT_CPU via prlimit when set
 */

/**
 * @typedef {Object} LinuxBwrapRunResult
 * @property {'exited' | 'timeout' | 'output-limit'} status
 * @property {number | null} exitCode
 * @property {string | null} signal
 * @property {string} stdout
 * @property {string} stderr
 * @property {number} durationMs
 * @property {boolean} observedExit close event seen (exit awaited)
 */

/**
 * Read the installed `bwrap --version` string, or null when unavailable.
 *
 * @returns {string | null}
 */
export function readBwrapVersion() {
  const result = spawnSync('bwrap', ['--version'], { encoding: 'utf8', timeout: 5000 });
  if (result.error !== undefined || result.status !== 0) {
    return null;
  }
  return String(result.stdout).trim();
}

/**
 * Require the pinned bubblewrap version. Only the upstream version is gated;
 * the full string (including the distro revision) is recorded in evidence.
 *
 * @param {string | null} versionString
 * @returns {string} the verified version string
 */
export function assertPinnedBwrapVersion(versionString) {
  const prefix = `bubblewrap ${BWRAP_PINNED_VERSION}`;
  if (versionString === null || !versionString.startsWith(prefix)) {
    throw new Error(
      `bubblewrap ${BWRAP_PINNED_VERSION} is required (ADR 0005); found: ${versionString ?? 'unavailable'}`,
    );
  }
  const next = versionString.charAt(prefix.length);
  if (next !== '' && /[0-9.]/.test(next)) {
    throw new Error(
      `bubblewrap ${BWRAP_PINNED_VERSION} is required (ADR 0005); found: ${versionString}`,
    );
  }
  return versionString;
}

/**
 * Wrap guest argv in `prlimit` when resource limits are configured. The
 * wrapper binary is an absolute system path inside the sandbox binds.
 *
 * @param {LinuxBwrapRunOptions} options
 * @returns {string[]}
 */
function wrapWithLimits(options) {
  /** @type {string[]} */
  const wrapper = ['/usr/bin/prlimit'];
  if (options.memoryBytes !== undefined) {
    wrapper.push(`--as=${Math.floor(options.memoryBytes)}`);
  }
  if (options.cpuSeconds !== undefined) {
    wrapper.push(`--cpu=${Math.max(1, Math.floor(options.cpuSeconds))}`);
  }
  wrapper.push('--nofile=1024', '--nproc=64', '--');
  return [...wrapper, ...options.argv];
}

/**
 * Build the bubblewrap argument vector for one confined run. Exported for
 * architecture guards; execution goes through `runLinuxBwrap` only.
 *
 * @param {LinuxBwrapRunOptions} options
 * @returns {string[]}
 */
export function buildLinuxBwrapArgs(options) {
  /** @type {string[]} */
  const args = [
    '--die-with-parent',
    '--new-session',
    // NOTE: networking is denied twice — the network namespace is unshared
    // AND the seccomp filter denies the whole socket family. On the retained
    // Ubuntu 24.04 CI kernel (kernel.apparmor_restrict_unprivileged_userns=1,
    // measured 2026-12-16) unprivileged bubblewrap cannot create its user
    // namespace (uid-map writes denied) and loopback setup in the new netns
    // is denied (RTM_NEWADDR); either failure aborts the launch before the
    // guest runs (fail-closed), and the CI evidence job therefore records
    // runs under sudo with the supervisor uid in the report. See spec §4.1.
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
  const extraEnv = options.environment ?? {};
  for (const key of Object.keys(extraEnv).sort()) {
    args.push('--setenv', key, extraEnv[key]);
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
    '--dev',
    '/dev',
    '--tmpfs',
    '/tmp',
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
 * Run one admitted guest argv under bubblewrap + seccomp and await its exit.
 * Refuses (throws) before spawn on any precondition failure; a refused run
 * never creates a process.
 *
 * @param {LinuxBwrapRunOptions} options
 * @param {{ platform?: string, arch?: string }} [host]
 * @returns {Promise<LinuxBwrapRunResult>}
 */
async function runLinuxBwrap(options, host = {}) {
  const platform = host.platform ?? process.platform;
  const arch = host.arch ?? process.arch;
  if (platform !== 'linux') {
    throw new Error(`Tier 2 linux bubblewrap launcher requires linux; found platform ${platform}`);
  }
  if (arch !== 'x64') {
    throw new Error(`Tier 2 linux bubblewrap launcher requires x64; found arch ${arch}`);
  }
  if (!isAbsolute(options.guestDir) || !existsSync(options.guestDir)) {
    throw new Error(`guestDir must be an existing absolute path: ${options.guestDir}`);
  }
  if (
    !Array.isArray(options.argv) ||
    options.argv.length === 0 ||
    typeof options.argv[0] !== 'string' ||
    !isAbsolute(options.argv[0])
  ) {
    throw new Error('argv must be a non-empty wrapper-owned argv with an absolute argv[0]');
  }
  assertPinnedBwrapVersion(readBwrapVersion());

  const timeoutMs = options.timeoutMs ?? 10000;
  const maxOutputBytes = options.maxOutputBytes ?? 65536;
  const filterDir = mkdtempSync(join(tmpdir(), 'tono-tier2-seccomp-'));
  const filterPath = join(filterDir, 'seccomp.bpf');
  let filterFd = -1;
  const startedAt = Date.now();
  try {
    writeFileSync(filterPath, buildLinuxSeccompFilter());
    filterFd = openSync(filterPath, 'r');
    const child = spawn('bwrap', buildLinuxBwrapArgs(options), {
      stdio: ['ignore', 'pipe', 'pipe', filterFd],
      env: {},
      shell: false,
    });
    // The filter fd is duplicated into the child as fd 3; the parent copy
    // is no longer needed once spawn has forked.
    closeSync(filterFd);
    filterFd = -1;

    /** @type {Buffer[]} */
    const stdoutChunks = [];
    /** @type {Buffer[]} */
    const stderrChunks = [];
    let outputBytes = 0;
    let outputLimitHit = false;
    let timedOut = false;

    const timer = setTimeout(() => {
      timedOut = true;
      child.kill('SIGKILL');
    }, timeoutMs);

    /**
     * @returns {void}
     */
    function killChild() {
      if (!child.killed) {
        child.kill('SIGKILL');
      }
    }

    child.stdout?.on('data', (/** @type {Buffer} */ chunk) => {
      outputBytes += chunk.length;
      if (outputBytes > maxOutputBytes) {
        if (!outputLimitHit) {
          outputLimitHit = true;
          killChild();
        }
        return;
      }
      stdoutChunks.push(chunk);
    });
    child.stderr?.on('data', (/** @type {Buffer} */ chunk) => {
      outputBytes += chunk.length;
      if (outputBytes > maxOutputBytes) {
        if (!outputLimitHit) {
          outputLimitHit = true;
          killChild();
        }
        return;
      }
      stderrChunks.push(chunk);
    });

    /** @type {Promise<{ code: number | null, signal: string | null }>} */
    const completionPromise = new Promise((resolve, reject) => {
      child.once('error', reject);
      child.once('close', (code, signal) => {
        resolve({ code, signal });
      });
    }).finally(() => clearTimeout(timer));
    const completion = await completionPromise;

    return {
      status: outputLimitHit ? 'output-limit' : timedOut ? 'timeout' : 'exited',
      exitCode: completion.code,
      signal: completion.signal,
      stdout: Buffer.concat(stdoutChunks).toString('utf8'),
      stderr: Buffer.concat(stderrChunks).toString('utf8'),
      durationMs: Date.now() - startedAt,
      observedExit: true,
    };
  } finally {
    if (filterFd >= 0) {
      closeSync(filterFd);
    }
    rmSync(filterDir, { recursive: true, force: true });
  }
}

/** The pinned profile this launcher implements. */
export const LINUX_BWRAP_LAUNCHER_PROFILE = LINUX_BWRAP_PROFILE;

export { runLinuxBwrap };
