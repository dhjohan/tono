/**
 * Windows Tier 2 AppContainer launch boundary. The Rust binary remains the
 * OS-specific confinement mechanism; this module is the only membrane path
 * that invokes it and requires an admitted one-use launch authorization.
 */

import { Buffer } from 'node:buffer';
import childProcess from 'node:child_process';
import { realpathSync, statSync } from 'node:fs';
import { isAbsolute } from 'node:path';
import { fileURLToPath } from 'node:url';
import { TextDecoder } from 'node:util';

import {
  WINDOWS_APPCONTAINER_PROFILE,
  assertTier2LaunchAuthorization,
  authorizeTier2Launch,
  createTier2PolicyPack,
} from '../host/tier2-policy-pack.mjs';
import { createTier2Lifecycle } from '../host/tier2-lifecycle.mjs';
import { canonicalTier2Runtime, readTier2Environment, stageTier2Launch } from './launch-root.mjs';

const DEFAULT_LAUNCHER = fileURLToPath(
  new URL(
    '../../../runtime/tier2-appcontainer/target/debug/tono-tier2-appcontainer.exe',
    import.meta.url,
  ),
);
const MAX_OUTPUT_BYTES = 65536;

/**
 * @typedef {Object} WindowsTier2RunResult
 * @property {'exited' | 'timeout' | 'output-limit' | 'malformed-output'} status
 * @property {number | null} exitCode
 * @property {string | null} signal
 * @property {string} stdout
 * @property {string} stderr
 * @property {number} durationMs
 * @property {boolean} observedExit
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
 * Run one authorized artifact closure under AppContainer.
 *
 * @param {unknown} authorization
 * @param {{ launcherPath?: string, environment?: Record<string, string>, inheritableCanaryPath?: string, lifecycle?: import('../host/tier2-lifecycle.mjs').Tier2LifecycleOptions }} [options]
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
  const runtimePath = canonicalTier2Runtime(process.execPath);
  const environment = readTier2Environment(options.environment);
  const staged = stageTier2Launch(authorization, 'win32');
  const startedAt = Date.now();
  try {
    const profileName = `tono-tier2-${admitted.tier2PolicyDigest.slice(0, 16)}`;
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
    try {
      lifecycle?.processStarted(admitted);
      const result = await new Promise((resolve, reject) => {
        /** @type {Buffer[]} */
        const stdoutChunks = [];
        /** @type {Buffer[]} */
        const stderrChunks = [];
        let retainedBytes = 0;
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
        child.once('error', reject);
        child.once('close', (exitCode, signal) => {
          observed = true;
          /** @type {WindowsTier2RunResult['status']} */
          let status = exitCode === 124 ? 'timeout' : exitCode === 125 ? 'output-limit' : 'exited';
          let stdout = '';
          let stderr = '';
          try {
            stdout = new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(stdoutChunks));
            stderr = new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(stderrChunks));
          } catch {
            status = 'malformed-output';
          }
          resolve({
            status,
            exitCode,
            signal,
            stdout,
            stderr,
            durationMs: Date.now() - startedAt,
            observedExit: true,
          });
        });
      });
      lifecycle?.processStopped(admitted, result.status);
      return result;
    } catch (error) {
      if (!observed) {
        child.kill();
        await new Promise((resolve) => {
          const timer = setTimeout(resolve, 5000);
          child.once('close', () => {
            clearTimeout(timer);
            resolve(undefined);
          });
        });
      }
      throw error;
    }
  } finally {
    staged.cleanup();
  }
}

/**
 * Integrated admission + authorization + AppContainer launch. Consent failures
 * throw before the launcher path is resolved or any subprocess is spawned.
 *
 * @param {Parameters<typeof createTier2PolicyPack>[0]} packInput
 * @param {{ launcherPath?: string, environment?: Record<string, string>, inheritableCanaryPath?: string, lifecycle?: import('../host/tier2-lifecycle.mjs').Tier2LifecycleOptions }} [options]
 * @param {{ platform?: string, arch?: string }} [host]
 * @returns {Promise<WindowsTier2RunResult>}
 */
export async function launchWindowsTier2(packInput, options = {}, host = {}) {
  const pack = createTier2PolicyPack(packInput);
  return runWindowsAppContainer(authorizeTier2Launch(pack), options, host);
}

export const WINDOWS_APPCONTAINER_LAUNCHER_PROFILE = WINDOWS_APPCONTAINER_PROFILE;
