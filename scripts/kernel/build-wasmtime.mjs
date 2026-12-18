/**
 * Build the pinned Wasmtime daemon and return its exact executable path.
 *
 * Cargo.lock and rust-toolchain.toml are required. The build has no network-installed
 * lifecycle script. This helper is used only by the kernel evidence harness and CI.
 */

import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const MANIFEST_PATH = fileURLToPath(
  new URL('../../runtime/wasmtime-daemon/Cargo.toml', import.meta.url),
);
const LOCK_PATH = fileURLToPath(
  new URL('../../runtime/wasmtime-daemon/Cargo.lock', import.meta.url),
);
const TARGET_ROOT = fileURLToPath(
  new URL('../../runtime/wasmtime-daemon/target/release/', import.meta.url),
);

/**
 * @returns {string}
 */
export function wasmtimeDaemonPath() {
  return join(
    TARGET_ROOT,
    process.platform === 'win32' ? 'membrane-wasmtime-daemon.exe' : 'membrane-wasmtime-daemon',
  );
}

/**
 * @returns {string}
 */
export function rustVersion() {
  const result = spawnSync('rustc', ['--version'], { encoding: 'utf8' });
  return result.status === 0 ? String(result.stdout).trim() : 'unknown';
}

/**
 * @returns {string}
 */
export function ensureWasmtimeDaemon() {
  if (!existsSync(LOCK_PATH)) {
    throw new Error('runtime/wasmtime-daemon/Cargo.lock is required');
  }
  const lock = readFileSync(LOCK_PATH, 'utf8');
  if (!lock.includes('name = "wasmtime"') || !lock.includes('version = "51.0.2"')) {
    throw new Error('Cargo.lock does not pin wasmtime 51.0.2');
  }
  const build = spawnSync(
    'cargo',
    ['build', '--release', '--locked', '--manifest-path', MANIFEST_PATH],
    { stdio: 'inherit' },
  );
  if (build.error !== undefined || build.status !== 0) {
    throw new Error('Wasmtime daemon release build failed');
  }
  const daemonPath = wasmtimeDaemonPath();
  if (!existsSync(daemonPath)) {
    throw new Error('Wasmtime daemon binary was not produced');
  }
  return daemonPath;
}
