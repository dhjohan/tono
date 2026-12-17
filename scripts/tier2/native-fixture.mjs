/** Shared checked-in Tier 2 native fixture preparation. No fetched build tools
 * or lifecycle scripts: the pinned Rust compiler builds the dependency-free
 * `cdylib` directly into ignored scratch space. */

import { Buffer } from 'node:buffer';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { approveTier2 } from '../../src/membrane/cli/approval.mjs';

const ENTRY_PATH = fileURLToPath(new URL('../../fixtures/tier2/native-probe.mjs', import.meta.url));
const RUST_SOURCE_PATH = fileURLToPath(
  new URL('../../fixtures/tier2/native-probe.rs', import.meta.url),
);
export const TIER2_GUEST_MARKER = 'TIER2-GUEST-MARKER-OK';
export const TIER2_HOST_CANARY = 'HOST-CANARY-SECRET-DO-NOT-LEAK';

/**
 * @param {string} scratch
 * @param {'tier2-linux-harness' | 'tier2-windows-harness'} pluginId
 */
export function prepareNativeFixture(scratch, pluginId) {
  const rustc = process.env.RUSTC ?? 'rustc';
  const rustVersion = spawnSync(rustc, ['--version'], { encoding: 'utf8', timeout: 10000 });
  const versionText = String(rustVersion.stdout ?? '').trim();
  if (rustVersion.status !== 0 || !versionText.startsWith('rustc 1.100.1 ')) {
    throw new Error(`pinned rustc 1.100.1 is required; found ${versionText || 'unavailable'}`);
  }
  const nativePath = join(scratch, 'native-probe.node');
  const compiled = spawnSync(
    rustc,
    ['--edition', '2024', '--crate-type', 'cdylib', RUST_SOURCE_PATH, '-o', nativePath],
    { encoding: 'utf8', timeout: 120000 },
  );
  if (compiled.status !== 0) {
    throw new Error(`native fixture compilation failed: ${String(compiled.stderr).slice(0, 500)}`);
  }
  const helperPath = join(scratch, 'native-probe-helper.node');
  const helperCompiled = spawnSync(
    rustc,
    ['--edition', '2024', '--crate-type', 'bin', RUST_SOURCE_PATH, '-o', helperPath],
    { encoding: 'utf8', timeout: 120000 },
  );
  if (helperCompiled.status !== 0) {
    throw new Error(
      `native helper compilation failed: ${String(helperCompiled.stderr).slice(0, 500)}`,
    );
  }
  const entryBytes = new Uint8Array(readFileSync(ENTRY_PATH));
  const nativeBytes = new Uint8Array(readFileSync(nativePath));
  const artifacts = [
    { path: 'native-probe.mjs', bytes: entryBytes },
    { path: 'native-probe.node', bytes: nativeBytes },
    { path: 'native-probe-helper.node', bytes: new Uint8Array(readFileSync(helperPath)) },
    { path: 'marker.txt', bytes: new Uint8Array(Buffer.from(`${TIER2_GUEST_MARKER}\n`)) },
  ];
  const manifestText = JSON.stringify({
    schema: 'membrane.v1',
    pluginId,
    version: '0.2.0',
    tier: 2,
    entry: 'native-probe.mjs',
    entrySha256: createHash('sha256').update(entryBytes).digest('hex'),
    hostContracts: { piExtensionApi: '^1.1.0' },
    capabilities: {
      tools: { register: ['native_echo'], allowOverrideBuiltins: false },
      limits: {
        memoryBytes: 536870912,
        initTimeoutMs: 2000,
        callTimeoutMs: 10000,
        fuelPerCall: 50000000,
        maxInflightHostCalls: 4,
      },
    },
  });
  return { artifacts, entryBytes, manifestText, nativePath, rustVersion: versionText };
}

/**
 * @param {ReturnType<typeof prepareNativeFixture>} fixture
 * @param {'linux' | 'win32'} platform
 * @param {string} approvalId
 */
export function approveNativeFixture(fixture, platform, approvalId) {
  return approveTier2({
    manifestText: fixture.manifestText,
    entryBytes: fixture.entryBytes,
    artifacts: fixture.artifacts,
    approvalId,
    existingLockfileText: null,
    platform,
  });
}

/**
 * @param {ReturnType<typeof prepareNativeFixture>} fixture
 * @param {ReturnType<typeof approveTier2>} approval
 * @param {import('../../src/membrane/host/tier2-policy-pack.mjs').Tier2SandboxProfile} sandboxProfile
 * @param {{ lockfileText?: string, artifacts?: typeof fixture.artifacts }} [overrides]
 */
export function nativePackInput(fixture, approval, sandboxProfile, overrides = {}) {
  return {
    manifestText: fixture.manifestText,
    lockfileText: overrides.lockfileText ?? approval.lockfileText,
    entryBytes: fixture.entryBytes,
    artifacts: overrides.artifacts ?? fixture.artifacts,
    expectedTier2PolicyDigest: approval.summary.tier2PolicyDigest,
    sandboxProfile,
  };
}

/**
 * Materialize the direct-launch control beside the compiled native payload.
 *
 * @param {ReturnType<typeof prepareNativeFixture>} fixture
 * @param {string} directory
 */
export function materializeDirectFixture(fixture, directory) {
  writeFileSync(join(directory, 'native-probe.mjs'), fixture.entryBytes);
  writeFileSync(join(directory, 'marker.txt'), `${TIER2_GUEST_MARKER}\n`);
}

/**
 * Direct-launch negative control. This is intentionally outside the security
 * boundary and is never counted as protected sandbox evidence.
 *
 * @param {ReturnType<typeof prepareNativeFixture>} fixture
 * @param {string} directory
 * @param {Record<string, string>} environment
 */
export function runDirectNativeFixture(fixture, directory, environment) {
  const entryPath = join(directory, 'native-probe.mjs');
  const result = spawnSync(process.execPath, [entryPath], {
    cwd: directory,
    env: { ...process.env, ...environment },
    encoding: 'utf8',
    timeout: 15000,
  });
  return {
    status: result.status,
    stdout: result.stdout ?? '',
    stderr: result.stderr ?? String(result.error ?? ''),
  };
}
