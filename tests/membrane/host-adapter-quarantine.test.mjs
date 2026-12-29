/**
 * Host-adapter quarantine admission coverage (ADR 0007 addendum).
 *
 * The adapter re-checks the durable quarantine store after policy-pack
 * admission and before any kernel backend, supervisor, or pi tool is created.
 * These are adapter config tests; they do not by themselves prove real-pi
 * enforcement, which requires the target-specific `PI-HOST-ADAPTER-QUARANTINE`
 * evidence case.
 */

import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

import { loadAdapterConfig } from '../../src/membrane/host/adapter.mjs';
import { createQuickJSBackend } from '../../src/membrane/kernel/quickjs/backend.mjs';
import { computePolicyDigest, loadPolicyPack } from '../../src/membrane/host/policy-pack.mjs';
import {
  buildQuarantineEntry,
  serializeQuarantineStoreEntries,
  validateQuarantineEntry,
} from '../../src/membrane/quarantine/quarantine-store.mjs';
import { quarantineIdentityFromPack } from '../../src/membrane/tier2/quarantine-gate.mjs';
import { SchemaError } from '../../src/membrane/schema-error.mjs';
import { SdkWireError } from '../../src/membrane/sdk/errors.mjs';

const PACK_ROOT = fileURLToPath(
  new URL('../../fixtures/host-adapter/policy-pack/', import.meta.url),
);
const MANIFEST_PATH = join(PACK_ROOT, 'membrane.manifest.json');
const LOCK_PATH = join(PACK_ROOT, 'membrane.lock');
const ENTRY_PATH = join(PACK_ROOT, 'guest.mjs');
const POLICY_DIGEST = readFileSync(join(PACK_ROOT, 'policy.sha256'), 'utf8').trim();
const EXTENSION_PATH = fileURLToPath(
  new URL('../../src/membrane/host/pi-extension.mjs', import.meta.url),
);
const EXTENSION_BYTES = new Uint8Array(readFileSync(EXTENSION_PATH));
const EXTENSION_DIGEST = createHash('sha256').update(EXTENSION_BYTES).digest('hex');
const TIMESTAMP = '2026-12-28T00:00:00.000Z';

const PACK = loadPolicyPack({
  manifestPath: MANIFEST_PATH,
  lockPath: LOCK_PATH,
  entryPath: ENTRY_PATH,
  expectedPolicyDigest: POLICY_DIGEST,
});

/**
 * @param {string} quarantineFile
 * @param {Record<string, string>} [overrides]
 */
function adapterEnvironment(quarantineFile, overrides = {}) {
  return {
    TONO_HOST: 'pi',
    TONO_LAUNCH_MODE: 'managed',
    TONO_RUN_ID: 'v1:00000000-0000-4000-8000-000000000000',
    TONO_TRACE_FILE: join(PACK_ROOT, 'trace.jsonl'),
    TONO_POLICY_MANIFEST: MANIFEST_PATH,
    TONO_POLICY_LOCK: LOCK_PATH,
    TONO_GUEST_ARTIFACT: ENTRY_PATH,
    TONO_POLICY_DIGEST: POLICY_DIGEST,
    TONO_QUARANTINE_FILE: quarantineFile,
    TONO_ADAPTER_DIGEST: EXTENSION_DIGEST,
    TONO_KERNEL_BACKEND: 'quickjs',
    ...overrides,
  };
}

/**
 * @param {Record<string, unknown>} identity
 * @param {string} reason
 * @returns {string}
 */
function storeTextFor(identity, reason) {
  const entry = buildQuarantineEntry(identity, reason, TIMESTAMP);
  return serializeQuarantineStoreEntries([validateQuarantineEntry(entry)]);
}

/**
 * @param {Record<string, string>} env
 * @returns {Error | undefined}
 */
function loadConfigError(env) {
  let calls = 0;
  let thrown;
  try {
    loadAdapterConfig({
      env,
      adapterBytes: EXTENSION_BYTES,
      backendFactory: () => {
        calls += 1;
        throw new Error('backend factory must not be reached');
      },
    });
  } catch (error) {
    thrown = /** @type {Error} */ (error);
  }
  assert.equal(calls, 0, 'backend factory must never run on a refused config');
  return thrown;
}

test('adapter config refuses an exact quarantine match before backend creation', () => {
  const directory = mkdtempSync(join(tmpdir(), 'tono-adapter-quarantine-'));
  try {
    const storePath = join(directory, 'quarantine.json');
    const identity = quarantineIdentityFromPack(PACK);
    writeFileSync(storePath, storeTextFor(identity, 'operator quarantine'));
    const error = loadConfigError(adapterEnvironment(storePath));
    assert.ok(error instanceof SdkWireError);
    assert.equal(error.code, 'E_GUEST_QUARANTINED');
    assert.equal(error.stage, 'policy');
    assert.match(error.message, /dec-[0-9a-f]{16}/);
    assert.match(error.message, /host-adapter-fixture@0\.1\.0/);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test('adapter config refuses a malformed store or missing parent before backend creation', () => {
  const directory = mkdtempSync(join(tmpdir(), 'tono-adapter-quarantine-'));
  try {
    const malformedPath = join(directory, 'malformed.json');
    writeFileSync(malformedPath, '{not-json');
    const missingParentPath = join(directory, 'missing-parent', 'quarantine.json');
    for (const storePath of [malformedPath, missingParentPath]) {
      const error = loadConfigError(adapterEnvironment(storePath));
      assert.ok(error instanceof SchemaError);
      assert.equal(error.code, 'E_SCHEMA_INVALID');
      assert.equal(error.stage, 'lockfile');
    }
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test('adapter config admits an absent or non-matching quarantine store', () => {
  const directory = mkdtempSync(join(tmpdir(), 'tono-adapter-quarantine-'));
  try {
    const absentPath = join(directory, 'quarantine.json');
    const config = loadAdapterConfig({
      env: adapterEnvironment(absentPath),
      adapterBytes: EXTENSION_BYTES,
      backendFactory: () => createQuickJSBackend({ persistent: true }),
    }).environment;
    assert.equal(config.quarantineFile, absentPath);

    const nonMatchingPath = join(directory, 'non-matching.json');
    const identity = quarantineIdentityFromPack(PACK);
    writeFileSync(
      nonMatchingPath,
      storeTextFor({ ...identity, entrySha256: 'f'.repeat(64) }, 'different content'),
    );
    const nonMatching = loadAdapterConfig({
      env: adapterEnvironment(nonMatchingPath),
      adapterBytes: EXTENSION_BYTES,
      backendFactory: () => createQuickJSBackend({ persistent: true }),
    });
    assert.equal(nonMatching.environment.quarantineFile, nonMatchingPath);

    const releasedPath = join(directory, 'released.json');
    writeFileSync(releasedPath, serializeQuarantineStoreEntries([]));
    const released = loadAdapterConfig({
      env: adapterEnvironment(releasedPath),
      adapterBytes: EXTENSION_BYTES,
      backendFactory: () => createQuickJSBackend({ persistent: true }),
    });
    assert.equal(released.policy.pluginId, 'host-adapter-fixture');
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test('adapter config still refuses re-approved identical content with a new approvalId', () => {
  const directory = mkdtempSync(join(tmpdir(), 'tono-adapter-quarantine-'));
  try {
    const storePath = join(directory, 'quarantine.json');
    const identity = quarantineIdentityFromPack(PACK);
    writeFileSync(storePath, storeTextFor(identity, 'operator quarantine'));

    const copiedPackRoot = join(directory, 'policy-pack');
    cpSync(PACK_ROOT, copiedPackRoot, { recursive: true });
    const copiedManifestPath = join(copiedPackRoot, 'membrane.manifest.json');
    const copiedLockPath = join(copiedPackRoot, 'membrane.lock');
    const copiedEntryPath = join(copiedPackRoot, 'guest.mjs');
    const lock = /** @type {{ entries: Array<Record<string, unknown>> }} */ (
      JSON.parse(readFileSync(copiedLockPath, 'utf8'))
    );
    lock.entries[0].approvalId = 'host-adapter-fixture-0002';
    writeFileSync(copiedLockPath, `${JSON.stringify(lock, null, 2)}\n`);
    const reapprovedDigest = computePolicyDigest({
      pluginId: PACK.pluginId,
      version: PACK.version,
      tier: PACK.tier,
      entrySha256: PACK.entrySha256,
      manifestSha256: PACK.manifestSha256,
      capabilitiesSha256: PACK.capabilitiesSha256,
      approvalId: 'host-adapter-fixture-0002',
    });
    assert.notEqual(reapprovedDigest, POLICY_DIGEST);

    const error = loadConfigError(
      adapterEnvironment(storePath, {
        TONO_POLICY_MANIFEST: copiedManifestPath,
        TONO_POLICY_LOCK: copiedLockPath,
        TONO_GUEST_ARTIFACT: copiedEntryPath,
        TONO_POLICY_DIGEST: reapprovedDigest,
      }),
    );
    assert.ok(error instanceof SdkWireError);
    assert.equal(error.code, 'E_GUEST_QUARANTINED');
    assert.equal(error.stage, 'policy');
    assert.match(error.message, /dec-[0-9a-f]{16}/);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});
