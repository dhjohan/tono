import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { existsSync, rmSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

import { runMountPreflight } from '../../src/membrane/audit/mount-preflight.mjs';
import { computePolicyDigest } from '../../src/membrane/host/policy-pack.mjs';
import { createRunId } from '../../src/bootstrap/trace.mjs';
import { createProtectedPlan, getDefaultAdapterPaths } from '../../src/bootstrap/membrane-pi.mjs';

const PACK_ROOT = fileURLToPath(
  new URL('../../fixtures/host-adapter/policy-pack/', import.meta.url),
);
const MANIFEST_PATH = join(PACK_ROOT, 'membrane.manifest.json');
const LOCK_PATH = join(PACK_ROOT, 'membrane.lock');
const ENTRY_PATH = join(PACK_ROOT, 'guest.mjs');

const preflight = runMountPreflight({
  manifestText: readFileSync(MANIFEST_PATH, 'utf8'),
  lockfileText: readFileSync(LOCK_PATH, 'utf8'),
  entryBytes: new Uint8Array(readFileSync(ENTRY_PATH)),
});
const HOST_INSTALLED = existsSync(
  fileURLToPath(new URL('../../fixtures/host-investigation/pi/node_modules', import.meta.url)),
);
const testWithHost = HOST_INSTALLED ? test : test.skip;

const POLICY_DIGEST = computePolicyDigest({
  pluginId: /** @type {string} */ (preflight.manifest.pluginId),
  version: /** @type {string} */ (preflight.manifest.version),
  tier: preflight.tier,
  entrySha256: preflight.entrySha256,
  manifestSha256: preflight.manifestSha256,
  capabilitiesSha256: preflight.capabilitiesSha256,
  approvalId: /** @type {string} */ (preflight.lockEntry.approvalId),
});

testWithHost('the protected launch binds wrapper-owned policy paths and digests', () => {
  const { adapterPath, adapterDigestPath } = getDefaultAdapterPaths();
  const runRoot = join(tmpdir(), `tono-policy-launch-${randomUUID()}`);
  try {
    const plan = createProtectedPlan({
      adapterPath,
      expectedAdapterDigestPath: adapterDigestPath,
      runId: createRunId(),
      traceFile: join(runRoot, 'trace.jsonl'),
      runRoot,
      mode: 'help',
      policyPack: {
        manifestPath: MANIFEST_PATH,
        lockPath: LOCK_PATH,
        entryPath: ENTRY_PATH,
        policyDigest: POLICY_DIGEST,
        kernelBackend: 'quickjs',
      },
    });
    assert.equal(plan.policyDigest, POLICY_DIGEST);
    assert.equal(
      plan.hostPackageDigest,
      readFileSync(
        join(PACK_ROOT, '..', '..', 'host-investigation', 'pi', 'host-package.sha256'),
        'utf8',
      ).trim(),
    );
    assert.equal(plan.protectedEnv.TONO_POLICY_MANIFEST, MANIFEST_PATH);
    assert.equal(plan.protectedEnv.TONO_POLICY_LOCK, LOCK_PATH);
    assert.equal(plan.protectedEnv.TONO_GUEST_ARTIFACT, ENTRY_PATH);
    assert.equal(plan.protectedEnv.TONO_POLICY_DIGEST, POLICY_DIGEST);
    assert.equal(plan.protectedEnv.TONO_ADAPTER_DIGEST, plan.adapterDigest);
    assert.equal(plan.homeDir, join(runRoot, 'home'));
    assert.equal(plan.protectedEnv.HOME, plan.homeDir);
    assert.equal(plan.protectedEnv.USERPROFILE, plan.homeDir);
    assert.equal(plan.protectedEnv.APPDATA, join(plan.homeDir, 'AppData', 'Roaming'));
    assert.equal(plan.protectedEnv.TEMP, join(runRoot, 'tmp'));
    assert.equal(plan.protectedEnv.TONO_KERNEL_BACKEND, 'quickjs');
    assert.equal(plan.protectedEnv.TONO_KERNEL_DAEMON, undefined);
    assert.equal(plan.hostEvidencePath, null);
    assert.equal(plan.protectedEnv.TONO_HOST_EVIDENCE_FILE, undefined);
    const toolsFlag = plan.protectedArgs.indexOf('--tools');
    assert.ok(toolsFlag >= 0);
    assert.deepEqual(plan.protectedArgs[toolsFlag + 1].split(',').sort(), ['kernel_echo', 'read']);
  } finally {
    rmSync(runRoot, { recursive: true, force: true });
  }
});

testWithHost('the protected launch binds an optional absolute host evidence path', () => {
  const { adapterPath, adapterDigestPath } = getDefaultAdapterPaths();
  const runRoot = join(tmpdir(), `tono-policy-launch-${randomUUID()}`);
  try {
    const hostEvidencePath = join(runRoot, 'host-evidence.jsonl');
    const input = /** @type {Parameters<typeof createProtectedPlan>[0]} */ ({
      adapterPath,
      expectedAdapterDigestPath: adapterDigestPath,
      runId: createRunId(),
      traceFile: join(runRoot, 'trace.jsonl'),
      runRoot,
      mode: 'help',
      hostEvidencePath,
      policyPack: {
        manifestPath: MANIFEST_PATH,
        lockPath: LOCK_PATH,
        entryPath: ENTRY_PATH,
        policyDigest: POLICY_DIGEST,
        kernelBackend: 'quickjs',
      },
    });
    const plan = createProtectedPlan(input);
    assert.equal(plan.hostEvidencePath, hostEvidencePath);
    assert.equal(plan.protectedEnv.TONO_HOST_EVIDENCE_FILE, hostEvidencePath);
    assert.throws(
      () => createProtectedPlan({ ...input, hostEvidencePath: 'relative/evidence.jsonl' }),
      /absolute hostEvidencePath/,
    );
  } finally {
    rmSync(runRoot, { recursive: true, force: true });
  }
});

testWithHost('the protected launch refuses a policy digest mismatch', () => {
  const { adapterPath, adapterDigestPath } = getDefaultAdapterPaths();
  const runRoot = join(tmpdir(), `tono-policy-launch-${randomUUID()}`);
  try {
    assert.throws(
      () =>
        createProtectedPlan({
          adapterPath,
          expectedAdapterDigestPath: adapterDigestPath,
          runId: createRunId(),
          traceFile: join(runRoot, 'trace.jsonl'),
          runRoot,
          mode: 'help',
          policyPack: {
            manifestPath: MANIFEST_PATH,
            lockPath: LOCK_PATH,
            entryPath: ENTRY_PATH,
            policyDigest: 'a'.repeat(64),
            kernelBackend: 'quickjs',
          },
        }),
      /must equal the wrapper-owned policy digest/,
    );
  } finally {
    rmSync(runRoot, { recursive: true, force: true });
  }
});

testWithHost('the protected launch verifies the full adapter import closure', () => {
  const adapterPath = fileURLToPath(
    new URL('../../src/membrane/host/pi-extension.mjs', import.meta.url),
  );
  const adapterDigest = readFileSync(
    fileURLToPath(new URL('../../fixtures/host-adapter/pi-extension.sha256', import.meta.url)),
    'utf8',
  ).trim();
  const bundleDigest = readFileSync(
    fileURLToPath(new URL('../../fixtures/host-adapter/adapter-bundle.sha256', import.meta.url)),
    'utf8',
  ).trim();
  const runRoot = join(tmpdir(), `tono-policy-launch-${randomUUID()}`);
  try {
    const plan = createProtectedPlan({
      adapterPath,
      expectedAdapterDigest: adapterDigest,
      runId: createRunId(),
      traceFile: join(runRoot, 'trace.jsonl'),
      runRoot,
      mode: 'help',
      adapterBundle: {
        manifestPath: fileURLToPath(
          new URL('../../fixtures/host-adapter/adapter-bundle.json', import.meta.url),
        ),
        bundleDigest,
      },
      policyPack: {
        manifestPath: MANIFEST_PATH,
        lockPath: LOCK_PATH,
        entryPath: ENTRY_PATH,
        policyDigest: POLICY_DIGEST,
        kernelBackend: 'quickjs',
      },
    });
    assert.equal(plan.adapterBundleDigest, bundleDigest);
    assert.equal(plan.protectedEnv.TONO_ADAPTER_BUNDLE_DIGEST, bundleDigest);
  } finally {
    rmSync(runRoot, { recursive: true, force: true });
  }
});

testWithHost(
  'the protected launch requires a daemon path for wasmtime and rejects one for quickjs',
  () => {
    const { adapterPath, adapterDigestPath } = getDefaultAdapterPaths();
    const runRoot = join(tmpdir(), `tono-policy-launch-${randomUUID()}`);
    try {
      const base = /** @type {Parameters<typeof createProtectedPlan>[0]} */ ({
        adapterPath,
        expectedAdapterDigestPath: adapterDigestPath,
        runId: createRunId(),
        traceFile: join(runRoot, 'trace.jsonl'),
        runRoot,
        mode: 'help',
        policyPack: {
          manifestPath: MANIFEST_PATH,
          lockPath: LOCK_PATH,
          entryPath: ENTRY_PATH,
          policyDigest: POLICY_DIGEST,
          kernelBackend: 'wasmtime',
        },
      });
      assert.throws(() => createProtectedPlan(base), /absolute Wasmtime daemon path/);
      assert.throws(
        () =>
          createProtectedPlan({
            adapterPath,
            expectedAdapterDigestPath: adapterDigestPath,
            runId: createRunId(),
            traceFile: join(runRoot, 'trace.jsonl'),
            runRoot,
            mode: 'help',
            policyPack: {
              manifestPath: MANIFEST_PATH,
              lockPath: LOCK_PATH,
              entryPath: ENTRY_PATH,
              policyDigest: POLICY_DIGEST,
              kernelBackend: 'quickjs',
              kernelDaemon: join(PACK_ROOT, 'daemon'),
            },
          }),
        /no Wasmtime daemon for the quickjs backend/,
      );
    } finally {
      rmSync(runRoot, { recursive: true, force: true });
    }
  },
);
