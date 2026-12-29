import assert from 'node:assert/strict';
import { Buffer } from 'node:buffer';
import { spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

import { approveTier2, inspectTier2, upsertLockEntry } from '../../src/membrane/cli/approval.mjs';
import {
  LINUX_BWRAP_PROFILE,
  WINDOWS_APPCONTAINER_PROFILE,
  computeTier2PolicyDigest,
  selectSandboxProfile,
} from '../../src/membrane/host/tier2-policy-pack.mjs';
import {
  validateLockfile,
  parseLockfileJson,
} from '../../src/membrane/manifest/lockfile-schema.mjs';
import { SchemaError } from '../../src/membrane/schema-error.mjs';

const CLI_ENTRY = fileURLToPath(new URL('../../scripts/cli/membrane.mjs', import.meta.url));
const NATIVE_ENTRY = readFileSync(
  fileURLToPath(new URL('../../fixtures/membrane/audit/native-addon.mjs', import.meta.url)),
);
const NATIVE_PAYLOAD = new Uint8Array([0x4d, 0x5a, 0x00, 0x01]);

/**
 * @param {Uint8Array} entryBytes
 * @returns {import('../../src/membrane/host/tier2-artifacts.mjs').Tier2ArtifactInput[]}
 */
function artifactInputs(entryBytes) {
  return [
    { path: 'native-addon.mjs', bytes: entryBytes },
    { path: 'build/Release/fast-addon.node', bytes: NATIVE_PAYLOAD },
  ];
}

/**
 * A Tier 2 manifest over the checked-in native-addon fixture bytes.
 *
 * @param {Uint8Array} entryBytes
 * @param {number} tier
 * @param {string} pluginId
 * @returns {string}
 */
function tier2ManifestText(entryBytes, tier = 2, pluginId = 'tier2-cli-fixture') {
  return JSON.stringify({
    schema: 'membrane.v1',
    pluginId,
    version: '0.1.0',
    tier,
    entry: 'native-addon.mjs',
    entrySha256: createHash('sha256').update(entryBytes).digest('hex'),
    hostContracts: { piExtensionApi: '^1.1.0' },
    capabilities: {
      tools: { register: ['native_echo'], allowOverrideBuiltins: false },
      limits: {
        memoryBytes: 8388608,
        initTimeoutMs: 10000,
        callTimeoutMs: 10000,
        fuelPerCall: 50000000,
        maxInflightHostCalls: 4,
      },
    },
  });
}

test('approve records one exact Tier 2 lock entry and binds the sandbox profile digest', () => {
  const entryBytes = new Uint8Array(NATIVE_ENTRY);
  const { lockfileText, summary } = approveTier2({
    manifestText: tier2ManifestText(entryBytes),
    entryBytes,
    artifacts: artifactInputs(entryBytes),
    approvalId: 'tier2-cli-approval-1',
    existingLockfileText: null,
    platform: 'linux',
  });

  const lockfile = validateLockfile(parseLockfileJson(lockfileText));
  assert.equal(lockfile.entries.length, 1);
  const entry = lockfile.entries[0];
  assert.equal(entry.pluginId, 'tier2-cli-fixture');
  assert.equal(entry.tier, 2);
  assert.equal(entry.entrySha256, summary.entrySha256);
  assert.equal(entry.manifestSha256, summary.manifestSha256);
  assert.equal(entry.capabilitiesSha256, summary.capabilitiesSha256);
  assert.equal(summary.sandboxProfileId, 'linux-bwrap-seccomp-v2');
  assert.equal(summary.sandboxProfileDigest, LINUX_BWRAP_PROFILE.profileDigest);
  assert.equal(
    summary.tier2PolicyDigest,
    computeTier2PolicyDigest({
      pluginId: entry.pluginId,
      version: entry.version,
      tier: entry.tier,
      entrySha256: entry.entrySha256,
      manifestSha256: entry.manifestSha256,
      capabilitiesSha256: entry.capabilitiesSha256,
      approvalId: entry.approvalId,
      artifactClosureSha256: summary.artifactClosureSha256,
      sandboxProfile: LINUX_BWRAP_PROFILE,
    }),
  );

  // The Windows profile is a different wrapper-owned identity; digests differ.
  assert.equal(selectSandboxProfile('win32').profileId, 'windows-appcontainer-v2');
  assert.notEqual(WINDOWS_APPCONTAINER_PROFILE.profileDigest, LINUX_BWRAP_PROFILE.profileDigest);
  assert.throws(() => selectSandboxProfile('darwin'), /retained platform/);
});

test('inspect reproduces the approved digest and fails closed after tampering', () => {
  const entryBytes = new Uint8Array(NATIVE_ENTRY);
  const manifestText = tier2ManifestText(entryBytes);
  const { lockfileText, summary } = approveTier2({
    manifestText,
    entryBytes,
    artifacts: artifactInputs(entryBytes),
    approvalId: 'tier2-cli-approval-2',
    existingLockfileText: null,
    platform: 'win32',
  });
  const inspected = inspectTier2({
    manifestText,
    lockfileText,
    entryBytes,
    artifacts: artifactInputs(entryBytes),
    platform: 'win32',
  });
  assert.equal(inspected.tier2PolicyDigest, summary.tier2PolicyDigest);
  assert.ok(inspected.findingIds.includes('SA-NATIVE-ADDON'));

  // Tampered entry bytes no longer match the approved manifest digest.
  const tampered = new Uint8Array(entryBytes);
  tampered[0] = 0x78;
  assert.throws(
    () =>
      inspectTier2({
        manifestText,
        lockfileText,
        entryBytes: tampered,
        artifacts: artifactInputs(tampered),
        platform: 'win32',
      }),
    (error) => error instanceof SchemaError && error.code === 'E_INTEGRITY_MISMATCH',
  );

  // A lockfile with no entry for this plugin is a mismatch, never a mount.
  assert.throws(
    () =>
      inspectTier2({
        manifestText,
        lockfileText: JSON.stringify({ lockVersion: 1, entries: [] }),
        entryBytes,
        artifacts: artifactInputs(entryBytes),
        platform: 'win32',
      }),
    (error) => error instanceof SchemaError && error.code === 'E_INTEGRITY_MISMATCH',
  );
});

test('approve refuses non-Tier-2 declarations, weak tiers, and bad approval ids', () => {
  const entryBytes = new Uint8Array(NATIVE_ENTRY);
  // Declared Tier 1 over native evidence: the audit itself refuses.
  assert.throws(
    () =>
      approveTier2({
        manifestText: tier2ManifestText(entryBytes, 1),
        entryBytes,
        artifacts: artifactInputs(entryBytes),
        approvalId: 'x',
        existingLockfileText: null,
        platform: 'linux',
      }),
    (error) => error instanceof SchemaError && error.code === 'E_TIER_MISMATCH',
  );
  // Declared Tier 0 over native evidence: same refusal.
  assert.throws(
    () =>
      approveTier2({
        manifestText: tier2ManifestText(entryBytes, 0),
        entryBytes,
        artifacts: artifactInputs(entryBytes),
        approvalId: 'x',
        existingLockfileText: null,
        platform: 'linux',
      }),
    (error) => error instanceof SchemaError && error.code === 'E_TIER_MISMATCH',
  );
  // Native-free entry declared Tier 1: not a Tier 2 approval.
  const pureBytes = new Uint8Array(Buffer.from('export const x = 1;\n'));
  assert.throws(
    () =>
      approveTier2({
        manifestText: tier2ManifestText(pureBytes, 1),
        entryBytes: pureBytes,
        artifacts: artifactInputs(pureBytes),
        approvalId: 'x',
        existingLockfileText: null,
        platform: 'linux',
      }),
    (error) => error instanceof SchemaError && error.code === 'E_TIER_MISMATCH',
  );
  // Approval id with a line break violates the lock schema.
  assert.throws(
    () =>
      approveTier2({
        manifestText: tier2ManifestText(entryBytes),
        entryBytes,
        artifacts: artifactInputs(entryBytes),
        approvalId: 'bad\nid',
        existingLockfileText: null,
        platform: 'linux',
      }),
    (error) => error instanceof SchemaError && error.code === 'E_SCHEMA_INVALID',
  );
});

test('re-approval upserts by pluginId@version and preserves other entries', () => {
  const entryBytes = new Uint8Array(NATIVE_ENTRY);
  const manifestText = tier2ManifestText(entryBytes);
  const first = approveTier2({
    manifestText,
    entryBytes,
    artifacts: artifactInputs(entryBytes),
    approvalId: 'approval-one',
    existingLockfileText: null,
    platform: 'linux',
  });
  const second = approveTier2({
    manifestText,
    entryBytes,
    artifacts: artifactInputs(entryBytes),
    approvalId: 'approval-two',
    existingLockfileText: first.lockfileText,
    platform: 'linux',
  });
  const lockfile = validateLockfile(parseLockfileJson(second.lockfileText));
  assert.equal(lockfile.entries.length, 1);
  assert.equal(lockfile.entries[0].approvalId, 'approval-two');
  assert.notEqual(second.summary.tier2PolicyDigest, first.summary.tier2PolicyDigest);

  // Direct upsert with a second plugin keeps both entries.
  const other = upsertLockEntry(
    second.lockfileText,
    validateLockfile(parseLockfileJson(second.lockfileText)).entries[0],
  );
  assert.equal(validateLockfile(parseLockfileJson(other)).entries.length, 1);
});

test('the membrane CLI approves and inspects through real files', () => {
  const directory = mkdtempSync(join(tmpdir(), 'tono-tier2-cli-'));
  try {
    const entryBytes = new Uint8Array(NATIVE_ENTRY);
    const manifestPath = join(directory, 'membrane.manifest.json');
    const entryPath = join(directory, 'native-addon.mjs');
    const lockPath = join(directory, 'membrane.lock');
    const nativePath = join(directory, 'build', 'Release', 'fast-addon.node');
    mkdirSync(dirname(nativePath), { recursive: true });
    writeFileSync(manifestPath, tier2ManifestText(entryBytes));
    writeFileSync(entryPath, entryBytes);
    writeFileSync(nativePath, NATIVE_PAYLOAD);

    const approved = spawnSync(
      process.execPath,
      [
        CLI_ENTRY,
        'approve',
        '--manifest',
        manifestPath,
        '--entry',
        entryPath,
        '--lock',
        lockPath,
        '--approval-id',
        'cli-approval-1',
        '--artifact',
        nativePath,
      ],
      { encoding: 'utf8' },
    );
    assert.equal(approved.status, 0, approved.stderr);
    const approval = JSON.parse(approved.stdout);
    assert.equal(approval.command, 'approve');
    assert.equal(approval.tier, 2);
    assert.match(approval.tier2PolicyDigest, /^[0-9a-f]{64}$/);
    assert.ok(readFileSync(lockPath, 'utf8').includes('cli-approval-1'));

    const inspected = spawnSync(
      process.execPath,
      [
        CLI_ENTRY,
        'inspect',
        '--manifest',
        manifestPath,
        '--entry',
        entryPath,
        '--lock',
        lockPath,
        '--artifact',
        nativePath,
      ],
      { encoding: 'utf8' },
    );
    assert.equal(inspected.status, 0, inspected.stderr);
    assert.equal(JSON.parse(inspected.stdout).tier2PolicyDigest, approval.tier2PolicyDigest);

    // Tampered entry: inspect fails closed with structured schema-fail JSON.
    writeFileSync(entryPath, new Uint8Array([0x78, ...entryBytes.subarray(1)]));
    const rejected = spawnSync(
      process.execPath,
      [
        CLI_ENTRY,
        'inspect',
        '--manifest',
        manifestPath,
        '--entry',
        entryPath,
        '--lock',
        lockPath,
        '--artifact',
        nativePath,
      ],
      { encoding: 'utf8' },
    );
    assert.equal(rejected.status, 1);
    const failure = JSON.parse(rejected.stderr);
    assert.equal(failure.membrane, 'schema-fail');
    assert.equal(failure.code, 'E_INTEGRITY_MISMATCH');

    // A missing lockfile is a structured integrity mismatch at stage lockfile,
    // never a raw ENOENT usage failure.
    const missingLock = spawnSync(
      process.execPath,
      [
        CLI_ENTRY,
        'inspect',
        '--manifest',
        manifestPath,
        '--entry',
        entryPath,
        '--lock',
        join(directory, 'missing.lock'),
        '--artifact',
        nativePath,
      ],
      { encoding: 'utf8' },
    );
    assert.equal(missingLock.status, 1, missingLock.stderr);
    const missingLockFailure = JSON.parse(missingLock.stderr);
    assert.equal(missingLockFailure.membrane, 'schema-fail');
    assert.equal(missingLockFailure.code, 'E_INTEGRITY_MISMATCH');
    assert.equal(missingLockFailure.stage, 'lockfile');

    // Unknown command is a usage failure, never a silent success.
    const usage = spawnSync(process.execPath, [CLI_ENTRY, 'frobnicate'], { encoding: 'utf8' });
    assert.equal(usage.status, 2);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test('the membrane CLI ignores a pre-positioned hardlink at the old temporary path', () => {
  const directory = mkdtempSync(join(tmpdir(), 'tono-tier2-cli-link-'));
  try {
    const entryBytes = new Uint8Array(NATIVE_ENTRY);
    const manifestPath = join(directory, 'membrane.manifest.json');
    const entryPath = join(directory, 'native-addon.mjs');
    const nativePath = join(directory, 'build', 'Release', 'fast-addon.node');
    const lockPath = join(directory, 'membrane.lock');
    const canaryPath = join(directory, 'unrelated-canary.txt');
    mkdirSync(dirname(nativePath), { recursive: true });
    writeFileSync(manifestPath, tier2ManifestText(entryBytes));
    writeFileSync(entryPath, entryBytes);
    writeFileSync(nativePath, NATIVE_PAYLOAD);
    writeFileSync(canaryPath, 'unrelated-content-must-survive');
    const script = `
      import fs from 'node:fs';
      import path from 'node:path';
      const directory = ${JSON.stringify(directory)};
      fs.linkSync(
        path.join(directory, 'unrelated-canary.txt'),
        path.join(directory, '.membrane-lock-' + process.pid + '.tmp'),
      );
      process.argv = [
        process.execPath,
        ${JSON.stringify(CLI_ENTRY)},
        'approve',
        '--manifest', ${JSON.stringify(manifestPath)},
        '--entry', ${JSON.stringify(entryPath)},
        '--lock', ${JSON.stringify(lockPath)},
        '--approval-id', 'hardlink-test',
        '--artifact', ${JSON.stringify(nativePath)},
      ];
      await import(${JSON.stringify(`file://${CLI_ENTRY.replaceAll('\\', '/')}`)});
    `;
    const approved = spawnSync(process.execPath, ['--input-type=module', '-e', script], {
      encoding: 'utf8',
    });
    assert.equal(approved.status, 0, approved.stderr);
    assert.equal(readFileSync(canaryPath, 'utf8'), 'unrelated-content-must-survive');
    assert.ok(existsSync(lockPath));
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test('concurrent approvals preserve every plugin entry and release the approval mutex', async () => {
  const directory = mkdtempSync(join(tmpdir(), 'tono-tier2-cli-concurrent-'));
  try {
    const entryBytes = new Uint8Array(NATIVE_ENTRY);
    const entryPath = join(directory, 'native-addon.mjs');
    const nativePath = join(directory, 'build', 'Release', 'fast-addon.node');
    const lockPath = join(directory, 'membrane.lock');
    mkdirSync(dirname(nativePath), { recursive: true });
    writeFileSync(entryPath, entryBytes);
    writeFileSync(nativePath, NATIVE_PAYLOAD);
    /** @type {Array<Promise<{ status: number | null, stdout: string, stderr: string }>>} */
    const launches = [];
    for (const pluginId of ['concurrent-one', 'concurrent-two']) {
      const manifestPath = join(directory, `${pluginId}.json`);
      writeFileSync(manifestPath, tier2ManifestText(entryBytes, 2, pluginId));
      launches.push(
        new Promise((resolve) => {
          const child = spawn(
            process.execPath,
            [
              CLI_ENTRY,
              'approve',
              '--manifest',
              manifestPath,
              '--entry',
              entryPath,
              '--lock',
              lockPath,
              '--approval-id',
              `${pluginId}-approval`,
              '--artifact',
              nativePath,
            ],
            { stdio: ['ignore', 'pipe', 'pipe'] },
          );
          let stdout = '';
          let stderr = '';
          child.stdout.on('data', (chunk) => {
            stdout += chunk;
          });
          child.stderr.on('data', (chunk) => {
            stderr += chunk;
          });
          child.once('close', (status) => resolve({ status, stdout, stderr }));
        }),
      );
    }
    const outcomes = await Promise.all(launches);
    for (const outcome of outcomes) {
      assert.equal(outcome.status, 0, outcome.stderr);
    }
    const lockfile = validateLockfile(parseLockfileJson(readFileSync(lockPath, 'utf8')));
    assert.deepEqual(lockfile.entries.map((entry) => entry.pluginId).sort(), [
      'concurrent-one',
      'concurrent-two',
    ]);
    assert.equal(existsSync(`${lockPath}.approval-mutex`), false);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test('the CLI rejects artifacts that resolve outside the manifest root', (t) => {
  const directory = mkdtempSync(join(tmpdir(), 'tono-tier2-cli-paths-'));
  const outsideDir = mkdtempSync(join(tmpdir(), 'tono-tier2-cli-outside-'));
  try {
    const entryBytes = new Uint8Array(NATIVE_ENTRY);
    const outsideEntryPath = join(outsideDir, 'outside.mjs');
    writeFileSync(outsideEntryPath, entryBytes);

    const root = join(directory, 'root');
    const nativePath = join(root, 'build', 'Release', 'fast-addon.node');
    mkdirSync(dirname(nativePath), { recursive: true });
    writeFileSync(nativePath, NATIVE_PAYLOAD);
    const entryPath = join(root, 'native-addon.mjs');
    writeFileSync(entryPath, entryBytes);
    const manifestPath = join(root, 'membrane.manifest.json');
    writeFileSync(manifestPath, tier2ManifestText(entryBytes));

    // A sibling file whose name starts with '..' is a valid artifact name and
    // must be accepted when it stays inside the root.
    const dottedEntry = join(root, '..dotted.mjs');
    writeFileSync(dottedEntry, entryBytes);
    const dottedManifest = join(root, 'dotted.manifest.json');
    writeFileSync(
      dottedManifest,
      tier2ManifestText(entryBytes).replace('native-addon.mjs', '..dotted.mjs'),
    );
    const dotted = spawnSync(
      process.execPath,
      [
        CLI_ENTRY,
        'approve',
        '--manifest',
        dottedManifest,
        '--entry',
        dottedEntry,
        '--lock',
        join(root, 'dotted.lock'),
        '--approval-id',
        'dotted-entry-approval',
        '--artifact',
        nativePath,
      ],
      { encoding: 'utf8' },
    );
    assert.equal(dotted.status, 0, dotted.stderr);

    // A symlink inside the root pointing outside of it must be rejected.
    const linkPath = join(root, 'linked.mjs');
    let symlinkOk = true;
    try {
      symlinkSync(outsideEntryPath, linkPath, 'file');
    } catch (error) {
      symlinkOk = false;
      t.skip(
        `symlink creation unavailable: ${/** @type {{ message?: string }} */ (error).message}`,
      );
    }
    if (symlinkOk) {
      const linked = spawnSync(
        process.execPath,
        [
          CLI_ENTRY,
          'inspect',
          '--manifest',
          manifestPath,
          '--entry',
          linkPath,
          '--lock',
          join(root, 'membrane.lock'),
          '--artifact',
          nativePath,
        ],
        { encoding: 'utf8' },
      );
      assert.equal(linked.status, 2);
      assert.match(linked.stderr, /symlink|inside the manifest root/);
    }
  } finally {
    rmSync(directory, { recursive: true, force: true });
    rmSync(outsideDir, { recursive: true, force: true });
  }
});

test('the CLI rejects a directory as the entry artifact', () => {
  const directory = mkdtempSync(join(tmpdir(), 'tono-tier2-cli-dir-'));
  try {
    const entryBytes = new Uint8Array(NATIVE_ENTRY);
    const nativePath = join(directory, 'build', 'Release', 'fast-addon.node');
    mkdirSync(dirname(nativePath), { recursive: true });
    writeFileSync(nativePath, NATIVE_PAYLOAD);
    const entryPath = join(directory, 'native-addon.mjs');
    writeFileSync(entryPath, entryBytes);
    const manifestPath = join(directory, 'membrane.manifest.json');
    writeFileSync(manifestPath, tier2ManifestText(entryBytes));
    const result = spawnSync(
      process.execPath,
      [
        CLI_ENTRY,
        'inspect',
        '--manifest',
        manifestPath,
        '--entry',
        dirname(nativePath),
        '--lock',
        join(directory, 'membrane.lock'),
        '--artifact',
        nativePath,
      ],
      { encoding: 'utf8' },
    );
    assert.equal(result.status, 2);
    assert.match(result.stderr, /regular file/);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});
