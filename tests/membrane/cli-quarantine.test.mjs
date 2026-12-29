/**
 * `membrane quarantine` slice coverage (`docs/trace-quarantine-cli-spec.md`
 * §4.2, ADR 0007).
 *
 * Layers: pure store schema/identity operations, atomic replacement and mutex
 * durability, command orchestration (preflight before store access), CLI process
 * coverage for both actions and all flag/exit-code rules, and refusal-no-write
 * controls. Launch-gate/spawn-recorder coverage lives in
 * `quarantine-launch-gate.test.mjs`. These are CLI/store/admission-unit tests:
 * they do not by themselves prove runtime enforcement on a host/platform.
 */

import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  closeSync,
  existsSync,
  mkdirSync,
  lstatSync,
  mkdtempSync,
  openSync,
  readFileSync,
  readdirSync,
  renameSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

import {
  buildQuarantineEntry,
  findQuarantineEntry,
  parseQuarantineStoreText,
  quarantineContentKey,
  readQuarantineIdentity,
  releaseQuarantineEntry,
  serializeQuarantineStoreEntries,
  upsertQuarantineEntry,
  validateQuarantineEntry,
  validateQuarantineStore,
} from '../../src/membrane/quarantine/quarantine-store.mjs';
import {
  QUARANTINE_MUTEX_SCHEMA,
  readQuarantineStoreTextOrNull,
  resolveQuarantineStorePath,
  withQuarantineLock,
  writeQuarantineAtomically,
} from '../../src/membrane/quarantine/quarantine-io.mjs';
import {
  applyQuarantineAction,
  preflightQuarantine,
} from '../../src/membrane/cli/quarantine-command.mjs';
import { approveTier2 } from '../../src/membrane/cli/approval.mjs';
import {
  computeCapabilitiesDigest,
  computeManifestDigest,
} from '../../src/membrane/manifest/manifest-schema.mjs';
import { SchemaError } from '../../src/membrane/schema-error.mjs';

const CLI_ENTRY = fileURLToPath(new URL('../../scripts/cli/membrane.mjs', import.meta.url));
const NATIVE_ENTRY = readFileSync(
  fileURLToPath(new URL('../../fixtures/membrane/audit/native-addon.mjs', import.meta.url)),
);
const NATIVE_PAYLOAD = new Uint8Array([0x4d, 0x5a, 0x00, 0x01]);
const TIMESTAMP = '2026-12-26T00:00:00.000Z';
const DIGEST = 'a'.repeat(64);
const OTHER_DIGEST = 'b'.repeat(64);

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

/**
 * @param {string} directory
 * @param {{ pluginId?: string, tier?: number, entryBytes?: Uint8Array }} [options]
 */
function makeFixture(directory, options = {}) {
  const pluginId = options.pluginId ?? 'tier2-cli-fixture';
  const tier = options.tier ?? 2;
  const entryBytes = options.entryBytes ?? new Uint8Array(NATIVE_ENTRY);
  const manifestPath = join(directory, `${pluginId}.manifest.json`);
  const entryPath = join(directory, 'native-addon.mjs');
  const lockPath = join(directory, 'membrane.lock');
  const nativePath = join(directory, 'build', 'Release', 'fast-addon.node');
  const manifestText = tier2ManifestText(entryBytes, tier, pluginId);
  writeFileSync(manifestPath, manifestText);
  writeFileSync(entryPath, entryBytes);
  mkdirSync(dirname(nativePath), { recursive: true });
  writeFileSync(nativePath, NATIVE_PAYLOAD);
  const built = approveTier2({
    manifestText,
    entryBytes,
    artifacts: artifactInputs(entryBytes),
    approvalId: `${pluginId}-approval`,
    existingLockfileText: null,
    platform: 'linux',
  });
  writeFileSync(lockPath, built.lockfileText);
  return {
    pluginId,
    tier,
    entryBytes,
    manifestPath,
    entryPath,
    lockPath,
    nativePath,
    manifestText,
    built,
  };
}

/**
 * @param {Record<string, unknown>} entryOverrides
 * @returns {Record<string, unknown>}
 */
function entryShape(entryOverrides = {}) {
  return {
    pluginId: 'tier2-cli-fixture',
    version: '0.1.0',
    tier: 2,
    entrySha256: DIGEST,
    manifestSha256: DIGEST,
    capabilitiesSha256: DIGEST,
    hostContracts: { piExtensionApi: '^1.1.0' },
    reason: 'operator quarantine after incident',
    quarantinedAtUtc: TIMESTAMP,
    ...entryOverrides,
  };
}

/**
 * @param {Array<Record<string, unknown>>} entries
 * @returns {string}
 */
function storeText(entries) {
  return serializeQuarantineStoreEntries(entries.map((entry) => validateQuarantineEntry(entry)));
}

/**
 * @param {string} target
 * @param {string} path
 * @returns {boolean}
 */
function trySymlink(target, path) {
  try {
    symlinkSync(target, path);
    return true;
  } catch {
    return false;
  }
}

/**
 * @param {string} directory
 * @param {string[]} args
 * @returns {import('node:child_process').SpawnSyncReturns<string>}
 */
function cli(directory, args) {
  return spawnSync(process.execPath, [CLI_ENTRY, 'quarantine', ...args], {
    cwd: directory,
    encoding: 'utf8',
  });
}

/**
 * @param {string} text
 * @returns {Record<string, unknown>}
 */
function json(text) {
  return /** @type {Record<string, unknown>} */ (JSON.parse(text));
}

/**
 * @param {() => unknown} operation
 */
function assertSchemaError(operation) {
  assert.throws(operation, (error) => error instanceof SchemaError);
}

/**
 * @typedef {['mkdtemp', string] | ['open', string, string] | ['write', number, string] | ['fsync', number, string] | ['close', number] | ['rename', string, string] | ['rm', string]} QuarantineIoCall
 */

/**
 * Build a recording filesystem double over the real filesystem for the atomic
 * replacement ordering/failure proofs.
 *
 * @param {QuarantineIoCall[]} calls
 * @param {Map<number, string>} openPaths
 * @param {Set<string>} [failOn]
 * @returns {import('../../src/membrane/quarantine/quarantine-io.mjs').QuarantineIo}
 */
function recordingIo(calls, openPaths, failOn = new Set()) {
  return {
    mkdtempSync(prefix) {
      calls.push(['mkdtemp', prefix]);
      return mkdtempSync(prefix);
    },
    openSync(path, flags, mode) {
      calls.push(['open', path, flags]);
      if (failOn.has('open')) throw new Error('injected open failure');
      const descriptor = openSync(path, flags, mode);
      openPaths.set(descriptor, path);
      return descriptor;
    },
    writeFileSync(descriptor, data) {
      calls.push(['write', descriptor, data]);
      if (failOn.has('write')) throw new Error('injected write failure');
      writeFileSync(descriptor, data, 'utf8');
    },
    fsyncSync(descriptor) {
      calls.push(['fsync', descriptor, openPaths.get(descriptor) ?? 'unknown']);
      if (failOn.has('fsync')) throw new Error('injected fsync failure');
      // Record-only: directory-handle fsync is not a supported operation on
      // every platform, and the ordering proof does not need the syscall to
      // succeed. The swap-target fsync ordering is still asserted by position.
    },
    closeSync(descriptor) {
      calls.push(['close', descriptor]);
      openPaths.delete(descriptor);
      closeSync(descriptor);
    },
    renameSync(from, to) {
      calls.push(['rename', from, to]);
      if (failOn.has('rename')) throw new Error('injected rename failure');
      renameSync(from, to);
    },
    rmSync(path, options) {
      calls.push(['rm', path]);
      rmSync(path, options);
    },
  };
}

test('the store schema accepts a canonical valid store and serializes deterministically', () => {
  const text = storeText([entryShape()]);
  const parsed = parseQuarantineStoreText(text);
  assert.equal(parsed.schema, 'membrane.quarantine.v1');
  assert.equal(parsed.entries.length, 1);
  assert.equal(parsed.entries[0].pluginId, 'tier2-cli-fixture');
  assert.equal(parsed.entries[0].reason, 'operator quarantine after incident');
  // Canonical: keys sorted, no insignificant whitespace, trailing newline.
  assert.equal(text, serializeQuarantineStoreEntries(parsed.entries));
  assert.equal(text.includes(': '), false);
  assert.equal(text.includes(', '), false);
  assert.equal(text.endsWith('\n'), true);
  assert.deepEqual(Object.keys(parsed.entries[0]).sort(), [
    'capabilitiesSha256',
    'entrySha256',
    'hostContracts',
    'manifestSha256',
    'pluginId',
    'quarantinedAtUtc',
    'reason',
    'tier',
    'version',
  ]);
});

test('the store schema rejects unknown, missing, and mistyped structural fields', () => {
  const valid = entryShape();
  /** @param {unknown} value */
  const expectInvalid = (value) => {
    assertSchemaError(() => validateQuarantineStore(value));
  };
  expectInvalid({ schema: 'membrane.quarantine.v1', entries: [valid], extra: 1 });
  expectInvalid({ entries: [valid] });
  expectInvalid({ schema: 'membrane.quarantine.v2', entries: [valid] });
  expectInvalid({ schema: 'membrane.quarantine.v1', entries: { length: 0 } });
  expectInvalid({ schema: 'membrane.quarantine.v1', entries: [{ ...valid, extra: 1 }] });
  expectInvalid({ schema: 'membrane.quarantine.v1', entries: [{ pluginId: 'x' }] });
  expectInvalid({ schema: 'membrane.quarantine.v1', entries: [{ ...valid, tier: 3 }] });
  expectInvalid({
    schema: 'membrane.quarantine.v1',
    entries: [{ ...valid, entrySha256: 'A'.repeat(64) }],
  });
  expectInvalid({ schema: 'membrane.quarantine.v1', entries: [{ ...valid, hostContracts: {} }] });
  expectInvalid({ schema: 'membrane.quarantine.v1', entries: [{ ...valid, reason: '' }] });
  expectInvalid({
    schema: 'membrane.quarantine.v1',
    entries: [{ ...valid, quarantinedAtUtc: '2026-12-26T00:00:00' }],
  });
  expectInvalid({ schema: 'membrane.quarantine.v1', entries: [valid], entries2: [] });
});

test('the store schema enforces reason bounds and timestamp calendar validity', () => {
  const maxReason = 'r'.repeat(256);
  assert.equal(
    parseQuarantineStoreText(storeText([entryShape({ reason: maxReason })])).entries[0].reason
      .length,
    256,
  );
  assertSchemaError(() => validateQuarantineEntry(entryShape({ reason: 'x'.repeat(257) })));
  assertSchemaError(() => validateQuarantineEntry(entryShape({ reason: 'line\nbreak' })));
  assertSchemaError(() => validateQuarantineEntry(entryShape({ reason: 'tab\there' })));
  assertSchemaError(() => validateQuarantineEntry(entryShape({ reason: 'sep\u2028orator' })));
  assertSchemaError(() => validateQuarantineEntry(entryShape({ reason: 'nul\u0000byte' })));
  assert.equal(
    parseQuarantineStoreText(storeText([entryShape({ reason: 'x' })])).entries[0].reason,
    'x',
  );

  assert.equal(
    parseQuarantineStoreText(storeText([entryShape({ quarantinedAtUtc: '2028-02-29T00:00:00Z' })]))
      .entries[0].quarantinedAtUtc,
    '2028-02-29T00:00:00Z',
  );
  assertSchemaError(() =>
    validateQuarantineEntry(entryShape({ quarantinedAtUtc: '2027-02-29T00:00:00Z' })),
  );
  assertSchemaError(() =>
    validateQuarantineEntry(entryShape({ quarantinedAtUtc: '2026-13-01T00:00:00Z' })),
  );
  assertSchemaError(() =>
    validateQuarantineEntry(entryShape({ quarantinedAtUtc: '2026-12-26T24:00:00Z' })),
  );
  assertSchemaError(() =>
    validateQuarantineEntry(entryShape({ quarantinedAtUtc: '2026-12-26T23:59:60Z' })),
  );
  assertSchemaError(() =>
    validateQuarantineEntry(entryShape({ quarantinedAtUtc: '2026-12-26T00:00:00+25:00' })),
  );
  assertSchemaError(() => validateQuarantineEntry(entryShape({ quarantinedAtUtc: '2026-12-26' })));
  assertSchemaError(() => validateQuarantineEntry(entryShape({ quarantinedAtUtc: 17 })));
  // Lowercase t/z and a numeric offset are valid ISO-8601 and stored verbatim.
  assert.equal(
    parseQuarantineStoreText(
      storeText([entryShape({ quarantinedAtUtc: '2026-12-26t05:30:00.5+05:30' })]),
    ).entries[0].quarantinedAtUtc,
    '2026-12-26t05:30:00.5+05:30',
  );
});

test('the store schema rejects duplicate content identities and out-of-order entries', () => {
  assertSchemaError(() =>
    validateQuarantineStore(
      storeText([entryShape(), entryShape({ reason: 'second identity metadata' })]),
    ),
  );
  const ordered = storeText([
    entryShape({ pluginId: 'zeta-plugin' }),
    entryShape({ pluginId: 'alpha-plugin' }),
  ]);
  assertSchemaError(() => validateQuarantineStore(ordered));
  // Equal pluginId@version with a different content identity is distinct and valid.
  const sameKeyDifferentContent = storeText([
    entryShape({ pluginId: 'same-plugin', entrySha256: DIGEST }),
    entryShape({ pluginId: 'same-plugin', entrySha256: OTHER_DIGEST }),
  ]);
  assert.equal(parseQuarantineStoreText(sameKeyDifferentContent).entries.length, 2);
});

test('content identity ignores approvalId and matches every field exactly', () => {
  const base = {
    pluginId: 'tier2-cli-fixture',
    version: '0.1.0',
    tier: 2,
    entrySha256: DIGEST,
    manifestSha256: DIGEST,
    capabilitiesSha256: DIGEST,
    hostContracts: { piExtensionApi: '^1.1.0' },
  };
  const entryA = buildQuarantineEntry(
    { ...base, approvalId: 'approval-one' },
    'reason one',
    TIMESTAMP,
  );
  const entryB = buildQuarantineEntry(
    { ...base, approvalId: 'approval-two' },
    'reason two',
    TIMESTAMP,
  );
  assert.equal(quarantineContentKey(entryA), quarantineContentKey(entryB));
  const store =
    /** @type {import('../../src/membrane/quarantine/quarantine-store.mjs').QuarantineStore} */ ({
      schema: 'membrane.quarantine.v1',
      entries: [entryB],
    });
  assert.equal(findQuarantineEntry(store, readQuarantineIdentity(entryA, 'identity')), entryB);

  /** @type {Array<[string, string | number | Record<string, string>]>} */
  const changed = [
    ['version', '0.1.1'],
    ['tier', 1],
    ['entrySha256', OTHER_DIGEST],
    ['manifestSha256', OTHER_DIGEST],
    ['capabilitiesSha256', OTHER_DIGEST],
    ['hostContracts', { piExtensionApi: '^2.0.0' }],
    ['pluginId', 'other-plugin'],
  ];
  for (const [field, value] of changed) {
    const identity = /** @type {Record<string, unknown>} */ ({ ...base, [field]: value });
    assert.equal(
      findQuarantineEntry(store, readQuarantineIdentity(identity, 'identity')),
      null,
      `${field} change must not match`,
    );
  }
});

test('upsert replaces only the matching identity and preserves every other entry', () => {
  const first = buildQuarantineEntry(
    entryShape({ reason: 'first reason' }),
    'first reason',
    TIMESTAMP,
  );
  const second = buildQuarantineEntry(
    entryShape({ pluginId: 'other-plugin', reason: 'other reason' }),
    'other reason',
    TIMESTAMP,
  );
  const store = storeText([first, second]);
  const refreshed = buildQuarantineEntry(
    entryShape({ reason: 'refreshed reason' }),
    'refreshed reason',
    '2026-12-27T00:00:00.000Z',
  );
  const next = parseQuarantineStoreText(upsertQuarantineEntry(store, refreshed));
  assert.equal(next.entries.length, 2);
  const replaced = next.entries.find((entry) => entry.pluginId === 'tier2-cli-fixture');
  assert.ok(replaced !== undefined);
  assert.equal(replaced.reason, 'refreshed reason');
  assert.equal(replaced.quarantinedAtUtc, '2026-12-27T00:00:00.000Z');
  const otherEntry = next.entries.find((entry) => entry.pluginId === 'other-plugin');
  assert.ok(otherEntry !== undefined);
  assert.equal(otherEntry.reason, 'other reason');

  // Same pluginId@version but a different content identity is preserved, not collapsed.
  const sameKey = storeText([
    entryShape({ pluginId: 'same-plugin', entrySha256: DIGEST }),
    entryShape({ pluginId: 'same-plugin', entrySha256: OTHER_DIGEST }),
  ]);
  const upsertedSameKey = upsertQuarantineEntry(
    sameKey,
    entryShape({ pluginId: 'same-plugin', entrySha256: 'c'.repeat(64) }),
  );
  assert.equal(parseQuarantineStoreText(upsertedSameKey).entries.length, 3);
});

test('release removes exactly the matching identity and supports a zero-entry store', () => {
  const first = buildQuarantineEntry(entryShape({ reason: 'first' }), 'unused', TIMESTAMP);
  const second = buildQuarantineEntry(
    entryShape({ pluginId: 'other-plugin', reason: 'second' }),
    'unused',
    TIMESTAMP,
  );
  const store = storeText([first, second]);
  const releasedText = releaseQuarantineEntry(store, first);
  const released = parseQuarantineStoreText(releasedText);
  assert.equal(released.entries.length, 1);
  assert.equal(released.entries[0].pluginId, 'other-plugin');
  assert.equal(
    parseQuarantineStoreText(releaseQuarantineEntry(releasedText, second)).entries.length,
    0,
  );
  assert.equal(parseQuarantineStoreText(releaseQuarantineEntry(store, second)).entries.length, 1);

  assertSchemaError(() => releaseQuarantineEntry(null, first));
  try {
    releaseQuarantineEntry(null, first);
  } catch (error) {
    assert.ok(error instanceof SchemaError);
    assert.equal(error.code, 'E_INTEGRITY_MISMATCH');
    assert.equal(error.stage, 'lockfile');
  }
  assertSchemaError(() => releaseQuarantineEntry(store, { ...first, version: '9.9.9' }));
  assertSchemaError(() => releaseQuarantineEntry('{not json', first));
});

test('an absent store is empty and quarantine can create it', () => {
  const entry = buildQuarantineEntry(entryShape(), 'unused', TIMESTAMP);
  const created = upsertQuarantineEntry(null, entry);
  assert.equal(parseQuarantineStoreText(created).entries.length, 1);
  assert.equal(parseQuarantineStoreText(created).entries[0].reason, entry.reason);
});

test('the command runs preflight and never repairs or overwrites a malformed store', () => {
  const directory = mkdtempSync(join(tmpdir(), 'tono-quarantine-command-'));
  try {
    const fixture = makeFixture(directory);
    const inspected = preflightQuarantine({
      manifestText: fixture.manifestText,
      lockfileText: readFileSync(fixture.lockPath, 'utf8'),
      entryBytes: fixture.entryBytes,
      artifacts: artifactInputs(fixture.entryBytes),
      platform: 'linux',
    });
    const storePath = join(directory, 'quarantine.json');
    writeFileSync(storePath, 'operator-canary-must-survive\n');
    assertSchemaError(() =>
      applyQuarantineAction({
        inspected,
        action: 'quarantine',
        quarantineStoreText: '{not json',
        now: () => TIMESTAMP,
      }),
    );
    assert.equal(readFileSync(storePath, 'utf8'), 'operator-canary-must-survive\n');

    // A preflight failure (missing lock entry) must surface before the store is
    // read or replaced, even when the store is malformed.
    const missingLock = join(directory, 'missing.lock');
    writeFileSync(missingLock, JSON.stringify({ lockVersion: 1, entries: [] }));
    assert.throws(
      () =>
        preflightQuarantine({
          manifestText: fixture.manifestText,
          lockfileText: readFileSync(missingLock, 'utf8'),
          entryBytes: fixture.entryBytes,
          artifacts: artifactInputs(fixture.entryBytes),
          platform: 'linux',
        }),
      (error) => error instanceof SchemaError && error.code === 'E_INTEGRITY_MISMATCH',
    );
    assert.equal(readFileSync(storePath, 'utf8'), 'operator-canary-must-survive\n');
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test('the command summaries are the closed nine-key schema and never include reason/timestamp', () => {
  const directory = mkdtempSync(join(tmpdir(), 'tono-quarantine-summary-'));
  try {
    const fixture = makeFixture(directory);
    const inspected = preflightQuarantine({
      manifestText: fixture.manifestText,
      lockfileText: readFileSync(fixture.lockPath, 'utf8'),
      entryBytes: fixture.entryBytes,
      artifacts: artifactInputs(fixture.entryBytes),
      platform: 'linux',
    });
    const quarantined = applyQuarantineAction({
      inspected,
      action: 'quarantine',
      quarantineStoreText: null,
      reason: 'summary must not leak this reason',
      now: () => TIMESTAMP,
    });
    assert.deepEqual(Object.keys(quarantined.summary).sort(), [
      'action',
      'capabilitiesSha256',
      'command',
      'entrySha256',
      'manifestSha256',
      'pluginId',
      'quarantineEntryCount',
      'tier',
      'version',
    ]);
    assert.equal(quarantined.summary.quarantineEntryCount, 1);
    assert.equal(
      JSON.stringify(quarantined.summary).includes('summary must not leak this reason'),
      false,
    );
    const released = applyQuarantineAction({
      inspected,
      action: 'release',
      quarantineStoreText: quarantined.storeText,
      now: () => TIMESTAMP,
    });
    assert.equal(released.summary.quarantineEntryCount, 0);
    assert.equal(released.summary.action, 'release');
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test('the atomic replacement fsyncs the swap target before the rename and the directory after it', () => {
  const directory = mkdtempSync(join(tmpdir(), 'tono-quarantine-io-linux-'));
  try {
    const storePath = join(directory, 'quarantine.json');
    /** @type {QuarantineIoCall[]} */
    const calls = [];
    /** @type {Map<number, string>} */
    const openPaths = new Map();
    writeQuarantineAtomically(storePath, '{"schema":"membrane.quarantine.v1","entries":[]}\n', {
      io: recordingIo(calls, openPaths),
      platform: 'linux',
    });
    assert.equal(
      readFileSync(storePath, 'utf8'),
      '{"schema":"membrane.quarantine.v1","entries":[]}\n',
    );
    assert.deepEqual(
      readdirSync(directory).filter((name) => name.startsWith('.membrane-quarantine-')),
      [],
      'no temporary directory may outlive the replacement',
    );

    const renameIndex = calls.findIndex((call) => call[0] === 'rename');
    assert.ok(renameIndex >= 0, 'the replacement must rename into place');
    const writeIndex = calls.findIndex((call) => call[0] === 'write');
    assert.ok(writeIndex >= 0 && writeIndex < renameIndex);
    const swapTargetFsync = calls.find(
      (call) => call[0] === 'fsync' && String(call[2]).endsWith('quarantine.json'),
    );
    assert.ok(swapTargetFsync !== undefined, 'the swap-target file must be fsynced');
    assert.ok(
      calls.indexOf(swapTargetFsync) < renameIndex,
      'the swap-target fsync must precede the rename',
    );

    const directoryOpenIndex = calls.findIndex(
      (call) => call[0] === 'open' && call[1] === directory,
    );
    assert.ok(directoryOpenIndex > renameIndex, 'the directory must be opened after the rename');
    const directoryFsync = calls.find((call) => call[0] === 'fsync' && call[2] === directory);
    assert.ok(directoryFsync !== undefined);
    assert.ok(calls.indexOf(directoryFsync) > renameIndex);
    assert.equal(
      calls.filter((call) => call[0] === 'close').length,
      calls.filter((call) => call[0] === 'open').length,
      'every opened descriptor must be closed',
    );
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test('the atomic replacement skips the directory fsync on win32 as a recorded limitation', () => {
  const directory = mkdtempSync(join(tmpdir(), 'tono-quarantine-io-win32-'));
  try {
    const storePath = join(directory, 'quarantine.json');
    /** @type {QuarantineIoCall[]} */
    const calls = [];
    /** @type {Map<number, string>} */
    const openPaths = new Map();
    writeQuarantineAtomically(storePath, '{"schema":"membrane.quarantine.v1","entries":[]}\n', {
      io: recordingIo(calls, openPaths),
      platform: 'win32',
    });
    assert.equal(
      readFileSync(storePath, 'utf8'),
      '{"schema":"membrane.quarantine.v1","entries":[]}\n',
    );
    assert.equal(
      calls.some((call) => call[0] === 'open' && call[1] === directory),
      false,
      'win32 must not open the containing directory',
    );
    assert.equal(
      calls.some((call) => call[0] === 'fsync' && call[2] === directory),
      false,
      'win32 must not fsync the containing directory',
    );
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test('atomic replacement failures leave the previous store intact and clean up the temporary directory', () => {
  for (const failOn of ['write', 'fsync', 'rename']) {
    const directory = mkdtempSync(join(tmpdir(), 'tono-quarantine-io-fail-'));
    try {
      const storePath = join(directory, 'quarantine.json');
      const previous = '{"schema":"membrane.quarantine.v1","entries":[]}\n';
      writeFileSync(storePath, previous);
      /** @type {QuarantineIoCall[]} */
      const calls = [];
      /** @type {Map<number, string>} */
      const openPaths = new Map();
      assert.throws(
        () =>
          writeQuarantineAtomically(
            storePath,
            '{"schema":"membrane.quarantine.v1","entries":[{"broken":true}]}\n',
            {
              io: recordingIo(calls, openPaths, new Set([failOn])),
              platform: 'linux',
            },
          ),
        /injected/,
      );
      assert.equal(
        readFileSync(storePath, 'utf8'),
        previous,
        'previous store must survive a replacement failure',
      );
      assert.deepEqual(
        readdirSync(directory).filter((name) => name.startsWith('.membrane-quarantine-')),
        [],
        'temporary directory must be cleaned up after a failure',
      );
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  }
});

test('a held quarantine mutex blocks the operation and is released by the next operation', () => {
  const directory = mkdtempSync(join(tmpdir(), 'tono-quarantine-mutex-'));
  try {
    const storePath = join(directory, 'quarantine.json');
    const initial = '{"schema":"membrane.quarantine.v1","entries":[]}\n';
    writeFileSync(storePath, initial);
    const mutexPath = `${resolveQuarantineStorePath(storePath)}.quarantine-mutex`;
    const payload = JSON.stringify({
      schema: QUARANTINE_MUTEX_SCHEMA,
      ownerId: 'c'.repeat(32),
      pid: process.pid,
      acquiredAtUtc: TIMESTAMP,
    });
    writeFileSync(mutexPath, payload);

    assertSchemaError(() =>
      withQuarantineLock(storePath, () => 'must-not-run', { attempts: 5, delayMs: 1 }),
    );
    assert.equal(
      readFileSync(mutexPath, 'utf8'),
      payload,
      'a held mutex must not be removed by the failing process',
    );
    assert.equal(readFileSync(storePath, 'utf8'), initial);

    rmSync(mutexPath, { force: true });
    assert.equal(
      withQuarantineLock(storePath, () => 'ran'),
      'ran',
    );
    assert.equal(existsSync(mutexPath), false);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test('withQuarantineLock leaves no mutex or temporary file behind on any exit path', () => {
  const directory = mkdtempSync(join(tmpdir(), 'tono-quarantine-leak-'));
  try {
    const storePath = join(directory, 'quarantine.json');
    writeFileSync(storePath, '{"schema":"membrane.quarantine.v1","entries":[]}\n');
    // The lock resolves the store through its realpath, so inspect the same
    // directory the mutex and its temporary files live in.
    const storeDirectory = dirname(resolveQuarantineStorePath(storePath));
    const leftoverFiles = () =>
      readdirSync(storeDirectory).filter(
        (name) => name.includes('.quarantine-mutex') || name.endsWith('.tmp'),
      );

    assert.equal(
      withQuarantineLock(storePath, () => 'ran'),
      'ran',
    );
    assert.deepEqual(
      leftoverFiles(),
      [],
      'a successful operation must leave no mutex or *.tmp file behind',
    );

    assert.throws(() =>
      withQuarantineLock(storePath, () => {
        throw new Error('operation failure');
      }),
    );
    assert.deepEqual(
      leftoverFiles(),
      [],
      'a failing operation must leave no mutex or *.tmp file behind',
    );
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test('a pre-positioned malformed or symlinked mutex fails closed and survives', (t) => {
  const directory = mkdtempSync(join(tmpdir(), 'tono-quarantine-mutex-poison-'));
  try {
    const storePath = join(directory, 'quarantine.json');
    const initial = '{"schema":"membrane.quarantine.v1","entries":[]}\n';
    writeFileSync(storePath, initial);
    const mutexPath = `${resolveQuarantineStorePath(storePath)}.quarantine-mutex`;
    const canary = join(directory, 'canary.txt');
    writeFileSync(canary, 'canary-content-must-survive');

    writeFileSync(mutexPath, 'pre-positioned-not-a-live-owner');
    assertSchemaError(() =>
      withQuarantineLock(storePath, () => 'must-not-run', { attempts: 5, delayMs: 1 }),
    );
    assert.equal(readFileSync(mutexPath, 'utf8'), 'pre-positioned-not-a-live-owner');
    assert.equal(readFileSync(storePath, 'utf8'), initial);

    rmSync(mutexPath, { force: true });
    if (!trySymlink(canary, mutexPath)) {
      t.skip('symlink creation unavailable');
      return;
    }
    assertSchemaError(() =>
      withQuarantineLock(storePath, () => 'must-not-run', { attempts: 5, delayMs: 1 }),
    );
    assert.equal(
      lstatSync(mutexPath).isSymbolicLink(),
      true,
      'a symlinked mutex must not be replaced or removed',
    );
    assert.equal(readFileSync(canary, 'utf8'), 'canary-content-must-survive');
    assert.equal(readFileSync(storePath, 'utf8'), initial);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test('concurrent lock-protected replacements serialize and keep the store valid', async () => {
  const directory = mkdtempSync(join(tmpdir(), 'tono-quarantine-concurrent-'));
  try {
    const storePath = join(directory, 'quarantine.json');
    writeFileSync(storePath, '{"schema":"membrane.quarantine.v1","entries":[]}\n');
    const first = buildQuarantineEntry(
      entryShape({ pluginId: 'concurrent-one' }),
      'unused',
      TIMESTAMP,
    );
    const second = buildQuarantineEntry(
      entryShape({ pluginId: 'concurrent-two' }),
      'unused',
      TIMESTAMP,
    );
    await Promise.all([
      withQuarantineLock(storePath, () => {
        const current = readQuarantineStoreTextOrNull(storePath);
        writeQuarantineAtomically(storePath, upsertQuarantineEntry(current, first), {
          platform: process.platform,
        });
      }),
      withQuarantineLock(storePath, () => {
        const current = readQuarantineStoreTextOrNull(storePath);
        writeQuarantineAtomically(storePath, upsertQuarantineEntry(current, second), {
          platform: process.platform,
        });
      }),
    ]);
    const store = parseQuarantineStoreText(readFileSync(storePath, 'utf8'));
    assert.deepEqual(store.entries.map((entry) => entry.pluginId).sort(), [
      'concurrent-one',
      'concurrent-two',
    ]);
    assert.equal(existsSync(`${resolveQuarantineStorePath(storePath)}.quarantine-mutex`), false);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test('readQuarantineStoreTextOrNull distinguishes absent, missing-parent, symlink, and directory stores', (t) => {
  const directory = mkdtempSync(join(tmpdir(), 'tono-quarantine-read-'));
  try {
    const existing = join(directory, 'present.json');
    writeFileSync(existing, '{}');
    assert.equal(readQuarantineStoreTextOrNull(existing), '{}');
    assert.equal(readQuarantineStoreTextOrNull(join(directory, 'absent.json')), null);
    assertSchemaError(() =>
      readQuarantineStoreTextOrNull(join(directory, 'missing', 'store.json')),
    );
    const symlinkPath = join(directory, 'link.json');
    if (!trySymlink(existing, symlinkPath)) {
      t.skip('symlink creation unavailable');
      return;
    }
    assertSchemaError(() => readQuarantineStoreTextOrNull(symlinkPath));
    assertSchemaError(() => readQuarantineStoreTextOrNull(directory));
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test('the CLI quarantines and releases through real files with closed summaries', () => {
  const directory = mkdtempSync(join(tmpdir(), 'tono-quarantine-cli-'));
  try {
    const fixture = makeFixture(directory);
    const storePath = join(directory, 'quarantine.json');
    const quarantined = cli(directory, [
      '--action',
      'quarantine',
      '--manifest',
      fixture.manifestPath,
      '--entry',
      fixture.entryPath,
      '--lock',
      fixture.lockPath,
      '--quarantine',
      storePath,
      '--reason',
      'operator quarantine after incident',
      '--artifact',
      fixture.nativePath,
    ]);
    assert.equal(quarantined.status, 0, quarantined.stderr);
    const summary = json(quarantined.stdout);
    assert.deepEqual(Object.keys(summary).sort(), [
      'action',
      'capabilitiesSha256',
      'command',
      'entrySha256',
      'manifestSha256',
      'pluginId',
      'quarantineEntryCount',
      'tier',
      'version',
    ]);
    assert.equal(summary.action, 'quarantine');
    assert.equal(summary.quarantineEntryCount, 1);
    assert.equal(summary.pluginId, 'tier2-cli-fixture');
    assert.equal(summary.tier, 2);
    const stored = parseQuarantineStoreText(readFileSync(storePath, 'utf8'));
    assert.equal(stored.entries.length, 1);
    assert.equal(stored.entries[0].pluginId, 'tier2-cli-fixture');
    assert.equal(stored.entries[0].reason, 'operator quarantine after incident');
    assert.equal(stored.entries[0].tier, 2);
    assert.equal(readFileSync(storePath, 'utf8'), serializeQuarantineStoreEntries(stored.entries));

    const released = cli(directory, [
      '--action',
      'release',
      '--manifest',
      fixture.manifestPath,
      '--entry',
      fixture.entryPath,
      '--lock',
      fixture.lockPath,
      '--quarantine',
      storePath,
      '--artifact',
      fixture.nativePath,
    ]);
    assert.equal(released.status, 0, released.stderr);
    assert.equal(json(released.stdout).quarantineEntryCount, 0);
    assert.equal(readFileSync(storePath, 'utf8'), storeText([]));
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test('the CLI refuses absent/malformed stores and missing entries with structured errors and no writes', () => {
  const directory = mkdtempSync(join(tmpdir(), 'tono-quarantine-cli-refuse-'));
  try {
    const fixture = makeFixture(directory);
    const storePath = join(directory, 'quarantine.json');
    const common = [
      '--manifest',
      fixture.manifestPath,
      '--entry',
      fixture.entryPath,
      '--lock',
      fixture.lockPath,
      '--quarantine',
      storePath,
      '--artifact',
      fixture.nativePath,
    ];

    const releaseAbsent = cli(directory, ['--action', 'release', ...common]);
    assert.equal(releaseAbsent.status, 1);
    assert.equal(json(releaseAbsent.stderr).code, 'E_INTEGRITY_MISMATCH');
    assert.equal(json(releaseAbsent.stderr).stage, 'lockfile');
    assert.equal(existsSync(storePath), false);

    writeFileSync(storePath, '{not json');
    const quarantineMalformed = cli(directory, [
      '--action',
      'quarantine',
      ...common,
      '--reason',
      'cannot repair',
    ]);
    assert.equal(quarantineMalformed.status, 1);
    assert.equal(json(quarantineMalformed.stderr).code, 'E_SCHEMA_INVALID');
    assert.equal(json(quarantineMalformed.stderr).stage, 'lockfile');
    assert.equal(readFileSync(storePath, 'utf8'), '{not json');

    writeFileSync(storePath, storeText([entryShape({ pluginId: 'other-plugin' })]));
    const releaseMissing = cli(directory, ['--action', 'release', ...common]);
    assert.equal(releaseMissing.status, 1);
    assert.equal(json(releaseMissing.stderr).code, 'E_INTEGRITY_MISMATCH');
    assert.equal(json(releaseMissing.stderr).stage, 'lockfile');
    assert.equal(
      readFileSync(storePath, 'utf8'),
      storeText([entryShape({ pluginId: 'other-plugin' })]),
    );

    // Preflight failure (tampered entry) happens before the store is read or
    // replaced, even when the store is malformed.
    writeFileSync(storePath, '{still malformed');
    writeFileSync(fixture.entryPath, new Uint8Array([0x78, ...fixture.entryBytes.subarray(1)]));
    const tampered = cli(directory, ['--action', 'quarantine', ...common, '--reason', 'tampered']);
    assert.equal(tampered.status, 1);
    assert.equal(json(tampered.stderr).code, 'E_INTEGRITY_MISMATCH');
    assert.equal(readFileSync(storePath, 'utf8'), '{still malformed');
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test('the CLI enforces all required/forbidden action flags with exit 2 and no writes', () => {
  const directory = mkdtempSync(join(tmpdir(), 'tono-quarantine-cli-flags-'));
  try {
    const fixture = makeFixture(directory);
    const storePath = join(directory, 'quarantine.json');
    const base = [
      '--manifest',
      fixture.manifestPath,
      '--entry',
      fixture.entryPath,
      '--lock',
      fixture.lockPath,
      '--quarantine',
      storePath,
      '--artifact',
      fixture.nativePath,
    ];
    const cases = [
      ['--action', 'quarantine'],
      ['--action', 'quarantine', ...base],
      ['--action', 'release', ...base, '--reason', 'forbidden'],
      ['--action', 'frobnicate', ...base, '--reason', 'x'],
      ['--action', 'quarantine', ...base, '--reason', 'x', '--unknown', 'y'],
      ['--action', 'quarantine', ...base, '--reason', 'x', '--reason', 'y'],
      ['--action', 'quarantine', ...base.slice(0, base.indexOf('--quarantine') + 1)],
      ['--action', 'release', ...base.slice(0, base.indexOf('--artifact') + 1)],
    ];
    for (const args of cases) {
      const result = cli(directory, args);
      assert.equal(result.status, 2, `expected usage failure for: ${args.join(' ')}`);
      assert.equal(result.stdout, '', 'usage failures must not print a stdout summary');
      assert.ok(result.stderr.length > 0, 'usage failures must explain themselves');
    }
    assert.equal(existsSync(storePath), false, 'flag failures must not create the store');
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test('the CLI quarantines concurrently and preserves both entries', async () => {
  const directory = mkdtempSync(join(tmpdir(), 'tono-quarantine-cli-concurrent-'));
  try {
    const first = makeFixture(directory, { pluginId: 'concurrent-cli-one' });
    const second = makeFixture(directory, { pluginId: 'concurrent-cli-two' });
    // makeFixture wrote a one-entry lock per fixture and they share the path;
    // re-approve both into the shared lock so each manifest has a matching entry.
    /**
     * @param {ReturnType<typeof makeFixture>} fixture
     * @param {string} approvalId
     * @returns {import('node:child_process').SpawnSyncReturns<string>}
     */
    const approve = (fixture, approvalId) =>
      spawnSync(
        process.execPath,
        [
          CLI_ENTRY,
          'approve',
          '--manifest',
          fixture.manifestPath,
          '--entry',
          fixture.entryPath,
          '--lock',
          fixture.lockPath,
          '--approval-id',
          approvalId,
          '--artifact',
          fixture.nativePath,
        ],
        { encoding: 'utf8' },
      );
    assert.equal(approve(first, 'concurrent-cli-one-approval').status, 0);
    assert.equal(approve(second, 'concurrent-cli-two-approval').status, 0);

    const storePath = join(directory, 'quarantine.json');
    /**
     * @param {ReturnType<typeof makeFixture>} fixture
     * @param {string} reason
     * @returns {Promise<{ status: number | null, stdout: string, stderr: string }>}
     */
    const run = (fixture, reason) =>
      new Promise((resolve) => {
        const child = spawn(
          process.execPath,
          [
            CLI_ENTRY,
            'quarantine',
            '--action',
            'quarantine',
            '--manifest',
            fixture.manifestPath,
            '--entry',
            fixture.entryPath,
            '--lock',
            fixture.lockPath,
            '--quarantine',
            storePath,
            '--reason',
            reason,
            '--artifact',
            fixture.nativePath,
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
      });
    const outcomes = await Promise.all([
      run(first, 'first concurrent reason'),
      run(second, 'second concurrent reason'),
    ]);
    for (const outcome of outcomes) {
      assert.equal(outcome.status, 0, outcome.stderr);
    }
    const store = parseQuarantineStoreText(readFileSync(storePath, 'utf8'));
    assert.deepEqual(store.entries.map((entry) => entry.pluginId).sort(), [
      'concurrent-cli-one',
      'concurrent-cli-two',
    ]);
    assert.equal(existsSync(`${resolveQuarantineStorePath(storePath)}.quarantine-mutex`), false);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test('the CLI refuses a pre-positioned symlink store and an invalid mutex without writes', (t) => {
  const directory = mkdtempSync(join(tmpdir(), 'tono-quarantine-cli-poison-'));
  try {
    const fixture = makeFixture(directory);
    const storePath = join(directory, 'quarantine.json');
    const targetPath = join(directory, 'target-store.json');
    const canary = 'operator-target-must-survive\n';
    writeFileSync(targetPath, canary);
    const symlinkOk = trySymlink(targetPath, storePath);

    if (symlinkOk) {
      const quarantined = cli(directory, [
        '--action',
        'quarantine',
        '--manifest',
        fixture.manifestPath,
        '--entry',
        fixture.entryPath,
        '--lock',
        fixture.lockPath,
        '--quarantine',
        storePath,
        '--reason',
        'symlink store',
        '--artifact',
        fixture.nativePath,
      ]);
      assert.equal(quarantined.status, 1);
      assert.equal(json(quarantined.stderr).code, 'E_SCHEMA_INVALID');
      assert.equal(json(quarantined.stderr).stage, 'lockfile');
      assert.equal(lstatSync(storePath).isSymbolicLink(), true);
      assert.equal(readFileSync(targetPath, 'utf8'), canary);
      rmSync(storePath, { force: true });
    } else {
      t.skip('symlink creation unavailable');
    }

    // Seed a regular store with the approved identity, then pre-position an
    // invalid mutex before releasing; neither the store nor the mutex changes.
    const seeded = cli(directory, [
      '--action',
      'quarantine',
      '--manifest',
      fixture.manifestPath,
      '--entry',
      fixture.entryPath,
      '--lock',
      fixture.lockPath,
      '--quarantine',
      storePath,
      '--reason',
      'valid store before mutex poisoning',
      '--artifact',
      fixture.nativePath,
    ]);
    assert.equal(seeded.status, 0, seeded.stderr);
    const storeTextBeforeRelease = readFileSync(storePath, 'utf8');
    const mutexPath = `${resolveQuarantineStorePath(storePath)}.quarantine-mutex`;
    writeFileSync(mutexPath, 'poison');
    const released = cli(directory, [
      '--action',
      'release',
      '--manifest',
      fixture.manifestPath,
      '--entry',
      fixture.entryPath,
      '--lock',
      fixture.lockPath,
      '--quarantine',
      storePath,
      '--artifact',
      fixture.nativePath,
    ]);
    assert.equal(released.status, 1);
    assert.equal(json(released.stderr).code, 'E_SCHEMA_INVALID');
    assert.equal(readFileSync(storePath, 'utf8'), storeTextBeforeRelease);
    assert.equal(readFileSync(mutexPath, 'utf8'), 'poison');
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test('the CLI refuses a non-Tier-2 identity before touching the store', () => {
  const directory = mkdtempSync(join(tmpdir(), 'tono-quarantine-cli-tier-'));
  try {
    const entryBytes = new Uint8Array(NATIVE_ENTRY);
    const pluginId = 'tier1-cli-fixture';
    const manifestText = tier2ManifestText(entryBytes, 1, pluginId);
    const manifest = JSON.parse(manifestText);
    const manifestSha256 = computeManifestDigest(manifest);
    const capabilitiesSha256 = computeCapabilitiesDigest(manifest.capabilities);
    const lockText = JSON.stringify({
      lockVersion: 1,
      entries: [
        {
          pluginId,
          version: manifest.version,
          tier: 1,
          entrySha256: createHash('sha256').update(entryBytes).digest('hex'),
          manifestSha256,
          capabilitiesSha256,
          hostContracts: manifest.hostContracts,
          approvalId: 'tier1-approval',
        },
      ],
    });
    const manifestPath = join(directory, 'tier1.manifest.json');
    const entryPath = join(directory, 'native-addon.mjs');
    const lockPath = join(directory, 'tier1.lock');
    writeFileSync(manifestPath, manifestText);
    writeFileSync(entryPath, entryBytes);
    writeFileSync(lockPath, lockText);
    const storePath = join(directory, 'quarantine.json');
    assert.throws(
      () =>
        preflightQuarantine({
          manifestText,
          lockfileText: lockText,
          entryBytes,
          artifacts: artifactInputs(entryBytes),
          platform: 'linux',
        }),
      (error) => error instanceof SchemaError && error.code === 'E_TIER_MISMATCH',
    );
    // The CLI path also refuses before creating/writing the store.
    const nativeArtifactPath = join(directory, 'native-addon.node');
    writeFileSync(nativeArtifactPath, NATIVE_PAYLOAD);
    const result = cli(directory, [
      '--action',
      'quarantine',
      '--manifest',
      manifestPath,
      '--entry',
      entryPath,
      '--lock',
      lockPath,
      '--quarantine',
      storePath,
      '--reason',
      'tier one',
      '--artifact',
      nativeArtifactPath,
    ]);
    assert.equal(result.status, 1);
    assert.equal(json(result.stderr).code, 'E_TIER_MISMATCH');
    assert.equal(existsSync(storePath), false);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});
