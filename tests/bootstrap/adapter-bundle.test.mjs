import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

import {
  computeAdapterBundleDigest,
  discoverAdapterClosure,
  verifyAdapterBundle,
} from '../../src/bootstrap/adapter-bundle.mjs';
import { createAdapterBundle } from '../../scripts/bootstrap/build-adapter-bundles.mjs';
import { SchemaError } from '../../src/membrane/schema-error.mjs';

const REPO_ROOT = fileURLToPath(new URL('../../', import.meta.url));
const MANIFEST_PATH = join(REPO_ROOT, 'fixtures', 'host-adapter', 'adapter-bundle.json');
const DIGEST_PATH = join(REPO_ROOT, 'fixtures', 'host-adapter', 'adapter-bundle.sha256');
const ENTRY_PATH = join(REPO_ROOT, 'src', 'membrane', 'host', 'pi-extension.mjs');
const BUNDLE_DIGEST = readFileSync(DIGEST_PATH, 'utf8').trim();
const TEST_MANIFEST_PATH = join(
  REPO_ROOT,
  'fixtures',
  'host-adapter',
  'pi-test-adapter-bundle.json',
);
const TEST_DIGEST_PATH = join(
  REPO_ROOT,
  'fixtures',
  'host-adapter',
  'pi-test-adapter-bundle.sha256',
);
const TEST_ENTRY_PATH = join(REPO_ROOT, 'fixtures', 'host-adapter', 'pi-test-extension.mjs');
const TEST_BUNDLE_DIGEST = readFileSync(TEST_DIGEST_PATH, 'utf8').trim();

test('the committed adapter bundle covers the exact entrypoint closure', () => {
  const manifest = JSON.parse(readFileSync(MANIFEST_PATH, 'utf8'));
  assert.equal(manifest.schema, 'membrane.adapter-bundle.v1');
  assert.equal(manifest.entry, 'src/membrane/host/pi-extension.mjs');
  assert.equal(computeAdapterBundleDigest(manifest.entry, manifest.files), BUNDLE_DIGEST);
  const verification = verifyAdapterBundle({
    root: REPO_ROOT,
    manifestPath: MANIFEST_PATH,
    entryPath: ENTRY_PATH,
    expectedBundleDigest: BUNDLE_DIGEST,
  });
  assert.equal(verification.bundleDigest, BUNDLE_DIGEST);
  assert.ok(verification.files.includes('src/membrane/kernel/quickjs/worker.mjs'));
  assert.ok(verification.files.includes('src/membrane/host/adapter.mjs'));
  assert.ok(verification.files.includes('src/membrane/host/host-evidence.mjs'));
});

test('the test adapter bundle covers the exact reload fixture entrypoint closure', () => {
  const manifest = JSON.parse(readFileSync(TEST_MANIFEST_PATH, 'utf8'));
  assert.equal(manifest.schema, 'membrane.adapter-bundle.v1');
  assert.equal(manifest.entry, 'fixtures/host-adapter/pi-test-extension.mjs');
  assert.equal(computeAdapterBundleDigest(manifest.entry, manifest.files), TEST_BUNDLE_DIGEST);
  const verification = verifyAdapterBundle({
    root: REPO_ROOT,
    manifestPath: TEST_MANIFEST_PATH,
    entryPath: TEST_ENTRY_PATH,
    expectedBundleDigest: TEST_BUNDLE_DIGEST,
  });
  assert.equal(verification.bundleDigest, TEST_BUNDLE_DIGEST);
  assert.ok(verification.files.includes('fixtures/host-adapter/pi-test-extension.mjs'));
  assert.ok(verification.files.includes('fixtures/host-investigation/pi/faux-provider.mjs'));
  assert.ok(verification.files.includes('src/membrane/host/host-evidence.mjs'));
});

test('the tracked generator reproduces both committed adapter bundles', () => {
  const production = createAdapterBundle(REPO_ROOT, 'src/membrane/host/pi-extension.mjs');
  assert.deepEqual(production.manifest, JSON.parse(readFileSync(MANIFEST_PATH, 'utf8')));
  assert.equal(production.digest, BUNDLE_DIGEST);

  const fixture = createAdapterBundle(REPO_ROOT, 'fixtures/host-adapter/pi-test-extension.mjs');
  assert.deepEqual(fixture.manifest, JSON.parse(readFileSync(TEST_MANIFEST_PATH, 'utf8')));
  assert.equal(fixture.digest, TEST_BUNDLE_DIGEST);
});

test('adapter closure discovery accepts literal dynamic imports and rejects unsupported loading', () => {
  const root = mkdtempSync(join(tmpdir(), 'tono-adapter-closure-'));
  try {
    mkdirSync(join(root, 'nested'), { recursive: true });
    const entryPath = join(root, 'entry.mjs');
    const payloadPath = join(root, 'nested', 'payload.mjs');
    writeFileSync(payloadPath, 'export const payload = 1;\n', 'utf8');

    writeFileSync(entryPath, 'export const loaded = import("./nested/payload.mjs");\n', 'utf8');
    assert.deepEqual(discoverAdapterClosure(entryPath).sort(), [entryPath, payloadPath].sort());

    for (const source of [
      'const name = "./nested/payload.mjs";\nexport const loaded = import(name);\n',
      'export const loaded = import(`./nested/${"payload"}.mjs`);\n',
      'export const loaded = import("./nested/" + "payload.mjs");\n',
      'export const loaded = require("./nested/payload.mjs");\n',
      'import { createRequire } from "node:module";\nexport const loaded = createRequire(import.meta.url)("./nested/payload.mjs");\n',
    ]) {
      writeFileSync(entryPath, source, 'utf8');
      assert.throws(
        () => discoverAdapterClosure(entryPath),
        (error) => error instanceof SchemaError && error.stage === 'manifest',
        source,
      );
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('adapter closure discovery admits runtime URL parsing but never a computed module asset', () => {
  const root = mkdtempSync(join(tmpdir(), 'tono-adapter-url-'));
  try {
    mkdirSync(join(root, 'nested'), { recursive: true });
    const entryPath = join(root, 'entry.mjs');
    const payloadPath = join(root, 'nested', 'payload.mjs');
    writeFileSync(payloadPath, 'export const payload = 1;\n', 'utf8');

    // Runtime URL parsing (no module reference): accepted, payload not required.
    writeFileSync(
      entryPath,
      'const base = globalThis.location ?? "https://example.com/";\nexport const parsed = new URL(base, "https://example.com/");\n',
      'utf8',
    );
    assert.deepEqual(discoverAdapterClosure(entryPath), [entryPath]);
    writeFileSync(
      entryPath,
      'const target = globalThis.location ?? "https://example.com/x";\nexport const parsed = new URL(target);\n',
      'utf8',
    );
    assert.deepEqual(discoverAdapterClosure(entryPath), [entryPath]);
    writeFileSync(
      entryPath,
      'export const parsed = new URL(`https://example.com/${1 + 1}`, "https://example.com/");\n',
      'utf8',
    );
    assert.deepEqual(discoverAdapterClosure(entryPath), [entryPath]);

    // The complete asset idiom still discovers the asset module.
    writeFileSync(
      entryPath,
      "export const asset = new URL('./nested/payload.mjs', import.meta.url);\n",
      'utf8',
    );
    assert.deepEqual(discoverAdapterClosure(entryPath).sort(), [entryPath, payloadPath].sort());

    for (const source of [
      // A computed asset path cannot be discovered; it must fail closed.
      'const base = "./nested/payload.mjs";\nexport const asset = new URL(base, import.meta.url);\n',
      // A template asset path with the import.meta.url base still fails closed.
      'export const asset = new URL(`./nested/${"payload"}.mjs`, import.meta.url);\n',
      // A literal asset path without the import.meta.url base is rejected.
      "export const asset = new URL('./nested/payload.mjs');\n",
      // A literal asset path with a computed base is rejected.
      'const base = import.meta.url;\nexport const asset = new URL("./nested/payload.mjs", base);\n',
      // A template with a comma inside the interpolation still fails closed.
      'export const asset = new URL(`./nested/${["pay", "load"].join("")}.mjs`, import.meta.url);\n',
    ]) {
      writeFileSync(entryPath, source, 'utf8');
      assert.throws(
        () => discoverAdapterClosure(entryPath),
        (error) => error instanceof SchemaError && error.stage === 'manifest',
        source,
      );
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('a manifest that omits a closure module fails closed', () => {
  const manifest = JSON.parse(readFileSync(MANIFEST_PATH, 'utf8'));
  const reduced = {
    ...manifest,
    files: manifest.files.filter(
      (/** @type {{ path: string }} */ file) => file.path !== 'src/membrane/host/tool-result.mjs',
    ),
  };
  const digest = createHash('sha256').update(JSON.stringify(reduced)).digest('hex');
  assert.throws(
    () =>
      verifyAdapterBundle({
        root: REPO_ROOT,
        manifestPath: MANIFEST_PATH,
        entryPath: ENTRY_PATH,
        expectedBundleDigest: digest,
      }),
    (error) => error instanceof SchemaError && error.stage === 'manifest',
  );
  assert.throws(
    () =>
      verifyAdapterBundle({
        root: REPO_ROOT,
        manifestPath: MANIFEST_PATH,
        entryPath: ENTRY_PATH,
        expectedBundleDigest: 'a'.repeat(64),
      }),
    /must hash to/,
  );
});

test('adapter closure discovery accepts CR, CRLF, and U+2028/U+2029 line terminators in comments', () => {
  const root = mkdtempSync(join(tmpdir(), 'tono-closure-terminators-'));
  try {
    mkdirSync(join(root, 'nested'), { recursive: true });
    const entryPath = join(root, 'entry.mjs');
    const payloadPath = join(root, 'nested', 'payload.mjs');
    writeFileSync(payloadPath, 'export const payload = 1;\n', 'utf8');
    for (const terminator of ['\r', '\n', '\r\n', '\u2028', '\u2029']) {
      writeFileSync(
        entryPath,
        '// comment' + terminator + "import './nested/payload.mjs';" + terminator,
        'utf8',
      );
      assert.deepEqual(
        discoverAdapterClosure(entryPath).sort(),
        [entryPath, payloadPath].sort(),
        JSON.stringify(terminator),
      );
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
