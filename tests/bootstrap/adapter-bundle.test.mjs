import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

import {
  computeAdapterBundleDigest,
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
