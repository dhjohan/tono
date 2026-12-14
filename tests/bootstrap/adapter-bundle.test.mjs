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
import { SchemaError } from '../../src/membrane/schema-error.mjs';

const REPO_ROOT = fileURLToPath(new URL('../../', import.meta.url));
const MANIFEST_PATH = join(REPO_ROOT, 'fixtures', 'host-adapter', 'adapter-bundle.json');
const DIGEST_PATH = join(REPO_ROOT, 'fixtures', 'host-adapter', 'adapter-bundle.sha256');
const ENTRY_PATH = join(REPO_ROOT, 'src', 'membrane', 'host', 'pi-extension.mjs');
const BUNDLE_DIGEST = readFileSync(DIGEST_PATH, 'utf8').trim();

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
