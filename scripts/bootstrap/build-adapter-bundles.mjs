/**
 * Regenerate the committed adapter-bundle manifests and digests.
 *
 * The production bundle is rooted at the production pi entrypoint. The fixture bundle is
 * rooted at the reload/tool-call test entrypoint. Both cover the exact relative `.mjs`
 * import closure; package dependencies remain governed by the pinned lockfiles.
 */

import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  ADAPTER_BUNDLE_SCHEMA,
  computeAdapterBundleDigest,
  discoverAdapterClosure,
} from '../../src/bootstrap/adapter-bundle.mjs';

const BUNDLES = Object.freeze([
  Object.freeze({
    entry: 'src/membrane/host/pi-extension.mjs',
    manifestPath: 'fixtures/host-adapter/adapter-bundle.json',
    digestPath: 'fixtures/host-adapter/adapter-bundle.sha256',
  }),
  Object.freeze({
    entry: 'fixtures/host-adapter/pi-test-extension.mjs',
    manifestPath: 'fixtures/host-adapter/pi-test-adapter-bundle.json',
    digestPath: 'fixtures/host-adapter/pi-test-adapter-bundle.sha256',
  }),
  Object.freeze({
    entry: 'fixtures/host-adapter/pi-collision-test-extension.mjs',
    manifestPath: 'fixtures/host-adapter/pi-collision-adapter-bundle.json',
    digestPath: 'fixtures/host-adapter/pi-collision-adapter-bundle.sha256',
  }),
  Object.freeze({
    entry: 'fixtures/host-adapter/pi-result-bound-test-extension.mjs',
    manifestPath: 'fixtures/host-adapter/pi-result-bound-adapter-bundle.json',
    digestPath: 'fixtures/host-adapter/pi-result-bound-adapter-bundle.sha256',
  }),
  Object.freeze({
    entry: 'fixtures/host-adapter/pi-env-probe-test-extension.mjs',
    manifestPath: 'fixtures/host-adapter/pi-env-probe-adapter-bundle.json',
    digestPath: 'fixtures/host-adapter/pi-env-probe-adapter-bundle.sha256',
  }),
  Object.freeze({
    entry: 'fixtures/host-adapter/pi-env-diag-test-extension.mjs',
    manifestPath: 'fixtures/host-adapter/pi-env-diag-adapter-bundle.json',
    digestPath: 'fixtures/host-adapter/pi-env-diag-adapter-bundle.sha256',
  }),
  Object.freeze({
    entry: 'fixtures/host-adapter/pi-hook-mutation-test-extension.mjs',
    manifestPath: 'fixtures/host-adapter/pi-hook-mutation-adapter-bundle.json',
    digestPath: 'fixtures/host-adapter/pi-hook-mutation-adapter-bundle.sha256',
  }),
  Object.freeze({
    entry: 'fixtures/host-adapter/pi-hook-forged-sender-test-extension.mjs',
    manifestPath: 'fixtures/host-adapter/pi-hook-forged-sender-adapter-bundle.json',
    digestPath: 'fixtures/host-adapter/pi-hook-forged-sender-adapter-bundle.sha256',
  }),
  Object.freeze({
    entry: 'fixtures/host-adapter/pi-ui-escape-test-extension.mjs',
    manifestPath: 'fixtures/host-adapter/pi-ui-escape-adapter-bundle.json',
    digestPath: 'fixtures/host-adapter/pi-ui-escape-adapter-bundle.sha256',
  }),
  Object.freeze({
    entry: 'fixtures/host-adapter/pi-ui-quota-test-extension.mjs',
    manifestPath: 'fixtures/host-adapter/pi-ui-quota-adapter-bundle.json',
    digestPath: 'fixtures/host-adapter/pi-ui-quota-adapter-bundle.sha256',
  }),
  Object.freeze({
    entry: 'fixtures/host-adapter/pi-rate-test-extension.mjs',
    manifestPath: 'fixtures/host-adapter/pi-rate-adapter-bundle.json',
    digestPath: 'fixtures/host-adapter/pi-rate-adapter-bundle.sha256',
  }),
]);

/**
 * @param {string} root absolute repository root
 * @param {string} entry repository-relative entrypoint
 */
export function createAdapterBundle(root, entry) {
  const files = discoverAdapterClosure(resolve(root, entry))
    .map((path) => relative(root, path).replaceAll('\\', '/'))
    .sort()
    .map((path) => ({
      path,
      sha256: createHash('sha256')
        .update(readFileSync(resolve(root, path)))
        .digest('hex'),
    }));
  const manifest = { schema: ADAPTER_BUNDLE_SCHEMA, entry, files };
  return {
    manifest,
    digest: computeAdapterBundleDigest(entry, files),
  };
}

/**
 * @param {string} root absolute repository root
 */
export function writeAdapterBundles(root) {
  return BUNDLES.map((bundle) => {
    const generated = createAdapterBundle(root, bundle.entry);
    writeFileSync(
      resolve(root, bundle.manifestPath),
      `${JSON.stringify(generated.manifest, null, 2)}\n`,
      'utf8',
    );
    writeFileSync(resolve(root, bundle.digestPath), `${generated.digest}\n`, 'utf8');
    return {
      entry: bundle.entry,
      fileCount: generated.manifest.files.length,
      digest: generated.digest,
    };
  });
}

const isMainModule =
  typeof process.argv[1] === 'string' &&
  resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMainModule) {
  const root = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
  for (const result of writeAdapterBundles(root)) {
    process.stdout.write(`${result.entry}: ${result.fileCount} files ${result.digest}\n`);
  }
}
