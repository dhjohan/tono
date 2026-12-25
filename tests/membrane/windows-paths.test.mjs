import assert from 'node:assert/strict';
import { TextEncoder } from 'node:util';
import test from 'node:test';

import { validateManifest } from '../../src/membrane/manifest/manifest-schema.mjs';
import { createTier2ArtifactClosure } from '../../src/membrane/host/tier2-artifacts.mjs';
import { validateVfsOperation } from '../../src/membrane/sdk/vfs-schema.mjs';
import { SchemaError } from '../../src/membrane/schema-error.mjs';

const VALID_DIGEST = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
const ENTRY_BYTES = new TextEncoder().encode('export default 1;\n');

/**
 * @param {string} entry
 */
function manifestWithEntry(entry) {
  return {
    schema: 'membrane.v1',
    pluginId: 'path-fixture',
    version: '0.1.0',
    tier: 0,
    entry,
    entrySha256: VALID_DIGEST,
    hostContracts: { piExtensionApi: '^1.1.0' },
    capabilities: {},
  };
}

test('the manifest entry rejects Windows device-name and trailing-dot segments', () => {
  for (const entry of [
    'con.mjs',
    'sub/CON.mjs',
    'aux/helper.mjs',
    'com1/x.mjs',
    'dist/aux./x.mjs',
  ]) {
    assert.throws(
      () => validateManifest(manifestWithEntry(entry)),
      (error) => error instanceof SchemaError && error.code === 'E_SCHEMA_INVALID',
      `entry ${entry} must be rejected`,
    );
  }
  assert.equal(validateManifest(manifestWithEntry('dist/bundle.mjs')).entry, 'dist/bundle.mjs');
});

test('vfs paths reject Windows device-name segments', () => {
  for (const path of ['con', 'sub/nul', 'lpt1.txt', 'com9/data.txt', 'CON/x.txt']) {
    assert.throws(
      () =>
        validateVfsOperation({
          op: 'readFile',
          scope: '$WORKSPACE',
          path,
          instanceEpoch: 1,
        }),
      (error) => error instanceof SchemaError && error.code === 'E_SCHEMA_INVALID',
      `path ${path} must be rejected`,
    );
  }
});

test('tier2 artifact paths reject Windows device names and trailing spaces', () => {
  const entryBytes = ENTRY_BYTES;
  for (const badPath of ['con.node', 'sub/NUL.bin', 'lpt3.dll']) {
    assert.throws(
      () =>
        createTier2ArtifactClosure({
          artifacts: [{ path: badPath, bytes: entryBytes }],
          entryPath: 'bundle.mjs',
          entryBytes,
          nativeRequired: false,
        }),
      /unsafe|device/i,
      `artifact path ${badPath} must be rejected`,
    );
  }
});
