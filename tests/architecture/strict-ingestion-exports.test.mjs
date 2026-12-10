import assert from 'node:assert/strict';
import test from 'node:test';

import { parseManifestJson } from '../../src/membrane/manifest/manifest-schema.mjs';
import { parseLockfileJson } from '../../src/membrane/manifest/lockfile-schema.mjs';
import { parseStrictJson } from '../../src/membrane/json/strict-json.mjs';
import { SchemaError } from '../../src/membrane/schema-error.mjs';

/**
 * @param {() => unknown} fn
 * @param {string} stage
 */
function assertSchemaFail(fn, stage) {
  assert.throws(fn, (error) => {
    assert.ok(error instanceof SchemaError, `expected a SchemaError, got ${String(error)}`);
    assert.equal(error.code, 'E_SCHEMA_INVALID');
    assert.equal(error.stage, stage);
    assert.ok(error.expected.length > 0);
    assert.ok(error.actual.length > 0);
    return true;
  });
}

test('parseManifestJson returns plain manifest JSON data', () => {
  const value = /** @type {Record<string, unknown>} */ (
    parseManifestJson('{"schema":"membrane.v1","pluginId":"hello-logic","version":"0.1.0"}')
  );

  assert.equal(value.schema, 'membrane.v1');
  assert.equal(value.pluginId, 'hello-logic');
  assert.equal(value.version, '0.1.0');
});

test('parseLockfileJson returns plain lockfile JSON data', () => {
  const value = /** @type {Record<string, unknown>} */ (
    parseLockfileJson('{"lockVersion":1,"entries":[]}')
  );

  assert.equal(value.lockVersion, 1);
  assert.deepEqual(value.entries, []);
});

test('parseManifestJson rejects duplicate keys with the manifest stage', () => {
  assertSchemaFail(() => parseManifestJson('{"pluginId":"demo","pluginId":"other"}'), 'manifest');
});

test('parseLockfileJson rejects duplicate keys with the lockfile stage', () => {
  assertSchemaFail(
    () =>
      parseLockfileJson(
        '{"lockVersion":1,"entries":[{"pluginId":"demo","version":"1.0.0","version":"2.0.0"}]}',
      ),
    'lockfile',
  );
});

test('strict ingestion export stages remain distinct', () => {
  assert.equal(parseStrictJson('{"frame":"membrane.v1"}', 'rpc') instanceof Object, true);
  assertSchemaFail(() => parseStrictJson('{"a":1,"a":2}', 'rpc'), 'rpc');
});
