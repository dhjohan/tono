import assert from 'node:assert/strict';
import test from 'node:test';

import { parseStrictJson } from '../../src/membrane/json/strict-json.mjs';
import { SchemaError } from '../../src/membrane/schema-error.mjs';

/**
 * Assert that `fn` fails closed with a structured `SchemaError` carrying the expected
 * code and stage. A bare "throws" assertion is not sufficient evidence (INV-TEST-001).
 *
 * @param {() => unknown} fn
 * @param {string} stage
 */
function assertInvalidJson(fn, stage) {
  assert.throws(fn, (error) => {
    assert.ok(error instanceof SchemaError, `expected a SchemaError, got ${String(error)}`);
    assert.equal(error.code, 'E_SCHEMA_INVALID');
    assert.equal(error.stage, stage);
    assert.equal(typeof error.expected, 'string');
    assert.ok(error.expected.length > 0);
    assert.equal(typeof error.actual, 'string');
    assert.ok(error.actual.length > 0);
    return true;
  });
}

/**
 * @param {unknown} value
 * @returns {string}
 */
function asText(value) {
  return /** @type {string} */ (value);
}

test('parses a valid manifest JSON object with nested data', () => {
  const text =
    '{"schema":"membrane.v1","pluginId":"hello-logic","version":"0.1.0","tier":0,' +
    '"capabilities":{"tools":{"register":["activity_status"]},"limits":{"maxInflightHostCalls":16}},' +
    '"flags":[true,false,null]}';
  const value = parseStrictJson(text, 'manifest');

  assert.deepEqual(value, {
    schema: 'membrane.v1',
    pluginId: 'hello-logic',
    version: '0.1.0',
    tier: 0,
    capabilities: {
      tools: { register: ['activity_status'] },
      limits: { maxInflightHostCalls: 16 },
    },
    flags: [true, false, null],
  });
  assert.equal(Object.getPrototypeOf(value), Object.prototype);
});

test('parses a valid lockfile JSON object', () => {
  const text =
    '{"lockVersion":1,"entries":{"hello-logic":{"pluginId":"hello-logic","version":"0.1.0","tier":0}}}';
  const value = parseStrictJson(text, 'lockfile');

  assert.deepEqual(value, {
    lockVersion: 1,
    entries: { 'hello-logic': { pluginId: 'hello-logic', version: '0.1.0', tier: 0 } },
  });
  assert.equal(Object.getPrototypeOf(value), Object.prototype);
});

test('parses a valid rpc frame JSON object', () => {
  const text =
    '{"frame":"membrane.v1","type":"request","id":"r-0123456789abcdef","method":"tool.call","params":{"name":"activity_status"}}';
  const value = parseStrictJson(text, 'rpc');

  assert.deepEqual(value, {
    frame: 'membrane.v1',
    type: 'request',
    id: 'r-0123456789abcdef',
    method: 'tool.call',
    params: { name: 'activity_status' },
  });
});

test('parses single scalar JSON values', () => {
  assert.equal(parseStrictJson('42', 'manifest'), 42);
  assert.equal(parseStrictJson('-2.5e-3', 'lockfile'), -0.0025);
  assert.equal(parseStrictJson('"hello"', 'rpc'), 'hello');
  assert.equal(parseStrictJson('true', 'manifest'), true);
  assert.equal(parseStrictJson('null', 'lockfile'), null);
});

test('decodes escaped keys so "\\u0061" is the key "a"', () => {
  const value = parseStrictJson('{"\\u0061":1}', 'manifest');

  assert.deepEqual(value, { a: 1 });
  assert.deepEqual(Object.keys(value), ['a']);
});

test('treats __proto__, constructor, and prototype as ordinary own data', () => {
  const value = parseStrictJson(
    '{"__proto__":{"polluted":true},"constructor":{"x":1},"prototype":{"y":2}}',
    'manifest',
  );
  const record = /** @type {Record<string, unknown>} */ (value);

  assert.equal(Object.hasOwn(record, '__proto__'), true);
  assert.equal(Object.hasOwn(record, 'constructor'), true);
  assert.equal(Object.hasOwn(record, 'prototype'), true);
  assert.deepEqual(record['__proto__'], { polluted: true });
  assert.deepEqual(record.constructor, { x: 1 });
  assert.deepEqual(record.prototype, { y: 2 });
  assert.equal(Object.getPrototypeOf(record), Object.prototype);

  const fresh = /** @type {Record<string, unknown>} */ ({});
  assert.equal(fresh.polluted, undefined);
  assert.equal(Object.getPrototypeOf(fresh), Object.prototype);
});

test('accepts valid string escapes and surrogate pairs', () => {
  const value = parseStrictJson(
    '{"s":"line\\nbreak\\ttab \\"quote\\/slash\\b\\f\\r","emoji":"\\uD83D\\uDE00","letter":"\\u0041"}',
    'manifest',
  );

  assert.deepEqual(value, {
    s: 'line\nbreak\ttab "quote/slash\b\f\r',
    emoji: '\uD83D\uDE00',
    letter: 'A',
  });
});

test('accepts valid JSON numbers', () => {
  const value = parseStrictJson('[0,-0,42,-17,3.14,-2.5e-3,1e+10,9007199254740991]', 'lockfile');

  assert.deepEqual(value, [0, -0, 42, -17, 3.14, -0.0025, 1e10, 9007199254740991]);
});

test('rejects a duplicate top-level key', () => {
  assertInvalidJson(() => parseStrictJson('{"a":1,"a":2}', 'manifest'), 'manifest');
});

test('rejects a duplicate nested key', () => {
  assertInvalidJson(() => parseStrictJson('{"outer":{"b":1,"b":2}}', 'lockfile'), 'lockfile');
});

test('rejects a duplicate key hidden behind an escape', () => {
  assertInvalidJson(() => parseStrictJson('{"a":1,"\\u0061":2}', 'manifest'), 'manifest');
});

test('rejects trailing data after the single JSON value', () => {
  assertInvalidJson(() => parseStrictJson('{"a":1} {"b":2}', 'manifest'), 'manifest');
  assertInvalidJson(() => parseStrictJson('[1,2] extra', 'lockfile'), 'lockfile');
  assertInvalidJson(() => parseStrictJson('42 43', 'manifest'), 'manifest');
});

test('rejects a byte order mark prefix', () => {
  assertInvalidJson(() => parseStrictJson('\uFEFF{"a":1}', 'manifest'), 'manifest');
});

test('rejects empty and whitespace-only text', () => {
  assertInvalidJson(() => parseStrictJson('', 'lockfile'), 'lockfile');
  assertInvalidJson(() => parseStrictJson('   \n\t ', 'manifest'), 'manifest');
});

test('rejects non-string text', () => {
  assertInvalidJson(() => parseStrictJson(asText(42), 'manifest'), 'manifest');
  assertInvalidJson(() => parseStrictJson(asText(null), 'lockfile'), 'lockfile');
  assertInvalidJson(() => parseStrictJson(asText(undefined), 'manifest'), 'manifest');
});

test('rejects raw control characters inside strings', () => {
  assertInvalidJson(() => parseStrictJson('{"a":"b\tc"}', 'manifest'), 'manifest');
  assertInvalidJson(() => parseStrictJson('{"a":"b\nc"}', 'lockfile'), 'lockfile');
  assertInvalidJson(() => parseStrictJson('{"a":"b\rc"}', 'manifest'), 'manifest');
});

test('rejects invalid escape sequences', () => {
  assertInvalidJson(() => parseStrictJson('{"a":"\\x41"}', 'manifest'), 'manifest');
  assertInvalidJson(() => parseStrictJson('{"a":"\\u12"}', 'lockfile'), 'lockfile');
  assertInvalidJson(() => parseStrictJson('{"a":"\\uZZZZ"}', 'manifest'), 'manifest');
  assertInvalidJson(() => parseStrictJson('{"a":"unterminated\\', 'lockfile'), 'lockfile');
});

test('rejects unpaired surrogate escapes', () => {
  assertInvalidJson(() => parseStrictJson('{"a":"\\uD800"}', 'manifest'), 'manifest');
  assertInvalidJson(() => parseStrictJson('{"a":"\\uD800\\u0041"}', 'manifest'), 'manifest');
  assertInvalidJson(() => parseStrictJson('{"a":"\\uDC00"}', 'lockfile'), 'lockfile');
  assertInvalidJson(() => parseStrictJson('{"a":"\\uD83D\\uD83D"}', 'lockfile'), 'lockfile');
});

test('rejects raw unpaired surrogate code units in strings', () => {
  assertInvalidJson(() => parseStrictJson('{"a":"\uD800"}', 'manifest'), 'manifest');
  assertInvalidJson(() => parseStrictJson('{"a":"\uDC00"}', 'lockfile'), 'lockfile');
  assert.equal(
    /** @type {{ a: string }} */ (parseStrictJson('{"a":"\uD83D\uDE00"}', 'manifest')).a,
    '\uD83D\uDE00',
  );
});

test('rejects malformed numbers', () => {
  const malformed = ['01', '+1', '.5', '1.', '0x1', '-', '1e', '1e+', 'Infinity', 'NaN'];
  for (const text of malformed) {
    assertInvalidJson(() => parseStrictJson(text, 'lockfile'), 'lockfile');
  }
  assertInvalidJson(() => parseStrictJson('[01]', 'manifest'), 'manifest');
  assertInvalidJson(() => parseStrictJson('{"n":+1}', 'manifest'), 'manifest');
});

test('rejects JSON numbers that overflow to non-finite values', () => {
  assertInvalidJson(() => parseStrictJson('1e999', 'manifest'), 'manifest');
  assertInvalidJson(() => parseStrictJson('[1,-1e999]', 'lockfile'), 'lockfile');
});

test('rejects invalid JSON', () => {
  assertInvalidJson(() => parseStrictJson('{', 'manifest'), 'manifest');
  assertInvalidJson(() => parseStrictJson('{"a":}', 'lockfile'), 'lockfile');
  assertInvalidJson(() => parseStrictJson('[1,]', 'manifest'), 'manifest');
  assertInvalidJson(() => parseStrictJson('{"a":1,}', 'lockfile'), 'lockfile');
  assertInvalidJson(() => parseStrictJson('nul', 'manifest'), 'manifest');
  assertInvalidJson(() => parseStrictJson('// comment', 'manifest'), 'manifest');
  assertInvalidJson(() => parseStrictJson('/* comment */ {}', 'lockfile'), 'lockfile');
  assertInvalidJson(() => parseStrictJson('{"a" 1}', 'manifest'), 'manifest');
  assertInvalidJson(() => parseStrictJson('["a",]', 'lockfile'), 'lockfile');
  assertInvalidJson(() => parseStrictJson('{"a":"unterminated', 'manifest'), 'manifest');
  assertInvalidJson(() => parseStrictJson("{'a':1}", 'lockfile'), 'lockfile');
});

test('fails closed on pathologically deep nesting instead of overflowing the stack', () => {
  const deep = `${'['.repeat(500)}${']'.repeat(500)}`;
  assertInvalidJson(() => parseStrictJson(deep, 'manifest'), 'manifest');
});
