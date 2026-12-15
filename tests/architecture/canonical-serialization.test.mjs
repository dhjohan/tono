import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test from 'node:test';

import {
  assertJsonSafe,
  canonicalJsonStringify,
  cloneJsonValue,
  computeDigest,
  deepFreeze,
} from '../../src/membrane/manifest/canonical-json.mjs';
import { SchemaError } from '../../src/membrane/schema-error.mjs';

/**
 * Assert that `fn` fails closed with a structured `SchemaError` carrying the code
 * `E_SCHEMA_INVALID`, a non-empty stage, and non-empty expected/actual messages.
 * A bare "throws" assertion is not sufficient evidence (INV-TEST-001).
 *
 * @param {() => unknown} fn
 * @param {string} [stage] when given, the failure must carry exactly this stage
 */
function assertSchemaInvalid(fn, stage) {
  assert.throws(fn, (error) => {
    assert.ok(error instanceof SchemaError, `expected a SchemaError, got ${String(error)}`);
    assert.equal(error.code, 'E_SCHEMA_INVALID');
    assert.equal(typeof error.stage, 'string');
    assert.ok(error.stage.length > 0, 'stage must be non-empty');
    if (stage !== undefined) {
      assert.equal(error.stage, stage);
    }
    assert.equal(typeof error.expected, 'string');
    assert.ok(error.expected.length > 0, 'expected must be non-empty');
    assert.equal(typeof error.actual, 'string');
    assert.ok(error.actual.length > 0, 'actual must be non-empty');
    return true;
  });
}

/**
 * Build an object nested `wrappers` levels deep (plus one innermost empty object).
 *
 * @param {number} wrappers
 * @returns {Record<string, unknown>}
 */
function nest(wrappers) {
  /** @type {Record<string, unknown>} */
  let value = {};
  for (let index = 0; index < wrappers; index += 1) {
    value = { child: value };
  }
  return value;
}

/**
 * Create an own enumerable data property named `__proto__` without touching the prototype.
 *
 * @param {unknown} value
 * @returns {Record<string, unknown>}
 */
function withOwnProtoKey(value) {
  const object = {};
  Object.defineProperty(object, '__proto__', {
    value,
    enumerable: true,
    writable: true,
    configurable: true,
  });
  return object;
}

test('serializes object keys in ascending UTF-16 code unit order', () => {
  assert.equal(canonicalJsonStringify({ b: 1, a: 2 }, 'manifest'), '{"a":2,"b":1}');
  assert.equal(
    canonicalJsonStringify({ z: 1, A: 2, '~': 3, 0: 4, '': 5 }, 'manifest'),
    '{"":5,"0":4,"A":2,"z":1,"~":3}',
  );
  assert.equal(canonicalJsonStringify({}, 'manifest'), '{}');
});

test('orders integer-index-like keys as strings, not numerically', () => {
  assert.equal(
    canonicalJsonStringify({ 2: 'two', 10: 'ten', a: 'a' }, 'manifest'),
    '{"10":"ten","2":"two","a":"a"}',
  );
  assert.equal(
    canonicalJsonStringify({ 1: 'one', '01': 'zero-one', '1e3': 'k' }, 'manifest'),
    '{"01":"zero-one","1":"one","1e3":"k"}',
  );
});

test('sorts keys at every nesting depth', () => {
  assert.equal(
    canonicalJsonStringify({ a: { c: 3, d: 4 }, b: 1 }, 'manifest'),
    '{"a":{"c":3,"d":4},"b":1}',
  );
  assert.equal(
    canonicalJsonStringify({ b: 1, a: { d: 4, c: 3 } }, 'manifest'),
    '{"a":{"c":3,"d":4},"b":1}',
  );
  assert.equal(
    canonicalJsonStringify({ z: { y: { b: 1, a: 2 } }, a: [{ d: 4, c: 3 }] }, 'manifest'),
    '{"a":[{"c":3,"d":4}],"z":{"y":{"a":2,"b":1}}}',
  );
});

test('is deterministic across key insertion order', () => {
  const first = { b: 1, a: { d: 4, c: 3 } };
  const second = { a: { c: 3, d: 4 }, b: 1 };

  assert.equal(
    canonicalJsonStringify(first, 'manifest'),
    canonicalJsonStringify(second, 'manifest'),
  );
  assert.equal(canonicalJsonStringify(first, 'lockfile'), canonicalJsonStringify(second, 'rpc'));
});

test('preserves array element order, including empty arrays', () => {
  assert.equal(canonicalJsonStringify([3, 1, 2], 'manifest'), '[3,1,2]');
  assert.equal(canonicalJsonStringify([], 'manifest'), '[]');
  assert.equal(
    canonicalJsonStringify({ list: [2, [1, []], 'x'] }, 'manifest'),
    '{"list":[2,[1,[]],"x"]}',
  );
  assert.equal(canonicalJsonStringify([{ b: 1, a: 2 }], 'manifest'), '[{"a":2,"b":1}]');
});

test('serializes scalar root values deterministically', () => {
  assert.equal(canonicalJsonStringify(42, 'manifest'), '42');
  assert.equal(canonicalJsonStringify(-2.5, 'manifest'), '-2.5');
  assert.equal(canonicalJsonStringify(-0, 'manifest'), '0');
  assert.equal(canonicalJsonStringify(1e21, 'manifest'), '1e+21');
  assert.equal(canonicalJsonStringify(0.1, 'manifest'), '0.1');
  assert.equal(canonicalJsonStringify('hello', 'manifest'), '"hello"');
  assert.equal(canonicalJsonStringify('a"b\\c\nd', 'manifest'), '"a\\"b\\\\c\\nd"');
  assert.equal(canonicalJsonStringify(true, 'manifest'), 'true');
  assert.equal(canonicalJsonStringify(false, 'lockfile'), 'false');
  assert.equal(canonicalJsonStringify(null, 'rpc'), 'null');
});

test('accepts frozen, sealed, and non-writable enumerable data properties', () => {
  const frozen = deepFreeze({ b: 1, a: { d: 4, c: [1, 2] } });

  assert.equal(canonicalJsonStringify(frozen, 'manifest'), '{"a":{"c":[1,2],"d":4},"b":1}');

  const sealed = {};
  Object.defineProperty(sealed, 'k', {
    value: 'v',
    enumerable: true,
    writable: false,
    configurable: false,
  });

  assert.equal(canonicalJsonStringify(sealed, 'manifest'), '{"k":"v"}');
  assert.doesNotThrow(() => assertJsonSafe(frozen, 'rpc'));
});

test('assertJsonSafe accepts JSON-safe data', () => {
  assert.doesNotThrow(() =>
    assertJsonSafe({ b: 1, a: [1, 'x', null, true, { c: 2 }] }, 'manifest'),
  );
  assert.doesNotThrow(() => assertJsonSafe([[[[]]]], 'lockfile'));
  assert.doesNotThrow(() => assertJsonSafe(42, 'manifest'));
  assert.doesNotThrow(() => assertJsonSafe('s', 'rpc'));
  assert.doesNotThrow(() => assertJsonSafe(true, 'manifest'));
  assert.doesNotThrow(() => assertJsonSafe(null, 'manifest'));
  assert.doesNotThrow(() => assertJsonSafe([], 'manifest'));
  assert.doesNotThrow(() => assertJsonSafe({}, 'manifest'));
});

test('rejects unpaired surrogates in strings and keys while accepting paired data', () => {
  assertSchemaInvalid(() => assertJsonSafe('\uD800', 'manifest'), 'manifest');
  assertSchemaInvalid(() => canonicalJsonStringify({ '\uDC00': 1 }, 'rpc'), 'rpc');
  assert.equal(canonicalJsonStringify({ a: '\uD83D\uDE00' }, 'manifest'), '{"a":"😀"}');
});

test('enforces the nesting depth cap of 32 and rejects deeper values', () => {
  const atCap = nest(31);

  assert.doesNotThrow(() => assertJsonSafe(atCap, 'manifest'));
  assert.doesNotThrow(() => canonicalJsonStringify(atCap, 'manifest'));
  assertSchemaInvalid(() => assertJsonSafe(nest(32), 'manifest'));
  assertSchemaInvalid(() => canonicalJsonStringify(nest(32), 'rpc'));
  assertSchemaInvalid(() => cloneJsonValue(nest(40)));
});

test('propagates the ingestion stage into the structured failure', () => {
  /** @type {Array<'manifest' | 'lockfile' | 'rpc'>} */
  const stages = ['manifest', 'lockfile', 'rpc'];

  for (const stage of stages) {
    assertSchemaInvalid(() => canonicalJsonStringify(NaN, stage), stage);
    assertSchemaInvalid(() => assertJsonSafe({ x: () => 1 }, stage), stage);
    assertSchemaInvalid(() => cloneJsonValue(Infinity, stage), stage);
  }
});

test('rejects forbidden prototype keys at any depth', () => {
  const ownProto = withOwnProtoKey({ polluted: true });
  const cases = [
    ownProto,
    { constructor: { x: 1 } },
    { prototype: { y: 2 } },
    { level: { constructor: 1 } },
    { level: [{ prototype: 1 }] },
    { outer: { inner: ownProto } },
  ];

  for (const value of cases) {
    assertSchemaInvalid(() => assertJsonSafe(value, 'manifest'));
    assertSchemaInvalid(() => canonicalJsonStringify(value, 'manifest'));
    assertSchemaInvalid(() => cloneJsonValue(value));
  }
});

test('rejects object keys containing C0 control characters', () => {
  const badKeys = ['a\nb', 'a\tb', 'x\u0000', 'bell\u0007', 'unit\u001fsep', 'cr\rhere'];

  for (const badKey of badKeys) {
    const value = { [badKey]: 1 };
    assertSchemaInvalid(() => assertJsonSafe(value, 'manifest'));
    assertSchemaInvalid(() => canonicalJsonStringify(value, 'lockfile'));
    assertSchemaInvalid(() => cloneJsonValue(value));
  }
  assertSchemaInvalid(() => assertJsonSafe({ ok: { ['\u0001']: 1 } }, 'rpc'));
});

test('rejects functions, symbols, bigint, undefined, and non-finite numbers', () => {
  const cases = [
    () => 1,
    Symbol('s'),
    10n,
    undefined,
    NaN,
    Infinity,
    -Infinity,
    { f: () => 1 },
    [Symbol('s')],
    { n: NaN },
    { nested: [Infinity] },
    { deep: { value: -Infinity } },
  ];

  for (const value of cases) {
    assertSchemaInvalid(() => assertJsonSafe(value, 'manifest'));
    assertSchemaInvalid(() => canonicalJsonStringify(value, 'rpc'));
    assertSchemaInvalid(() => cloneJsonValue(value));
  }
});

test('rejects class instances and built-in host objects', () => {
  class Widget {}
  const nullProto = Object.create(null);
  const cases = [
    new Widget(),
    new Map([['a', 1]]),
    new Set([1]),
    new Date('2026-01-01T00:00:00Z'),
    new Error('boom'),
    nullProto,
    { when: new Date('2026-01-01T00:00:00Z') },
    [new Map()],
  ];

  for (const value of cases) {
    assertSchemaInvalid(() => assertJsonSafe(value, 'manifest'));
    assertSchemaInvalid(() => canonicalJsonStringify(value, 'manifest'));
    assertSchemaInvalid(() => cloneJsonValue(value));
  }
});

test('rejects sparse arrays', () => {
  const sparse = new Array(3);
  sparse[0] = 1;
  sparse[2] = 3;
  const fullySparse = new Array(2);

  assertSchemaInvalid(() => assertJsonSafe(sparse, 'manifest'));
  assertSchemaInvalid(() => assertJsonSafe(fullySparse, 'lockfile'));
  assertSchemaInvalid(() => canonicalJsonStringify(sparse, 'manifest'));
  assertSchemaInvalid(() => cloneJsonValue(fullySparse));
  assertSchemaInvalid(() => assertJsonSafe({ list: sparse }, 'rpc'));
});

test('rejects arrays with extra non-index own properties', () => {
  const withExtra = [1, 2];
  Object.defineProperty(withExtra, 'extra', {
    value: 'x',
    enumerable: true,
    writable: true,
    configurable: true,
  });
  const withSymbolKey = [1];
  Object.defineProperty(withSymbolKey, Symbol('s'), { value: 1, enumerable: true });
  const nonEnumerableIndex = ['a'];
  Object.defineProperty(nonEnumerableIndex, '0', {
    value: 'b',
    enumerable: false,
    writable: true,
    configurable: true,
  });

  for (const value of [withExtra, withSymbolKey, nonEnumerableIndex, { wrapped: withExtra }]) {
    assertSchemaInvalid(() => assertJsonSafe(value, 'manifest'));
    assertSchemaInvalid(() => canonicalJsonStringify(value, 'manifest'));
    assertSchemaInvalid(() => cloneJsonValue(value));
  }
});

test('rejects accessor properties on plain objects', () => {
  const accessor = {};
  Object.defineProperty(accessor, 'value', {
    get() {
      return 1;
    },
    enumerable: true,
    configurable: true,
  });
  const setterOnly = {};
  Object.defineProperty(setterOnly, 'value', {
    set(input) {
      void input;
    },
    enumerable: true,
    configurable: true,
  });
  const literalGetter = {
    get x() {
      return 1;
    },
  };

  for (const value of [accessor, setterOnly, literalGetter, { nested: literalGetter }]) {
    assertSchemaInvalid(() => assertJsonSafe(value, 'manifest'));
    assertSchemaInvalid(() => canonicalJsonStringify(value, 'manifest'));
    assertSchemaInvalid(() => cloneJsonValue(value));
  }
});

test('rejects non-enumerable and symbol-keyed own properties on plain objects', () => {
  const hidden = { visible: 1 };
  Object.defineProperty(hidden, 'hidden', {
    value: 2,
    enumerable: false,
    writable: true,
    configurable: true,
  });
  const symbolKeyed = {};
  Object.defineProperty(symbolKeyed, Symbol('s'), { value: 1, enumerable: true });

  for (const value of [hidden, symbolKeyed, { nested: hidden }]) {
    assertSchemaInvalid(() => assertJsonSafe(value, 'manifest'));
    assertSchemaInvalid(() => canonicalJsonStringify(value, 'manifest'));
    assertSchemaInvalid(() => cloneJsonValue(value));
  }
});

/**
 * @typedef {{ a: { d: string }, list: number[], nested: { items: { c: number }[] }, n: number }} CloneObjectSource
 * @typedef {CloneObjectSource} CloneObjectCopy
 */

test('cloneJsonValue returns a deep independent copy of objects', () => {
  /** @type {CloneObjectSource} */
  const source = { a: { d: 'x' }, list: [1, 2], nested: { items: [{ c: 2 }] }, n: 3 };
  const copy = /** @type {CloneObjectCopy} */ (cloneJsonValue(source));

  assert.deepEqual(copy, source);
  assert.notEqual(copy, source);
  assert.notEqual(copy.a, source.a);
  assert.notEqual(copy.nested, source.nested);
  assert.notEqual(copy.nested.items, source.nested.items);
  assert.notEqual(copy.nested.items[0], source.nested.items[0]);
  assert.equal(Object.getPrototypeOf(copy), Object.prototype);
  assert.equal(Object.getPrototypeOf(copy.a), Object.prototype);

  copy.a.d = 'changed';
  copy.nested.items[0].c = 100;
  copy.list.push(99);

  assert.equal(source.a.d, 'x');
  assert.equal(source.nested.items[0].c, 2);
  assert.equal(source.list.length, 2);
});

test('cloneJsonValue returns a deep independent copy of arrays', () => {
  /** @type {Array<number | number[] | { k: string }>} */
  const source = [1, [2, 3], { k: 'v' }];
  const copy = /** @type {Array<number | number[] | { k: string }>} */ (cloneJsonValue(source));

  assert.deepEqual(cloneJsonValue(source), source);
  assert.notEqual(copy, source);
  assert.notEqual(copy[1], source[1]);
  assert.notEqual(copy[2], source[2]);
  assert.equal(Object.getPrototypeOf(copy), Array.prototype);

  copy[0] = 99;
  const copiedNested = /** @type {number[]} */ (copy[1]);
  copiedNested[0] = 99;
  const copiedRecord = /** @type {{ k: string }} */ (copy[2]);
  copiedRecord.k = 'changed';

  assert.equal(source[0], 1);
  assert.equal(/** @type {number[]} */ (source[1])[0], 2);
  assert.equal(/** @type {{ k: string }} */ (source[2]).k, 'v');
});

/**
 * @typedef {{ b: number }} FrozenNested
 * @typedef {{ a: Array<number | FrozenNested> }} FrozenShape
 * @typedef {FrozenShape} FrozenCopy
 */

test('cloneJsonValue passes scalars through and clones frozen sources', () => {
  assert.equal(cloneJsonValue(42), 42);
  assert.equal(cloneJsonValue('x'), 'x');
  assert.equal(cloneJsonValue(true), true);
  assert.equal(cloneJsonValue(null), null);

  const frozenSource = /** @type {FrozenShape} */ (deepFreeze({ a: [1, { b: 2 }] }));
  const copy = /** @type {FrozenCopy} */ (cloneJsonValue(frozenSource));

  assert.deepEqual(cloneJsonValue(frozenSource), frozenSource);
  assert.equal(Object.isFrozen(copy), false);
  const copiedNested = /** @type {FrozenNested} */ (copy.a[1]);
  copiedNested.b = 99;
  assert.equal(/** @type {FrozenNested} */ (frozenSource.a[1]).b, 2);
});

test('cloneJsonValue fails closed on invalid values', () => {
  assertSchemaInvalid(() => cloneJsonValue(NaN));
  assertSchemaInvalid(() => cloneJsonValue(withOwnProtoKey(1)));
  assertSchemaInvalid(() => cloneJsonValue(new Array(2)));
  assertSchemaInvalid(() =>
    cloneJsonValue({
      get x() {
        return 1;
      },
    }),
  );
});

test('keeps the existing deepFreeze and computeDigest exports working', () => {
  const value = /** @type {{ b: number, a: unknown[] }} */ (deepFreeze({ b: 1, a: [1, { c: 2 }] }));

  assert.equal(Object.isFrozen(value), true);
  assert.equal(Object.isFrozen(value.a), true);
  assert.equal(Object.isFrozen(value.a[1]), true);
  assert.equal(computeDigest('abc'), createHash('sha256').update('abc').digest('hex'));
  const bytes = new Uint8Array([1, 2, 3]);
  assert.equal(computeDigest(bytes), createHash('sha256').update(bytes).digest('hex'));
});
