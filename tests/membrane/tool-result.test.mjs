import assert from 'node:assert/strict';
import test from 'node:test';

import { SchemaError } from '../../src/membrane/schema-error.mjs';
import {
  MAX_TOOL_RESULT_BYTES,
  sanitizeToolResult,
  scrubText,
} from '../../src/membrane/host/tool-result.mjs';

test('strips 7-bit CSI, OSC, and DCS sequences', () => {
  assert.equal(scrubText('a\u001B[31mb'), 'ab');
  assert.equal(scrubText('a\u001B[0mb'), 'ab');
  assert.equal(scrubText('a\u001B]8;;https://example.com\u0007b'), 'ab');
  assert.equal(scrubText('a\u001BPpayload\u001B\\b'), 'ab');
});

test('strips 8-bit C1 CSI, OSC, DCS, SOS, PM, and APC sequences end to end', () => {
  assert.equal(scrubText('x\u009B31my'), 'xy');
  assert.equal(scrubText('x\u009D52;c;a2V5\u009Cy'), 'xy');
  assert.equal(scrubText('x\u009Dtitle\u0007y'), 'xy');
  assert.equal(scrubText('x\u0090dcs payload\u009Cy'), 'xy');
  assert.equal(scrubText('x\u0098sos payload\u009Cy'), 'xy');
  assert.equal(scrubText('x\u009Epm payload\u009Cy'), 'xy');
  assert.equal(scrubText('x\u009Fapc payload\u009Cy'), 'xy');
});

test('strips bidi and default-ignorable characters including tags and U+2028/U+2029', () => {
  for (const input of [
    'a\u202Eb', // right-to-left override
    'a\u061Cb', // ARABIC LETTER MARK
    'a\u200Bb', // zero-width space
    'a\u2028b', // line separator
    'a\u2029b', // paragraph separator
    'a\uFEFFb', // zero-width no-break space
    'a\u034Fb', // combining grapheme joiner
    'a\u00ADb', // soft hyphen
    'a\u180Eb', // Mongolian vowel separator
    'a\u2060b', // word joiner
    'a\u{1D173}b', // musical symbol (default-ignorable supplementary plane)
    'a\u{E0001}b', // language tag (default-ignorable)
  ]) {
    assert.equal(scrubText(input), 'ab', JSON.stringify(input));
  }
});

test('parsed-back output contains no control, escape, or bidi bytes', () => {
  const dirty = {
    text: 'evil \u001B[31mred\u009B32mgreen',
    'key\u001B[0m': 'value',
    nested: ['list\u009D52;c;a2V5\u009C', { key: '\u202Eoverride' }],
  };
  const serialized = sanitizeToolResult(dirty);
  const parsed = JSON.parse(serialized);
  const flat = JSON.stringify(parsed);
  const hasForbidden = [...flat].some((character) => {
    const codePoint = character.codePointAt(0) ?? 0;
    return (
      codePoint < 0x20 ||
      (codePoint >= 0x7f && codePoint <= 0x9f) ||
      (codePoint >= 0x202a && codePoint <= 0x202e) ||
      (codePoint >= 0x2066 && codePoint <= 0x2069)
    );
  });
  assert.equal(hasForbidden, false, 'no control, C1, or bidi code point may survive');
  assert.equal(parsed.text, 'evil redgreen');
  assert.equal(parsed['key'], 'value');
});

test('over-limit results are truncated with a marker', () => {
  const big = { blob: 'x'.repeat(MAX_TOOL_RESULT_BYTES + 100) };
  const result = sanitizeToolResult(big);
  assert.ok(result.endsWith('[truncated: byte limit]'));
});

test('a __proto__ key survives as an own property and never pollutes the prototype', () => {
  const input = JSON.parse('{"__proto__": {"polluted": true}, "ok": "yes"}');
  const serialized = sanitizeToolResult(input);

  assert.equal(
    Object.prototype.hasOwnProperty.call(Object.prototype, 'polluted'),
    false,
    'Object.prototype must not be polluted',
  );
  assert.equal(serialized.includes('"__proto__"'), true, 'the key must not be silently dropped');
  const reparsed = JSON.parse(serialized);
  assert.equal(Object.prototype.hasOwnProperty.call(reparsed, '__proto__'), true);
  assert.equal(reparsed.ok, 'yes');
});

test('object keys that collide after scrubbing are rejected, not overwritten', () => {
  // Two distinct keys that scrub to one name must fail closed instead of letting
  // the later value silently replace the earlier one.
  for (const input of [
    { visible: 'first', 'vis\u200bible': 'second' },
    JSON.parse('{"a": 1, "a\\u0000": 2}'),
    { nested: { x: 1, 'x\u202E': 2 } },
  ]) {
    assert.throws(
      () => sanitizeToolResult(input),
      (error) => {
        assert.ok(error instanceof SchemaError, `expected a SchemaError, got ${String(error)}`);
        assert.equal(error.code, 'E_SCHEMA_INVALID');
        assert.equal(error.stage, 'policy');
        return true;
      },
      JSON.stringify(input),
    );
  }
});
