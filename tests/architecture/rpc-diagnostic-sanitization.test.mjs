import assert from 'node:assert/strict';
import test from 'node:test';

import { sanitizeDiagnosticMessage } from '../../src/membrane/rpc/sanitize-diagnostic.mjs';
import { SchemaError } from '../../src/membrane/schema-error.mjs';

/**
 * @param {() => unknown} fn
 */
function assertSchemaFail(fn) {
  assert.throws(fn, (error) => {
    assert.ok(error instanceof SchemaError, `expected a SchemaError, got ${String(error)}`);
    assert.equal(error.code, 'E_SCHEMA_INVALID');
    assert.equal(error.stage, 'rpc');
    assert.ok(error.expected.length > 0);
    assert.ok(error.actual.length > 0);
    return true;
  });
}

test('accepts short single-line diagnostic messages', () => {
  assert.equal(
    sanitizeDiagnosticMessage('capability denied: net.egress'),
    'capability denied: net.egress',
  );
  assert.equal(
    sanitizeDiagnosticMessage('tool.register namespace must be lowercase'),
    'tool.register namespace must be lowercase',
  );
});

test('rejects empty and non-string diagnostic messages', () => {
  assertSchemaFail(() => sanitizeDiagnosticMessage(''));
  assertSchemaFail(() => sanitizeDiagnosticMessage(undefined));
  assertSchemaFail(() => sanitizeDiagnosticMessage(42));
  assertSchemaFail(() => sanitizeDiagnosticMessage(null));
});

test('rejects oversized diagnostic messages', () => {
  assertSchemaFail(() => sanitizeDiagnosticMessage('x'.repeat(257)));
});

test('rejects line-break injection in diagnostic messages', () => {
  assertSchemaFail(() => sanitizeDiagnosticMessage('line\nbreak'));
  assertSchemaFail(() => sanitizeDiagnosticMessage('line\rbreak'));
});

test('rejects control, bidi, and default-ignorable characters', () => {
  for (const message of [
    'tab\tcharacter',
    'null\u0000byte',
    'del\u007fcharacter',
    'c1\u0085control',
    'bidi\u202eoverride',
    'isolate\u2066text',
    'zero\u200bwidth',
    'soft\u00adhyphen',
    'line\u2028separator',
  ]) {
    assertSchemaFail(() => sanitizeDiagnosticMessage(message));
  }
});

test('rejects POSIX absolute paths', () => {
  for (const message of [
    '/home/user/secret.txt',
    'failed at /etc/passwd',
    'failed at "/tmp/session.json"',
    'failed at (/var/run/trace.jsonl)',
    'failed at //server/share/trace.jsonl',
    'failed at path=/etc/passwd',
  ]) {
    assertSchemaFail(() => sanitizeDiagnosticMessage(message));
  }
});

test('rejects Windows absolute paths and UNC paths', () => {
  for (const message of [
    'C:\\Users\\PC\\secret.txt',
    ';C:\\Users\\PC\\secret.txt',
    ';C:/Users/PC/secret.txt',
    ';/etc/passwd',
    'failed at C:/Users/PC/secret.txt',
    '\\\\server\\share\\trace.jsonl',
    'failed at "\\\\server\\share\\trace.jsonl"',
  ]) {
    assertSchemaFail(() => sanitizeDiagnosticMessage(message));
  }
});

test('rejects file: URLs naming host paths', () => {
  for (const message of [
    'failed at file:///etc/passwd',
    'failed at file:///C:/Users/PC/secret.txt',
    'failed at FILE:///etc/passwd',
    'failed at file:///c%3a/Users/PC/secret.txt',
    'failed at file://server/share/trace.jsonl',
    'failed at file:/etc/passwd',
    'failed at path=%2Fetc%2Fpasswd',
    'failed at note=file%3a%2f%2fetc%2fpasswd',
  ]) {
    assertSchemaFail(() => sanitizeDiagnosticMessage(message));
  }
});

test('accepts non-file URL schemes', () => {
  assert.equal(
    sanitizeDiagnosticMessage('see https://example.com/docs/capability'),
    'see https://example.com/docs/capability',
  );
});
