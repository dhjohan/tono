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
    'failed at C:/Users/PC/secret.txt',
    '\\\\server\\share\\trace.jsonl',
    'failed at "\\\\server\\share\\trace.jsonl"',
  ]) {
    assertSchemaFail(() => sanitizeDiagnosticMessage(message));
  }
});
