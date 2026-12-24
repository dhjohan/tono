import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { TextEncoder } from 'node:util';
import test from 'node:test';

import { auditGuestBundle } from '../../src/membrane/audit/static-audit.mjs';
import { SchemaError } from '../../src/membrane/schema-error.mjs';

const AUDIT_DIR = new URL('../../fixtures/membrane/audit/', import.meta.url);
const VALID_DIGEST = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';

/**
 * @param {string} relativePath
 * @returns {Uint8Array}
 */
function fixtureBytes(relativePath) {
  return new Uint8Array(readFileSync(new URL(relativePath, AUDIT_DIR)));
}

/**
 * @param {Uint8Array} bytes
 * @returns {string}
 */
function digestOf(bytes) {
  return createHash('sha256').update(bytes).digest('hex');
}

/**
 * @param {{ entrySha256?: string, tier?: number }} [overrides]
 * @returns {Record<string, unknown>}
 */
function manifest(overrides = {}) {
  return {
    schema: 'membrane.v1',
    pluginId: 'demo',
    version: '0.1.0',
    tier: 0,
    entry: 'dist/bundle.mjs',
    entrySha256: VALID_DIGEST,
    hostContracts: { piExtensionApi: '^1.1.0' },
    capabilities: {},
    ...overrides,
  };
}

/**
 * Assert an audit failure with the exact code and stage.
 *
 * @param {() => unknown} fn
 * @param {string} code
 */
function assertAuditFail(fn, code) {
  assert.throws(fn, (error) => {
    assert.ok(error instanceof SchemaError, `expected a SchemaError, got ${String(error)}`);
    assert.equal(error.code, code);
    assert.equal(error.stage, 'static-audit');
    assert.ok(error.expected.length > 0, 'diagnostic expected must be non-empty');
    assert.ok(error.actual.length > 0, 'diagnostic actual must be non-empty');
    return true;
  });
}

test('MI-STATIC-007: an unlisted native addon artifact is tier-gated, not block-severity', () => {
  const bytes = fixtureBytes('native-addon.mjs');

  for (const declaredTier of [0, 1]) {
    try {
      auditGuestBundle({
        manifest: manifest({ entrySha256: digestOf(bytes), tier: declaredTier }),
        entryBytes: bytes,
      });
      assert.fail(`expected a Tier ${declaredTier} declaration to fail closed`);
    } catch (error) {
      const failure = /** @type {SchemaError} */ (error);
      assert.equal(failure.code, 'E_TIER_MISMATCH');
      assert.equal(failure.stage, 'static-audit');
      assert.match(
        String(failure.actual),
        new RegExp(`declared tier ${declaredTier}, required tier 2`),
      );
    }
  }

  const tier2 = auditGuestBundle({
    manifest: manifest({ entrySha256: digestOf(bytes), tier: 2 }),
    entryBytes: bytes,
  });
  assert.equal(tier2.status, 'pass');
  assert.deepEqual([...tier2.findingIds], ['SA-NATIVE-ADDON']);
  assert.equal(tier2.tier.requiredTier, 2);
  assert.equal(tier2.tier.matches, true);
});

test('MI-STATIC-004: a bundle without forbidden signals passes with zero findings', () => {
  const bytes = fixtureBytes('benign-tier0/dist/bundle.mjs');
  const result = auditGuestBundle({
    manifest: manifest({ entrySha256: digestOf(bytes) }),
    entryBytes: bytes,
  });

  assert.equal(result.status, 'pass');
  assert.deepEqual([...result.findingIds], []);
  assert.deepEqual([...result.findings], []);
  assert.equal(result.tier.requiredTier, 0);
  assert.equal(result.tier.matches, true);
  assert.equal(result.entrySha256, digestOf(bytes));
  assert.equal(Object.isFrozen(result), true);
});

test('MI-STATIC-001: tampered entry bytes fail before scanning with E_INTEGRITY_MISMATCH', () => {
  const bytes = fixtureBytes('benign-tier0/dist/bundle.mjs');
  const tampered = new Uint8Array(bytes.length + 1);
  tampered.set(bytes);
  tampered[bytes.length] = 0x0a;

  assertAuditFail(
    () =>
      auditGuestBundle({
        manifest: manifest({ entrySha256: digestOf(bytes) }),
        entryBytes: tampered,
      }),
    'E_INTEGRITY_MISMATCH',
  );
});

test('MI-STATIC-002: a Node builtin import is blocked with SA-IMPORT-BUILTIN', () => {
  const bytes = fixtureBytes('forbidden-import.mjs');

  assertAuditFail(
    () =>
      auditGuestBundle({ manifest: manifest({ entrySha256: digestOf(bytes) }), entryBytes: bytes }),
    'E_AUDIT_BLOCKED',
  );
  try {
    auditGuestBundle({ manifest: manifest({ entrySha256: digestOf(bytes) }), entryBytes: bytes });
  } catch (error) {
    assert.match(String(/** @type {SchemaError} */ (error).actual), /SA-IMPORT-BUILTIN/);
  }
});

test('MI-STATIC-003: dynamic code construction is blocked with SA-DYNAMIC-EVAL', () => {
  const bytes = fixtureBytes('dynamic-eval.mjs');

  try {
    auditGuestBundle({ manifest: manifest({ entrySha256: digestOf(bytes) }), entryBytes: bytes });
    assert.fail('expected the audit to fail closed');
  } catch (error) {
    const failure = /** @type {SchemaError} */ (error);
    assert.equal(failure.code, 'E_AUDIT_BLOCKED');
    assert.match(String(failure.actual), /SA-DYNAMIC-EVAL/);
  }
});

test('a non-literal dynamic import is blocked with SA-DYNAMIC-IMPORT', () => {
  const bytes = fixtureBytes('dynamic-import.mjs');

  try {
    auditGuestBundle({ manifest: manifest({ entrySha256: digestOf(bytes) }), entryBytes: bytes });
    assert.fail('expected the audit to fail closed');
  } catch (error) {
    const failure = /** @type {SchemaError} */ (error);
    assert.equal(failure.code, 'E_AUDIT_BLOCKED');
    assert.match(String(failure.actual), /SA-DYNAMIC-IMPORT/);
  }
});

test('process global access is blocked with SA-PROCESS-GLOBAL', () => {
  const bytes = fixtureBytes('process-global.mjs');

  try {
    auditGuestBundle({ manifest: manifest({ entrySha256: digestOf(bytes) }), entryBytes: bytes });
    assert.fail('expected the audit to fail closed');
  } catch (error) {
    const failure = /** @type {SchemaError} */ (error);
    assert.equal(failure.code, 'E_AUDIT_BLOCKED');
    assert.match(String(failure.actual), /SA-PROCESS-GLOBAL/);
  }
});

test('direct network usage is blocked with SA-NETWORK-DIRECT', () => {
  const bytes = fixtureBytes('network-direct.mjs');

  try {
    auditGuestBundle({ manifest: manifest({ entrySha256: digestOf(bytes) }), entryBytes: bytes });
    assert.fail('expected the audit to fail closed');
  } catch (error) {
    const failure = /** @type {SchemaError} */ (error);
    assert.equal(failure.code, 'E_AUDIT_BLOCKED');
    assert.match(String(failure.actual), /SA-NETWORK-DIRECT/);
  }
});

test('minification does not hide a signal', () => {
  const bytes = fixtureBytes('minified.mjs');

  assertAuditFail(
    () =>
      auditGuestBundle({ manifest: manifest({ entrySha256: digestOf(bytes) }), entryBytes: bytes }),
    'E_AUDIT_BLOCKED',
  );
});

test('overlong and surrogate UTF-8 sequences fail closed with SA-LEX-FAILED', () => {
  for (const invalid of [
    new Uint8Array([...new TextEncoder().encode('export const x = 1'), 0xe0, 0x80, 0xbb, 0x0a]),
    new Uint8Array([...new TextEncoder().encode('export const x = 1'), 0xed, 0xa0, 0x80, 0x0a]),
  ]) {
    try {
      auditGuestBundle({
        manifest: manifest({ entrySha256: digestOf(invalid) }),
        entryBytes: invalid,
      });
      assert.fail('expected invalid UTF-8 to fail closed');
    } catch (error) {
      const failure = /** @type {SchemaError} */ (error);
      assert.equal(failure.code, 'E_AUDIT_BLOCKED');
      assert.match(String(failure.actual), /SA-LEX-FAILED/);
    }
  }
});

test('MI-STATIC-005: lexically ambiguous source fails closed with SA-LEX-FAILED', () => {
  const bytes = fixtureBytes('unlexable-bundle.txt');

  try {
    auditGuestBundle({ manifest: manifest({ entrySha256: digestOf(bytes) }), entryBytes: bytes });
    assert.fail('expected the audit to fail closed');
  } catch (error) {
    const failure = /** @type {SchemaError} */ (error);
    assert.equal(failure.code, 'E_AUDIT_BLOCKED');
    assert.match(String(failure.actual), /SA-LEX-FAILED/);
  }
});

test('MI-STATIC-006: tokens inside strings, comments, and template text raise no finding', () => {
  const bytes = fixtureBytes('confusion-strings.mjs');
  const result = auditGuestBundle({
    manifest: manifest({ entrySha256: digestOf(bytes) }),
    entryBytes: bytes,
  });

  assert.equal(result.status, 'pass');
  assert.deepEqual([...result.findingIds], []);
});
