import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';

import { auditGuestBundle } from '../../src/membrane/audit/static-audit.mjs';
import { SchemaError } from '../../src/membrane/schema-error.mjs';

const AUDIT_DIR = new URL('../../fixtures/membrane/audit/', import.meta.url);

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
 * @param {number} tier
 * @param {Uint8Array} bytes
 * @returns {Record<string, unknown>}
 */
function manifestWith(tier, bytes) {
  return {
    schema: 'membrane.v1',
    pluginId: 'demo',
    version: '0.1.0',
    tier,
    entry: 'dist/bundle.mjs',
    entrySha256: digestOf(bytes),
    hostContracts: { piExtensionApi: '^1.1.0' },
    capabilities: {},
  };
}

/**
 * @param {() => unknown} fn
 * @param {string} code
 */
function assertSchemaFail(fn, code) {
  assert.throws(fn, (error) => {
    assert.ok(error instanceof SchemaError, `expected a SchemaError, got ${String(error)}`);
    assert.equal(error.code, code);
    assert.equal(error.stage, 'static-audit');
    assert.ok(error.expected.length > 0);
    assert.ok(error.actual.length > 0);
    return true;
  });
}

test('MI-CLASSIFY-002: a native fixture declared as Tier 2 audits cleanly with the finding recorded', () => {
  const bytes = fixtureBytes('native-addon.mjs');
  const result = auditGuestBundle({ manifest: manifestWith(2, bytes), entryBytes: bytes });

  assert.equal(result.status, 'pass');
  assert.deepEqual([...result.findingIds], ['SA-NATIVE-ADDON']);
  assert.equal(result.tier.declaredTier, 2);
  assert.equal(result.tier.requiredTier, 2);
  assert.equal(result.tier.matches, true);
  assert.equal(Object.isFrozen(result), true);
});

test('MI-CLASSIFY-001: a native fixture declared as Tier 0 fails with E_TIER_MISMATCH', () => {
  const bytes = fixtureBytes('native-addon.mjs');

  try {
    auditGuestBundle({ manifest: manifestWith(0, bytes), entryBytes: bytes });
    assert.fail('expected the audit to fail closed');
  } catch (error) {
    const failure = /** @type {SchemaError} */ (error);
    assert.equal(failure.code, 'E_TIER_MISMATCH');
    assert.equal(failure.stage, 'static-audit');
    assert.match(String(failure.actual), /declared tier 0, required tier 2/);
  }
});

test('a native fixture declared as Tier 1 fails with E_TIER_MISMATCH', () => {
  const bytes = fixtureBytes('native-addon.mjs');

  try {
    auditGuestBundle({ manifest: manifestWith(1, bytes), entryBytes: bytes });
    assert.fail('expected the audit to fail closed');
  } catch (error) {
    const failure = /** @type {SchemaError} */ (error);
    assert.equal(failure.code, 'E_TIER_MISMATCH');
    assert.match(String(failure.actual), /declared tier 1, required tier 2/);
  }
});

test('block findings close the audit before any tier decision', () => {
  const bytes = fixtureBytes('forbidden-import.mjs');

  assertSchemaFail(
    () => auditGuestBundle({ manifest: manifestWith(2, bytes), entryBytes: bytes }),
    'E_AUDIT_BLOCKED',
  );
});

test('a manifest missing audit inputs fails closed with E_AUDIT_BLOCKED', () => {
  const bytes = fixtureBytes('forbidden-import.mjs');

  assertSchemaFail(
    () =>
      auditGuestBundle({
        manifest: {
          schema: 'membrane.v1',
          pluginId: 'demo',
          version: '0.1.0',
          tier: 0,
          entry: 'dist/bundle.mjs',
          // entrySha256 withheld on purpose
          entrySha256: undefined,
          hostContracts: { piExtensionApi: '^1.1.0' },
          capabilities: {},
        },
        entryBytes: bytes,
      }),
    'E_AUDIT_BLOCKED',
  );
});
