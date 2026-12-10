import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

import { auditGuestBundle } from '../../src/membrane/audit/static-audit.mjs';

const AUDIT_SOURCE_FILES = [
  '../../src/membrane/audit/js-scan.mjs',
  '../../src/membrane/audit/forbidden-signals.mjs',
  '../../src/membrane/audit/static-audit.mjs',
  '../../src/membrane/audit/tier-classify.mjs',
  '../../src/membrane/audit/mount-preflight.mjs',
];

const SIDE_EFFECT_FIXTURE = new URL(
  '../../fixtures/membrane/audit/side-effect.mjs',
  import.meta.url,
);

/**
 * @param {string} relativePath
 * @returns {string}
 */
function read(relativePath) {
  return readFileSync(fileURLToPath(new URL(relativePath, import.meta.url)), 'utf8');
}

/**
 * Remove comments so documentation cannot satisfy or violate a source guard.
 *
 * @param {string} source
 * @returns {string}
 */
function stripComments(source) {
  return source.replace(/\/\*[\s\S]*?\*\//g, ' ').replace(/^\s*\/\/.*$/gm, ' ');
}

test('audit modules never evaluate, import, or execute audited bytes', () => {
  for (const file of AUDIT_SOURCE_FILES) {
    const source = stripComments(read(file));
    // No dynamic evaluation of any kind: not of audited bytes, not of anything.
    assert.equal(source.includes('eval('), false, `${file} must not call eval`);
    assert.equal(
      source.includes('new Function'),
      false,
      `${file} must not construct functions from text`,
    );
    assert.equal(source.includes('import('), false, `${file} must not use dynamic import`);
    assert.equal(source.includes('require('), false, `${file} must not require`);
    // The audit surface must not open any handle to guest-controlled resources.
    for (const forbidden of ['node:vm', 'worker_threads', 'spawn', 'execFile']) {
      assert.equal(source.includes(forbidden), false, `${file} must not reference ${forbidden}`);
    }
  }
});

test('scanning a fixture whose module scope throws does not execute it', () => {
  const bytes = new Uint8Array(readFileSync(SIDE_EFFECT_FIXTURE));
  // The fixture throws at module scope. A pass here proves the audit only reads
  // the bytes; any execution path would throw and fail this test.
  const result = auditGuestBundle({
    manifest: {
      schema: 'membrane.v1',
      pluginId: 'demo',
      version: '0.1.0',
      tier: 0,
      entry: 'dist/bundle.mjs',
      entrySha256: createHash('sha256').update(bytes).digest('hex'),
      hostContracts: { piExtensionApi: '^1.1.0' },
      capabilities: {},
    },
    entryBytes: bytes,
  });

  assert.equal(result.status, 'pass');
  assert.deepEqual([...result.findingIds], []);
});
