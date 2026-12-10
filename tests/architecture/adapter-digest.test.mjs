import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

import {
  ADAPTER_DIGEST_PATTERN,
  readExpectedAdapterDigest,
} from '../../src/bootstrap/adapter-digest.mjs';
import { MembraneBootstrapError } from '../../src/bootstrap/membrane-pi.mjs';

const DIGEST = 'a'.repeat(64);

/**
 * @param {string} content
 * @returns {string}
 */
function writeTempDigest(content) {
  const dir = mkdtempSync(join(tmpdir(), 'tono-adapter-digest-'));
  const file = join(dir, 'adapter.sha256');
  writeFileSync(file, content, 'utf8');
  return file;
}

/**
 * @param {string} content
 */
function assertMalformed(content) {
  const file = writeTempDigest(content);
  try {
    assert.throws(
      () => readExpectedAdapterDigest(file),
      (error) => {
        assert.ok(
          error instanceof MembraneBootstrapError,
          `expected MembraneBootstrapError, got ${String(error)}`,
        );
        assert.equal(error.diagnostic.membrane, 'bootstrap-fail');
        assert.equal(error.diagnostic.stage, 'adapter-digest-config');
        assert.ok(error.diagnostic.expected.length > 0);
        assert.ok(error.diagnostic.actual.length > 0);
        return true;
      },
    );
  } finally {
    rmSync(join(file, '..'), { recursive: true, force: true });
  }
}

test('accepts a bare 64-character lowercase hex digest', () => {
  const file = writeTempDigest(DIGEST);
  try {
    assert.equal(readExpectedAdapterDigest(file), DIGEST);
  } finally {
    rmSync(join(file, '..'), { recursive: true, force: true });
  }
});

test('accepts trailing newline, carriage return, spaces, and tabs only', () => {
  for (const suffix of ['\n', '\r\n', '  \n\t ', '\n\n\n']) {
    const file = writeTempDigest(DIGEST + suffix);
    try {
      assert.equal(readExpectedAdapterDigest(file), DIGEST);
    } finally {
      rmSync(join(file, '..'), { recursive: true, force: true });
    }
  }
});

test('rejects trailing comment, garbage, and a second digest', () => {
  assertMalformed(`${DIGEST}# comment\n`);
  assertMalformed(`${DIGEST}garbage`);
  assertMalformed(`${DIGEST} ${'b'.repeat(64)}\n`);
  assertMalformed(`${DIGEST}\n${'b'.repeat(64)}`);
});

test('rejects uppercase, short, and long digests', () => {
  assertMalformed(DIGEST.toUpperCase());
  assertMalformed('a'.repeat(63));
  assertMalformed('a'.repeat(65));
});

test('rejects empty and whitespace-only files', () => {
  assertMalformed('');
  assertMalformed('   \n\t\r\n ');
});

test('rejects a missing digest file with a structured failure', () => {
  const dir = mkdtempSync(join(tmpdir(), 'tono-adapter-digest-'));
  try {
    assert.throws(
      () => readExpectedAdapterDigest(join(dir, 'missing.sha256')),
      (error) => {
        assert.ok(error instanceof MembraneBootstrapError);
        assert.equal(error.diagnostic.membrane, 'bootstrap-fail');
        assert.equal(error.diagnostic.stage, 'adapter-digest-config');
        assert.ok(error.diagnostic.expected.length > 0);
        assert.ok(error.diagnostic.actual.length > 0);
        return true;
      },
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('the exported pattern is anchored and requires exactly 64 lowercase hex chars', () => {
  assert.equal(ADAPTER_DIGEST_PATTERN.source, '^[0-9a-f]{64}$');
  assert.equal(ADAPTER_DIGEST_PATTERN.test(DIGEST), true);
  assert.equal(ADAPTER_DIGEST_PATTERN.test(`${DIGEST}x`), false);
  assert.equal(ADAPTER_DIGEST_PATTERN.test(DIGEST.toUpperCase()), false);
});

test('src bootstrap membrane-pi uses the shared anchored parser', async () => {
  const { createProtectedPlan } = await import('../../src/bootstrap/membrane-pi.mjs');
  const dir = mkdtempSync(join(tmpdir(), 'tono-adapter-digest-plan-'));
  try {
    const adapterFile = join(dir, 'adapter.mjs');
    const digestFile = join(dir, 'adapter.sha256');
    writeFileSync(adapterFile, 'export {};\n', 'utf8');
    writeFileSync(digestFile, `${DIGEST} trailing garbage\n`, 'utf8');

    assert.throws(
      () =>
        createProtectedPlan({
          adapterPath: adapterFile,
          runId: 'v1:00000000-0000-4000-8000-000000000000',
          traceFile: join(dir, 'trace.jsonl'),
          expectedAdapterDigestPath: digestFile,
        }),
      (error) => {
        assert.ok(error instanceof MembraneBootstrapError);
        assert.equal(error.diagnostic.stage, 'adapter-digest-config');
        return true;
      },
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
