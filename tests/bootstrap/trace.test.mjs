import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

import {
  createRunId,
  createTraceWriter,
  readTraceRecords,
  serializeTraceEvent,
  validateTraceEvent,
} from '../../src/bootstrap/trace.mjs';

const VALID_DIGEST = 'a'.repeat(64);

/**
 * @param {Record<string, unknown>} [overrides]
 * @returns {Record<string, unknown>}
 */
function validEvent(overrides = {}) {
  return {
    runId: createRunId(),
    host: 'pi',
    launchMode: 'managed',
    eventType: 'adapter_import',
    identity: 'membrane-pi',
    sourcePath: 'adapter/index.mjs',
    pid: 123,
    ppid: 1,
    perProcessSequence: 1,
    wallTimestamp: '2026-12-09T00:00:00.000Z',
    monotonicTimestamp: 1,
    artifactDigest: VALID_DIGEST,
    ...overrides,
  };
}

/**
 * @param {import('node:test').TestContext} t
 * @returns {string}
 */
function tempTraceFile(t) {
  const directory = mkdtempSync(join(tmpdir(), 'tono-trace-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  return join(directory, 'events.jsonl');
}

test('creates a versioned UUID run identifier', () => {
  assert.match(
    createRunId(),
    /^v1:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/,
  );
});

test('validates and freezes a complete trace record', () => {
  const record = validateTraceEvent(validEvent());

  assert.equal(record.eventType, 'adapter_import');
  assert.equal(record.artifactDigest, VALID_DIGEST);
  assert.equal(Object.isFrozen(record), true);
});

test('serializes one record as one JSONL line', () => {
  const line = serializeTraceEvent(validEvent());

  assert.equal(line.endsWith('\n'), true);
  assert.equal(line.trim().split('\n').length, 1);
  assert.equal(JSON.parse(line).eventType, 'adapter_import');
});

test('rejects unknown fields', () => {
  assert.throws(() => validateTraceEvent(validEvent({ unexpected: true })), /unknown field/);
});

test('rejects unsupported event types', () => {
  assert.throws(() => validateTraceEvent(validEvent({ eventType: 'guest_ready' })), /eventType/);
});

test('rejects absolute and traversing source paths', () => {
  for (const sourcePath of [
    'C:\\Users\\PC\\adapter.mjs',
    '/tmp/adapter.mjs',
    '\\\\server\\share\\adapter.mjs',
    'adapter/../../guest.mjs',
  ]) {
    assert.throws(() => validateTraceEvent(validEvent({ sourcePath })), /sourcePath/);
  }
});

test('allows synthetic source path identities', () => {
  assert.equal(validateTraceEvent(validEvent({ sourcePath: '<wrapper>' })).sourcePath, '<wrapper>');
});

test('rejects malformed artifact digests', () => {
  assert.throws(() => validateTraceEvent(validEvent({ artifactDigest: 'abc' })), /artifactDigest/);
});

test('writes appended JSONL records with per-process sequence numbers', (t) => {
  const filePath = tempTraceFile(t);
  const writer = createTraceWriter(filePath, {
    runId: createRunId(),
    host: 'pi',
    launchMode: 'managed',
  });

  const first = writer.write({
    eventType: 'host_spawn',
    identity: 'membrane-pi',
    sourcePath: '<wrapper>',
  });
  const second = writer.write({
    eventType: 'adapter_import',
    identity: 'membrane-pi',
    sourcePath: 'adapter/index.mjs',
    artifactDigest: VALID_DIGEST,
  });
  writer.close();
  writer.close();

  assert.equal(first.perProcessSequence, 1);
  assert.equal(second.perProcessSequence, 2);

  const records = readFileSync(filePath, 'utf8')
    .trim()
    .split('\n')
    .map((line) => JSON.parse(line));
  assert.equal(records.length, 2);
  assert.equal(records[0].eventType, 'host_spawn');
  assert.equal(records[1].perProcessSequence, 2);
});

test('readTraceRecords treats only ENOENT as an empty trace', (t) => {
  const filePath = tempTraceFile(t);
  assert.deepEqual(readTraceRecords(filePath), []);

  const directory = join(filePath, '..');
  assert.throws(() => readTraceRecords(directory), /failed to read trace file/);

  writeFileSync(filePath, '{"not-json"\n', 'utf8');
  assert.throws(() => readTraceRecords(filePath));
});

test('does not consume a sequence number for rejected events', (t) => {
  const filePath = tempTraceFile(t);
  const writer = createTraceWriter(filePath, {
    runId: createRunId(),
    host: 'pi',
    launchMode: 'managed',
  });

  assert.throws(
    () =>
      writer.write({
        eventType: 'canary_import',
        identity: 'guest',
        sourcePath: 'C:\\guest\\index.mjs',
      }),
    /sourcePath/,
  );

  const record = writer.write({
    eventType: 'adapter_import',
    identity: 'membrane-pi',
    sourcePath: 'adapter/index.mjs',
  });
  writer.close();

  assert.equal(record.perProcessSequence, 1);
});
