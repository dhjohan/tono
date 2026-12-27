import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import {
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

import { summarizeTrace } from '../../src/membrane/cli/trace.mjs';
import { TRACE_EVENT_TYPES } from '../../src/bootstrap/trace.mjs';
import { HOST_EVIDENCE_EVENTS } from '../../src/membrane/host/host-evidence.mjs';
import { SchemaError } from '../../src/membrane/schema-error.mjs';

const CLI_ENTRY = fileURLToPath(new URL('../../scripts/cli/membrane.mjs', import.meta.url));
const RUN_ID = 'v1:12345678-1234-4123-8123-123456789abc';
const TIMESTAMP = '2026-12-14T00:00:00.000Z';
const SHA256 = 'a'.repeat(64);

/**
 * @param {Record<string, unknown>} [overrides]
 * @returns {Record<string, unknown>}
 */
function bootstrapRecord(overrides = {}) {
  return {
    runId: RUN_ID,
    host: 'pi',
    launchMode: 'managed',
    eventType: 'host_spawn',
    identity: 'membrane-pi',
    sourcePath: '<wrapper>',
    pid: 123,
    ppid: 1,
    perProcessSequence: 1,
    wallTimestamp: TIMESTAMP,
    monotonicTimestamp: 1,
    artifactDigest: null,
    ...overrides,
  };
}

/**
 * @param {Record<string, unknown>} [overrides]
 * @returns {Record<string, unknown>}
 */
function hostReadyRecord(overrides = {}) {
  return {
    schema: 'membrane.host.evidence.v1',
    event: 'host_ready',
    runId: RUN_ID,
    pluginId: 'host-adapter-fixture',
    instanceEpoch: 1,
    existingToolNames: ['read'],
    registeredToolNames: ['kernel_echo'],
    pid: 123,
    wallTimestamp: TIMESTAMP,
    ...overrides,
  };
}

/**
 * @param {Record<string, unknown>} [overrides]
 * @returns {Record<string, unknown>}
 */
function hostToolDeniedRecord(overrides = {}) {
  return {
    schema: 'membrane.host.evidence.v1',
    event: 'host_tool_denied',
    runId: RUN_ID,
    pluginId: 'host-adapter-fixture',
    instanceEpoch: 1,
    existingToolNames: ['read'],
    kernelToolNames: ['kernel_echo'],
    piToolNames: [],
    denials: [
      {
        decisionId: 'dec-0123456789abcdef',
        scope: 'tools.register admin',
        code: 'E_RESERVED_TOOL',
      },
    ],
    pid: 123,
    wallTimestamp: TIMESTAMP,
    ...overrides,
  };
}

/**
 * @param {Record<string, unknown>} [overrides]
 * @returns {Record<string, unknown>}
 */
function hostHookDeniedRecord(overrides = {}) {
  return {
    schema: 'membrane.host.evidence.v1',
    event: 'host_hook_denied',
    runId: RUN_ID,
    pluginId: 'host-adapter-fixture',
    instanceEpoch: 1,
    hook: 'tool_call',
    denials: [
      {
        decisionId: 'dec-0123456789abcdef',
        scope: 'hooks.mutate tool_call',
        code: 'E_CAP_DENIED',
      },
    ],
    pid: 123,
    wallTimestamp: TIMESTAMP,
    ...overrides,
  };
}

/**
 * @param {Record<string, unknown>} [overrides]
 * @returns {Record<string, unknown>}
 */
function hostUiRenderedRecord(overrides = {}) {
  return {
    schema: 'membrane.host.evidence.v1',
    event: 'ui_frame_rendered',
    runId: RUN_ID,
    pluginId: 'host-adapter-fixture',
    instanceEpoch: 1,
    slot: 'statusline',
    sink: 'setStatus',
    byteLength: 8,
    pid: 123,
    wallTimestamp: TIMESTAMP,
    ...overrides,
  };
}

/**
 * @param {Record<string, unknown>} [overrides]
 * @returns {Record<string, unknown>}
 */
function hostDisposeRecord(overrides = {}) {
  return {
    schema: 'membrane.host.evidence.v1',
    event: 'host_dispose',
    runId: RUN_ID,
    pluginId: 'host-adapter-fixture',
    instanceEpoch: 1,
    registeredToolNames: ['kernel_echo'],
    retainedResources: 0,
    finalRegistrations: [],
    exitObserved: true,
    trapClass: null,
    committedBeforeTrap: ['kernel_echo'],
    capabilityDecisionIds: ['dec-0123456789abcdef'],
    pid: 123,
    wallTimestamp: TIMESTAMP,
    ...overrides,
  };
}

/**
 * @param {Record<string, unknown>} record
 * @returns {string}
 */
function jsonLine(record) {
  return `${JSON.stringify(record)}\n`;
}

/**
 * @param {readonly string[]} eventTypes
 * @param {Record<string, number>} [overrides]
 * @returns {Record<string, number>}
 */
function expectedCounts(eventTypes, overrides = {}) {
  return Object.fromEntries(eventTypes.map((eventType) => [eventType, overrides[eventType] ?? 0]));
}

/**
 * @param {{ schema: string, text: string }} input
 * @param {number} lineNumber
 * @param {readonly string[]} [forbidden]
 */
function assertCoreFailure(input, lineNumber, forbidden = []) {
  let caught;
  try {
    summarizeTrace(
      /** @type {{ schema: import('../../src/membrane/cli/trace.mjs').TraceCliSchema, text: string }} */ (
        input
      ),
    );
  } catch (error) {
    caught = error;
  }
  assert.ok(caught instanceof SchemaError, 'expected a SchemaError');
  assert.equal(caught.code, 'E_SCHEMA_INVALID');
  assert.equal(caught.stage, 'rpc');
  assert.match(caught.expected, new RegExp(`line ${String(lineNumber)}`));
  assert.match(caught.actual, new RegExp(`line ${String(lineNumber)}`));
  const serialized = JSON.stringify(caught.toJSON());
  for (const value of forbidden) {
    assert.equal(serialized.includes(value), false, `schema failure echoed raw content: ${value}`);
  }
}

/**
 * @param {string[]} args
 * @param {{ cwd?: string }} [options]
 * @returns {import('node:child_process').SpawnSyncReturns<string>}
 */
function runCli(args, options = {}) {
  return spawnSync(process.execPath, [CLI_ENTRY, ...args], {
    encoding: 'utf8',
    ...options,
  });
}

/**
 * Invoke the core with a runtime-invalid argument that the checked types
 * reject, to prove the defensive input guards fail closed.
 *
 * @param {unknown} input
 * @returns {unknown}
 */
function invokeSummarizeUnchecked(input) {
  const fn = /** @type {(arg: unknown) => unknown} */ (/** @type {unknown} */ (summarizeTrace));
  return fn(input);
}

/**
 * @param {import('node:test').TestContext} t
 * @returns {string}
 */
function tempDirectory(t) {
  const directory = mkdtempSync(join(tmpdir(), 'tono-membrane-trace-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  return directory;
}

test('core validates bootstrap-trace records and emits the closed summary', () => {
  const text = TRACE_EVENT_TYPES.map((eventType, index) =>
    JSON.stringify(bootstrapRecord({ eventType, perProcessSequence: index + 1 })),
  ).join('\n');
  const summary = summarizeTrace({ schema: 'bootstrap-trace', text });

  assert.deepEqual(summary, {
    command: 'trace',
    schema: 'bootstrap-trace',
    recordCount: TRACE_EVENT_TYPES.length,
    eventCounts: expectedCounts(
      TRACE_EVENT_TYPES,
      Object.fromEntries(TRACE_EVENT_TYPES.map((e) => [e, 1])),
    ),
  });
  assert.deepEqual(Object.keys(summary), ['command', 'schema', 'recordCount', 'eventCounts']);
  assert.deepEqual(Object.keys(summary.eventCounts), [...TRACE_EVENT_TYPES]);
  assert.equal(
    Object.values(summary.eventCounts).reduce((total, count) => total + count, 0),
    summary.recordCount,
  );
  assert.equal(Object.isFrozen(summary), true);
  assert.equal(Object.isFrozen(summary.eventCounts), true);

  for (const emptyText of ['', '\n', '  \n\t\n']) {
    const empty = summarizeTrace({ schema: 'bootstrap-trace', text: emptyText });
    assert.equal(empty.recordCount, 0);
    assert.deepEqual(empty.eventCounts, expectedCounts(TRACE_EVENT_TYPES));
  }
});

test('core validates host-evidence records and emits the closed summary', () => {
  const records = [
    hostReadyRecord(),
    hostToolDeniedRecord(),
    hostHookDeniedRecord(),
    hostUiRenderedRecord(),
    hostDisposeRecord(),
  ];
  const text = records.map(jsonLine).join('\n');
  const summary = summarizeTrace({ schema: 'host-evidence', text });

  assert.deepEqual(summary, {
    command: 'trace',
    schema: 'host-evidence',
    recordCount: HOST_EVIDENCE_EVENTS.length,
    eventCounts: expectedCounts(
      HOST_EVIDENCE_EVENTS,
      Object.fromEntries(HOST_EVIDENCE_EVENTS.map((e) => [e, 1])),
    ),
  });
  assert.deepEqual(Object.keys(summary.eventCounts), [...HOST_EVIDENCE_EVENTS]);

  for (const emptyText of ['', '\n', ' \n\t\n']) {
    const empty = summarizeTrace({ schema: 'host-evidence', text: emptyText });
    assert.equal(empty.recordCount, 0);
    assert.deepEqual(empty.eventCounts, expectedCounts(HOST_EVIDENCE_EVENTS));
  }
});

test('core fails closed on malformed, duplicate, unknown, missing, wrong, and mixed records', () => {
  const validBootstrap = jsonLine(bootstrapRecord());
  const secret = 'secret-canary-value';
  const cases = [
    {
      schema: 'bootstrap-trace',
      text: `{"runId":"${secret}"`,
      line: 1,
      forbidden: [secret],
    },
    {
      schema: 'bootstrap-trace',
      text: `{"runId":"${secret}","runId":"other"}\n`,
      line: 1,
      forbidden: [secret],
    },
    {
      schema: 'bootstrap-trace',
      text: jsonLine(bootstrapRecord({ unexpected: secret })),
      line: 1,
      forbidden: [secret],
    },
    {
      schema: 'bootstrap-trace',
      text: jsonLine(bootstrapRecord({ eventType: `secret_${secret}` })),
      line: 1,
      forbidden: [secret],
    },
    {
      schema: 'bootstrap-trace',
      text: jsonLine(bootstrapRecord({ pid: secret })),
      line: 1,
      forbidden: [secret],
    },
    {
      schema: 'bootstrap-trace',
      text: `${validBootstrap}${jsonLine(hostReadyRecord())}`,
      line: 2,
      forbidden: ['host-adapter-fixture'],
    },
    {
      schema: 'bootstrap-trace',
      text: jsonLine(hostReadyRecord()),
      line: 1,
      forbidden: ['host-adapter-fixture'],
    },
    {
      schema: 'host-evidence',
      text: jsonLine(hostReadyRecord({ event: `event_${secret}` })),
      line: 1,
      forbidden: [secret],
    },
    {
      schema: 'host-evidence',
      text: jsonLine(hostReadyRecord({ unexpected: secret })),
      line: 1,
      forbidden: [secret],
    },
    {
      schema: 'host-evidence',
      text: `{"schema":"membrane.host.evidence.v1","schema":"other"}\n`,
      line: 1,
      forbidden: ['membrane.host.evidence.v1'],
    },
    {
      schema: 'host-evidence',
      text: jsonLine(hostReadyRecord({ registeredToolNames: [`bad ${secret}`] })),
      line: 1,
      forbidden: [secret],
    },
    {
      schema: 'host-evidence',
      text: jsonLine(bootstrapRecord()),
      line: 1,
      forbidden: ['<wrapper>'],
    },
    {
      schema: 'host-evidence',
      text: `${jsonLine(hostReadyRecord())}${jsonLine(bootstrapRecord())}`,
      line: 2,
      forbidden: ['<wrapper>'],
    },
  ];
  for (const entry of cases) {
    assertCoreFailure({ schema: entry.schema, text: entry.text }, entry.line, entry.forbidden);
  }

  const missingField = bootstrapRecord();
  delete missingField.identity;
  assertCoreFailure({ schema: 'bootstrap-trace', text: jsonLine(missingField) }, 1, ['<wrapper>']);

  // A valid first line followed by an internal blank line is malformed JSONL
  // for the bootstrap trace schema (matching readTraceRecords).
  assertCoreFailure(
    { schema: 'bootstrap-trace', text: `${validBootstrap}\n${validBootstrap}` },
    2,
    ['<wrapper>'],
  );

  // Host evidence preserves the existing parseHostEvidence behavior: blank
  // lines are ignored rather than treated as records.
  const blankLines = summarizeTrace({
    schema: 'host-evidence',
    text: `\n${jsonLine(hostReadyRecord())}\n\n`,
  });
  assert.equal(blankLines.recordCount, 1);
  assert.equal(blankLines.eventCounts.host_ready, 1);

  assert.throws(
    () => invokeSummarizeUnchecked({ schema: 'unknown-schema', text: validBootstrap }),
    TypeError,
  );
  assert.throws(() => invokeSummarizeUnchecked({ schema: 'bootstrap-trace', text: 42 }), TypeError);
});

test('the membrane trace CLI validates and summarizes both trace schemas read-only', (t) => {
  const directory = tempDirectory(t);
  const bootstrapPath = join(directory, 'bootstrap.jsonl');
  const hostPath = join(directory, 'host.jsonl');
  const emptyPath = join(directory, 'empty.jsonl');
  const sentinelPath = join(directory, 'sentinel.txt');
  const bootstrapText =
    jsonLine(bootstrapRecord({ eventType: 'host_spawn', perProcessSequence: 1 })) +
    jsonLine(
      bootstrapRecord({
        eventType: 'adapter_import',
        identity: 'secret-identity-canary',
        sourcePath: 'secret/source.mjs',
        perProcessSequence: 2,
        artifactDigest: SHA256,
      }),
    ) +
    jsonLine(bootstrapRecord({ eventType: 'host_spawn', perProcessSequence: 3 }));
  writeFileSync(bootstrapPath, bootstrapText);
  writeFileSync(
    hostPath,
    jsonLine(hostReadyRecord()) +
      jsonLine(hostDisposeRecord({ capabilityDecisionIds: [] })) +
      jsonLine(hostUiRenderedRecord()),
  );
  writeFileSync(emptyPath, '');
  writeFileSync(sentinelPath, 'sentinel-content');

  /**
   * @returns {Array<{ name: string, content: string, mtimeMs: number }>}
   */
  function snapshot() {
    return readdirSync(directory, { withFileTypes: true })
      .map((entry) => {
        const filePath = join(directory, entry.name);
        const stat = statSync(filePath);
        return {
          name: entry.name,
          content: entry.isFile() ? readFileSync(filePath, 'utf8') : '<dir>',
          mtimeMs: stat.mtimeMs,
        };
      })
      .sort((left, right) => left.name.localeCompare(right.name));
  }

  const before = snapshot();

  const bootstrap = runCli(['trace', '--schema', 'bootstrap-trace', '--file', bootstrapPath], {
    cwd: directory,
  });
  assert.equal(bootstrap.status, 0, bootstrap.stderr);
  assert.equal(bootstrap.stderr, '');
  const bootstrapSummary = JSON.parse(bootstrap.stdout);
  assert.deepEqual(bootstrapSummary, {
    command: 'trace',
    schema: 'bootstrap-trace',
    recordCount: 3,
    eventCounts: expectedCounts(TRACE_EVENT_TYPES, { host_spawn: 2, adapter_import: 1 }),
  });
  assert.deepEqual(Object.keys(bootstrapSummary), [
    'command',
    'schema',
    'recordCount',
    'eventCounts',
  ]);
  assert.equal(bootstrap.stdout.includes('secret-identity-canary'), false);
  assert.equal(bootstrap.stdout.includes('secret/source.mjs'), false);
  assert.equal(bootstrap.stdout.includes(SHA256), false);
  assert.equal(bootstrap.stdout.includes(RUN_ID), false);

  const host = runCli(['trace', '--schema', 'host-evidence', '--file', hostPath], {
    cwd: directory,
  });
  assert.equal(host.status, 0, host.stderr);
  const hostSummary = JSON.parse(host.stdout);
  assert.deepEqual(
    hostSummary.eventCounts,
    expectedCounts(HOST_EVIDENCE_EVENTS, {
      host_ready: 1,
      host_dispose: 1,
      ui_frame_rendered: 1,
    }),
  );

  const empty = runCli(['trace', '--schema', 'bootstrap-trace', '--file', emptyPath], {
    cwd: directory,
  });
  assert.equal(empty.status, 0, empty.stderr);
  assert.equal(JSON.parse(empty.stdout).recordCount, 0);
  assert.deepEqual(JSON.parse(empty.stdout).eventCounts, expectedCounts(TRACE_EVENT_TYPES));

  assert.deepEqual(snapshot(), before);
});

test('the membrane trace CLI fails closed with sanitized structured errors', (t) => {
  const directory = tempDirectory(t);
  const secret = 'cli-secret-canary';
  const malformedPath = join(directory, `malformed-${secret}.jsonl`);
  const bootstrapMixedPath = join(directory, 'mixed.jsonl');
  const hostDuplicatePath = join(directory, 'duplicate-host.jsonl');
  const directoryPath = join(directory, 'trace-dir');
  writeFileSync(malformedPath, `{"runId":"${secret}"\n`);
  writeFileSync(bootstrapMixedPath, jsonLine(bootstrapRecord()) + jsonLine(hostReadyRecord()));
  writeFileSync(hostDuplicatePath, `{"schema":"membrane.host.evidence.v1","schema":"other"}\n`);
  mkdirSync(directoryPath);

  const failures = [
    ['trace', '--schema', 'bootstrap-trace', '--file', malformedPath],
    ['trace', '--schema', 'bootstrap-trace', '--file', bootstrapMixedPath],
    ['trace', '--schema', 'host-evidence', '--file', hostDuplicatePath],
    ['trace', '--schema', 'host-evidence', '--file', malformedPath],
  ];
  for (const args of failures) {
    const result = runCli(args, { cwd: directory });
    assert.equal(result.status, 1, result.stderr);
    assert.equal(result.stdout, '');
    const failure = JSON.parse(result.stderr);
    assert.deepEqual(Object.keys(failure), ['membrane', 'code', 'stage', 'expected', 'actual']);
    assert.equal(failure.membrane, 'schema-fail');
    assert.equal(failure.code, 'E_SCHEMA_INVALID');
    assert.equal(failure.stage, 'rpc');
    assert.match(failure.expected, /trace line \d+/);
    assert.match(failure.actual, /line \d+/);
    assert.equal(result.stderr.includes(secret), false);
    assert.equal(result.stderr.includes(directory), false);
  }

  const missing = runCli(
    ['trace', '--schema', 'bootstrap-trace', '--file', join(directory, `missing-${secret}`)],
    { cwd: directory },
  );
  assert.equal(missing.status, 1);
  assert.equal(missing.stdout, '');
  const missingFailure = JSON.parse(missing.stderr);
  assert.equal(missingFailure.code, 'E_SCHEMA_INVALID');
  assert.equal(missingFailure.stage, 'rpc');
  assert.match(missingFailure.actual, /missing/);
  assert.equal(missing.stderr.includes(secret), false);
  assert.equal(missing.stderr.includes(directory), false);

  const nonRegular = runCli(['trace', '--schema', 'host-evidence', '--file', directoryPath], {
    cwd: directory,
  });
  assert.equal(nonRegular.status, 1);
  assert.equal(nonRegular.stdout, '');
  const nonRegularFailure = JSON.parse(nonRegular.stderr);
  assert.equal(nonRegularFailure.code, 'E_SCHEMA_INVALID');
  assert.match(nonRegularFailure.actual, /not a regular file/);
  assert.equal(nonRegular.stderr.includes(directory), false);

  const linkPath = join(directory, 'trace-link.jsonl');
  let symlinkAvailable = true;
  try {
    symlinkSync(malformedPath, linkPath, 'file');
  } catch {
    symlinkAvailable = false;
  }
  if (symlinkAvailable) {
    const linked = runCli(['trace', '--schema', 'bootstrap-trace', '--file', linkPath], {
      cwd: directory,
    });
    assert.equal(linked.status, 1);
    assert.equal(linked.stdout, '');
    const linkedFailure = JSON.parse(linked.stderr);
    assert.equal(linkedFailure.code, 'E_SCHEMA_INVALID');
    assert.match(linkedFailure.actual, /symbolic link/);
    assert.equal(linked.stderr.includes(linkPath), false);
  }
});

test('the membrane trace CLI returns usage errors with exit 2 and no summary', (t) => {
  const directory = tempDirectory(t);
  const tracePath = join(directory, 'trace.jsonl');
  writeFileSync(tracePath, jsonLine(bootstrapRecord()));

  const usageCases = [
    ['trace'],
    ['trace', '--schema', 'bootstrap-trace'],
    ['trace', '--file', tracePath],
    ['trace', '--schema', 'unknown-schema', '--file', tracePath],
    ['trace', '--schema', 'bootstrap-trace', '--file'],
    ['trace', '--schema', 'bootstrap-trace', '--file', tracePath, '--unknown', 'x'],
    ['trace', '--schema', 'bootstrap-trace', '--schema', 'host-evidence', '--file', tracePath],
    ['trace', '--schema', 'bootstrap-trace', '--file', tracePath, 'extra'],
  ];
  for (const args of usageCases) {
    const result = runCli(args, { cwd: directory });
    assert.equal(result.status, 2, `${args.join(' ')}: ${result.stderr}`);
    assert.equal(result.stdout, '');
    assert.match(result.stderr, /usage: membrane/);
  }
  assert.deepEqual(readFileSync(tracePath, 'utf8'), jsonLine(bootstrapRecord()));
});
