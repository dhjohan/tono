import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

import {
  appendHostEvidenceRecord,
  parseHostEvidence,
  readHostEvidenceFile,
  validateHostEvidenceRecord,
} from '../../src/membrane/host/host-evidence.mjs';

const RUN_ID = 'v1:12345678-1234-4123-8123-123456789abc';
const TIMESTAMP = '2026-12-14T00:00:00.000Z';

function readyRecord(overrides = {}) {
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

function toolDeniedRecord(overrides = {}) {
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

function hookDeniedRecord(overrides = {}) {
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

function uiRenderedRecord(overrides = {}) {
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

function disposeRecord(overrides = {}) {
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
 * @param {(directory: string) => void} run
 */
function withTempDirectory(run) {
  const directory = mkdtempSync(join(tmpdir(), 'tono-host-evidence-test-'));
  try {
    run(directory);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
}

test('host evidence validates closed ready and dispose records', () => {
  const ready = validateHostEvidenceRecord(readyRecord());
  const dispose = validateHostEvidenceRecord(disposeRecord());
  assert.equal(ready.event, 'host_ready');
  assert.equal(dispose.event, 'host_dispose');
  assert.ok(Object.isFrozen(ready));
  assert.ok(Object.isFrozen(dispose));
  assert.ok(Object.isFrozen(ready.registeredToolNames));

  for (const broken of [
    null,
    [],
    readyRecord({ schema: 'other' }),
    readyRecord({ event: 'guest_ready' }),
    readyRecord({ runId: 'caller-supplied' }),
    readyRecord({ instanceEpoch: 0 }),
    readyRecord({ instanceEpoch: 1.5 }),
    readyRecord({ existingToolNames: 'read' }),
    readyRecord({ registeredToolNames: ['bad name'] }),
    readyRecord({ pid: -1 }),
    readyRecord({ wallTimestamp: 'not-a-time' }),
    readyRecord({ arguments: { secret: 'value' } }),
    disposeRecord({ retainedResources: -1 }),
    disposeRecord({ exitObserved: 'yes' }),
    disposeRecord({ trapClass: 'Fatal Trap' }),
    disposeRecord({ capabilityDecisionIds: ['decision-1'] }),
    disposeRecord({ environment: { SECRET: 'value' } }),
  ]) {
    assert.throws(() => validateHostEvidenceRecord(broken), TypeError);
  }
});

test('host evidence validates closed tool-denied records and rejects malformed denials', () => {
  const denied = validateHostEvidenceRecord(toolDeniedRecord());
  assert.equal(denied.event, 'host_tool_denied');
  assert.ok(Object.isFrozen(denied.denials));

  for (const broken of [
    toolDeniedRecord({ piToolNames: 'kernel_echo' }),
    toolDeniedRecord({ kernelToolNames: ['bad name'] }),
    toolDeniedRecord({ denials: 'admin' }),
    toolDeniedRecord({
      denials: [
        { decisionId: 'decision-1', scope: 'tools.register admin', code: 'E_RESERVED_TOOL' },
      ],
    }),
    toolDeniedRecord({
      denials: [
        { decisionId: 'dec-0123456789abcdef', scope: 'tools kernel_echo', code: 'E_CAP_DENIED' },
      ],
    }),
    toolDeniedRecord({
      denials: [
        {
          decisionId: 'dec-0123456789abcdef',
          scope: 'tools.register admin',
          code: 'E_SCHEMA_INVALID',
        },
      ],
    }),
    toolDeniedRecord({
      denials: [
        {
          decisionId: 'dec-0123456789abcdef',
          scope: 'tools.register admin',
          code: 'E_RESERVED_TOOL',
        },
        {
          decisionId: 'dec-0123456789abcdef',
          scope: 'tools.register host',
          code: 'E_RESERVED_TOOL',
        },
      ],
    }),
    toolDeniedRecord({
      denials: [
        {
          decisionId: 'dec-0123456789abcdef',
          scope: 'tools.register admin',
          code: 'E_RESERVED_TOOL',
          parameters: { type: 'object' },
        },
      ],
    }),
  ]) {
    assert.throws(() => validateHostEvidenceRecord(broken), TypeError);
  }
});

test('host evidence validates closed hook-denied records and rejects malformed denials', () => {
  const denied = validateHostEvidenceRecord(hookDeniedRecord());
  assert.equal(denied.event, 'host_hook_denied');
  assert.equal(denied.hook, 'tool_call');
  assert.ok(Object.isFrozen(denied.denials));
  const denials = /** @type {Array<{ scope: string, code: string }>} */ (denied.denials);
  assert.equal(denials[0].scope, 'hooks.mutate tool_call');
  assert.equal(denials[0].code, 'E_CAP_DENIED');

  for (const broken of [
    // The hook must be inside the closed bridgeable vocabulary.
    hookDeniedRecord({ hook: 'install' }),
    hookDeniedRecord({ hook: 'unload' }),
    hookDeniedRecord({ hook: 'session' }),
    hookDeniedRecord({ hook: 'tool_call', extra: true }),
    // A non-hook denial scope or code.
    hookDeniedRecord({
      denials: [
        { decisionId: 'dec-0123456789abcdef', scope: 'tools.register admin', code: 'E_CAP_DENIED' },
      ],
    }),
    hookDeniedRecord({
      denials: [
        { decisionId: 'dec-0123456789abcdef', scope: 'hooks tool_call', code: 'E_CAP_DENIED' },
      ],
    }),
    hookDeniedRecord({
      denials: [
        {
          decisionId: 'dec-0123456789abcdef',
          scope: 'hooks.mutate tool_call',
          code: 'E_SCHEMA_INVALID',
        },
      ],
    }),
    // Malformed decision identifiers and duplication.
    hookDeniedRecord({
      denials: [
        { decisionId: 'decision-1', scope: 'hooks.mutate tool_call', code: 'E_CAP_DENIED' },
      ],
    }),
    hookDeniedRecord({
      denials: [
        {
          decisionId: 'dec-0123456789abcdef',
          scope: 'hooks.mutate tool_call',
          code: 'E_CAP_DENIED',
        },
        {
          decisionId: 'dec-0123456789abcdef',
          scope: 'hooks.mutate tool_call',
          code: 'E_CAP_DENIED',
        },
      ],
    }),
    hookDeniedRecord({ denials: 'hooks.mutate tool_call' }),
    hookDeniedRecord({
      denials: [
        {
          decisionId: 'dec-0123456789abcdef',
          scope: 'hooks.mutate tool_call',
          code: 'E_CAP_DENIED',
          parameters: { type: 'object' },
        },
      ],
    }),
  ]) {
    assert.throws(() => validateHostEvidenceRecord(broken), TypeError);
  }
});

test('host evidence validates closed ui-frame-rendered records', () => {
  const rendered = validateHostEvidenceRecord(uiRenderedRecord());
  assert.equal(rendered.event, 'ui_frame_rendered');
  assert.equal(rendered.slot, 'statusline');
  assert.equal(rendered.sink, 'setStatus');
  assert.equal(rendered.byteLength, 8);
  assert.ok(Object.isFrozen(rendered));

  for (const broken of [
    uiRenderedRecord({ event: 'ui_frame_dropped' }),
    uiRenderedRecord({ slot: '' }),
    uiRenderedRecord({ slot: 'x'.repeat(65) }),
    uiRenderedRecord({ sink: '1setStatus' }),
    uiRenderedRecord({ sink: 'setStatus; rm -rf /' }),
    uiRenderedRecord({ byteLength: -1 }),
    uiRenderedRecord({ byteLength: 8.5 }),
    uiRenderedRecord({ byteLength: '8' }),
    uiRenderedRecord({ content: 'raw frame' }),
    uiRenderedRecord({ instanceEpoch: 0 }),
  ]) {
    assert.throws(() => validateHostEvidenceRecord(broken), TypeError);
  }
});

test('host evidence parses JSONL strictly and rejects malformed or duplicate-key lines', () => {
  const records = parseHostEvidence(
    `${JSON.stringify(readyRecord())}\n${JSON.stringify(disposeRecord())}\n`,
  );
  assert.equal(records.length, 2);
  assert.equal(records[0].event, 'host_ready');
  assert.equal(records[1].event, 'host_dispose');
  assert.deepEqual(parseHostEvidence('\n'), []);

  assert.throws(() => parseHostEvidence('{"schema":'), /line 1 is not valid JSON/);
  assert.throws(
    () => parseHostEvidence('{"schema":"membrane.host.evidence.v1","schema":"other"}'),
    /line 1 is not valid JSON/,
  );
  assert.throws(
    () => parseHostEvidence(`${JSON.stringify(readyRecord({ instanceEpoch: 0 }))}\n`),
    /line 1 is invalid/,
  );
});

test('host evidence allocates monotonic epochs across complete and failed activations', () => {
  withTempDirectory((directory) => {
    const file = join(directory, 'evidence.jsonl');
    assert.deepEqual(readHostEvidenceFile(file), { records: [], nextEpoch: 1 });

    appendHostEvidenceRecord(file, readyRecord());
    assert.equal(readHostEvidenceFile(file).nextEpoch, 2);
    appendHostEvidenceRecord(file, disposeRecord());
    assert.equal(readHostEvidenceFile(file).nextEpoch, 2);
    appendHostEvidenceRecord(file, readyRecord({ instanceEpoch: 2, existingToolNames: ['read'] }));
    assert.equal(readHostEvidenceFile(file).nextEpoch, 3);

    const failedOnly = join(directory, 'failed-only.jsonl');
    appendHostEvidenceRecord(failedOnly, disposeRecord());
    assert.equal(readHostEvidenceFile(failedOnly).nextEpoch, 2);

    const malformed = join(directory, 'malformed.jsonl');
    writeFileSync(malformed, '{"schema":', 'utf8');
    assert.throws(() => readHostEvidenceFile(malformed), /not valid JSON/);
  });
});

test('host evidence rejects invalid or oversized appends without creating a pass artifact', () => {
  withTempDirectory((directory) => {
    const invalid = join(directory, 'invalid.jsonl');
    assert.throws(
      () => appendHostEvidenceRecord(invalid, readyRecord({ toolArguments: ['secret'] })),
      /not permitted/,
    );
    assert.equal(existsSync(invalid), false);

    const oversized = join(directory, 'oversized.jsonl');
    const record = disposeRecord({
      committedBeforeTrap: Array.from({ length: 1024 }, () => 'a'.repeat(128)),
    });
    assert.throws(() => appendHostEvidenceRecord(oversized, record), /record cap/);
    assert.equal(existsSync(oversized), false);

    const valid = join(directory, 'valid.jsonl');
    appendHostEvidenceRecord(valid, readyRecord());
    const lines = readFileSync(valid, 'utf8').trim().split('\n');
    assert.equal(lines.length, 1);
    assert.equal(JSON.parse(lines[0]).event, 'host_ready');
  });
});
