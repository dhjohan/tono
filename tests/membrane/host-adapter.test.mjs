import assert from 'node:assert/strict';
import { createHash, randomUUID } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

import { runMountPreflight } from '../../src/membrane/audit/mount-preflight.mjs';
import {
  activatePiAdapter,
  loadAdapterConfig,
  readAdapterEnvironment,
} from '../../src/membrane/host/adapter.mjs';
import { computePolicyDigest } from '../../src/membrane/host/policy-pack.mjs';
import { readHostEvidenceFile } from '../../src/membrane/host/host-evidence.mjs';
import { createQuickJSBackend } from '../../src/membrane/kernel/quickjs/backend.mjs';
import { SchemaError } from '../../src/membrane/schema-error.mjs';
import { createFakeBackend } from '../kernel/kernel-test-helpers.mjs';

const PACK_ROOT = fileURLToPath(
  new URL('../../fixtures/host-adapter/policy-pack/', import.meta.url),
);
const MANIFEST_PATH = join(PACK_ROOT, 'membrane.manifest.json');
const LOCK_PATH = join(PACK_ROOT, 'membrane.lock');
const ENTRY_PATH = join(PACK_ROOT, 'guest.mjs');
const EXTENSION_PATH = fileURLToPath(
  new URL('../../src/membrane/host/pi-extension.mjs', import.meta.url),
);
const EXTENSION_BYTES = new Uint8Array(readFileSync(EXTENSION_PATH));
const EXTENSION_DIGEST = createHash('sha256').update(EXTENSION_BYTES).digest('hex');

const preflight = runMountPreflight({
  manifestText: readFileSync(MANIFEST_PATH, 'utf8'),
  lockfileText: readFileSync(LOCK_PATH, 'utf8'),
  entryBytes: new Uint8Array(readFileSync(ENTRY_PATH)),
});
const POLICY_DIGEST = computePolicyDigest({
  pluginId: /** @type {string} */ (preflight.manifest.pluginId),
  version: /** @type {string} */ (preflight.manifest.version),
  tier: preflight.tier,
  entrySha256: preflight.entrySha256,
  manifestSha256: preflight.manifestSha256,
  capabilitiesSha256: preflight.capabilitiesSha256,
  approvalId: /** @type {string} */ (preflight.lockEntry.approvalId),
});

function adapterEnvironment(overrides = {}) {
  return {
    TONO_HOST: 'pi',
    TONO_LAUNCH_MODE: 'managed',
    TONO_RUN_ID: `v1:${randomUUID()}`,
    TONO_TRACE_FILE: join(PACK_ROOT, 'trace.jsonl'),
    TONO_POLICY_MANIFEST: MANIFEST_PATH,
    TONO_POLICY_LOCK: LOCK_PATH,
    TONO_GUEST_ARTIFACT: ENTRY_PATH,
    TONO_POLICY_DIGEST: POLICY_DIGEST,
    TONO_QUARANTINE_FILE: join(PACK_ROOT, 'quarantine.json'),
    TONO_ADAPTER_DIGEST: EXTENSION_DIGEST,
    TONO_KERNEL_BACKEND: 'quickjs',
    ...overrides,
  };
}

/**
 * @param {unknown[]} [existingTools]
 * @param {{ failOnRegistrationIndex?: number }} [options]
 */
function createFakePi(existingTools = [], options = {}) {
  /** @type {Record<string, unknown>[]} */
  const tools = [];
  let registrationCalls = 0;
  /** @type {Map<string, () => Promise<void> | void>} */
  const handlers = new Map();
  return {
    /**
     * @param {string} event
     * @param {() => Promise<void> | void} handler
     */
    on(event, handler) {
      handlers.set(event, handler);
      return () => handlers.delete(event);
    },
    /**
     * @param {Record<string, unknown>} tool
     */
    registerTool(tool) {
      const registrationIndex = registrationCalls;
      registrationCalls += 1;
      if (options.failOnRegistrationIndex === registrationIndex) {
        throw new Error('fake pi registration failed');
      }
      tools.push(tool);
    },
    getAllTools() {
      return existingTools;
    },
    getTools() {
      return [...tools];
    },
    /**
     * @param {string} event
     */
    getHandler(event) {
      return handlers.get(event);
    },
    /**
     * @param {string} event
     */
    invoke(event) {
      const handler = handlers.get(event);
      if (handler === undefined) {
        throw new Error(`no handler for ${event}`);
      }
      return handler();
    },
  };
}

function createFakeTrace() {
  /** @type {string[]} */
  const events = [];
  let closed = false;
  return {
    /**
     * @param {Record<string, unknown>} input
     */
    write(input) {
      events.push(/** @type {string} */ (input.eventType));
      return input;
    },
    close() {
      closed = true;
    },
    events,
    isClosed() {
      return closed;
    },
  };
}

test('the committed extension digest matches the adapter entrypoint bytes', () => {
  assert.equal(
    readFileSync(
      fileURLToPath(new URL('../../fixtures/host-adapter/pi-extension.sha256', import.meta.url)),
      'utf8',
    ).trim(),
    EXTENSION_DIGEST,
  );
});

test('adapter environment is closed and rejects caller identity overrides', () => {
  const valid = readAdapterEnvironment(adapterEnvironment());
  assert.equal(valid.host, 'pi');
  assert.equal(valid.kernelBackend, 'quickjs');
  assert.equal(valid.hostEvidenceFile, null);
  assert.equal(valid.quarantineFile, join(PACK_ROOT, 'quarantine.json'));
  const evidenceFile = join(PACK_ROOT, 'host-evidence.jsonl');
  assert.equal(
    readAdapterEnvironment(adapterEnvironment({ TONO_HOST_EVIDENCE_FILE: evidenceFile }))
      .hostEvidenceFile,
    evidenceFile,
  );

  const missingQuarantine = Object.fromEntries(
    Object.entries(adapterEnvironment()).filter(([key]) => key !== 'TONO_QUARANTINE_FILE'),
  );
  for (const broken of [
    adapterEnvironment({ TONO_HOST: 'dsh' }),
    adapterEnvironment({ TONO_LAUNCH_MODE: 'direct' }),
    adapterEnvironment({ TONO_KERNEL_BACKEND: 'node-vm' }),
    adapterEnvironment({ TONO_CALLER_INSTANCE: '1' }),
    adapterEnvironment({ TONO_POLICY_DIGEST: 'not-a-digest' }),
    adapterEnvironment({ TONO_KERNEL_BACKEND: 'wasmtime' }),
    adapterEnvironment({ TONO_KERNEL_DAEMON: '/tmp/daemon' }),
    adapterEnvironment({ TONO_HOST_EVIDENCE_FILE: 'relative/evidence.jsonl' }),
    adapterEnvironment({ TONO_HOST_EVIDENCE_FILE: '' }),
    adapterEnvironment({ TONO_QUARANTINE_FILE: 'relative/quarantine.json' }),
    adapterEnvironment({ TONO_QUARANTINE_FILE: '' }),
    missingQuarantine,
  ]) {
    assert.throws(
      () => readAdapterEnvironment(broken),
      (error) => error instanceof SchemaError && error.stage === 'policy',
    );
  }
});

test('adapter config binds adapter bytes, policy bytes, and backend', () => {
  const config = loadAdapterConfig({
    env: adapterEnvironment(),
    adapterBytes: EXTENSION_BYTES,
    backendFactory: () => createQuickJSBackend({ persistent: true }),
  });
  assert.equal(config.policy.policyDigest, POLICY_DIGEST);
  assert.equal(config.adapterDigest, EXTENSION_DIGEST);
  assert.throws(
    () =>
      loadAdapterConfig({
        env: adapterEnvironment({ TONO_ADAPTER_DIGEST: 'f'.repeat(64) }),
        adapterBytes: EXTENSION_BYTES,
        backendFactory: () => createQuickJSBackend({ persistent: true }),
      }),
    /must equal the wrapper-owned adapter digest/,
  );
});

test('adapter boots the guest, registers only approved tools, and disposes on shutdown', async () => {
  const pi = createFakePi();
  const trace = createFakeTrace();
  const config = loadAdapterConfig({
    env: adapterEnvironment(),
    adapterBytes: EXTENSION_BYTES,
    backendFactory: () => createQuickJSBackend({ persistent: true }),
  });
  const handle = await activatePiAdapter({ pi, config, trace: /** @type {never} */ (trace) });
  assert.deepEqual(trace.events, ['adapter_import']);
  assert.deepEqual(pi.getTools(), []);

  await pi.invoke('session_start');
  assert.deepEqual(
    pi.getTools().map((tool) => tool.name),
    ['kernel_echo'],
  );
  assert.equal(handle.policyDigest, POLICY_DIGEST);
  assert.deepEqual(trace.events, ['adapter_import', 'membrane_ready']);

  const tool =
    /** @type {{ execute: (id: string, params: unknown) => Promise<Record<string, unknown>> }} */ (
      pi.getTools()[0]
    );
  const result = await tool.execute('call-1', { value: 'hello' });
  assert.equal(result.isError, undefined);
  assert.deepEqual(result.content, [
    { type: 'text', text: '{"name":"kernel_echo","value":"hello"}' },
  ]);

  await pi.invoke('session_shutdown');
  assert.deepEqual(trace.events, ['adapter_import', 'membrane_ready', 'adapter_dispose']);
  const snapshot = handle.snapshot();
  assert.ok(snapshot !== null);
  assert.equal(snapshot.state, 'disposed');
  assert.equal(handle.policyDigest, POLICY_DIGEST);
});

test('adapter refuses a tool-name collision before registering any tool', async () => {
  const pi = createFakePi([{ name: 'kernel_echo' }]);
  const trace = createFakeTrace();
  const config = loadAdapterConfig({
    env: adapterEnvironment(),
    adapterBytes: EXTENSION_BYTES,
    backendFactory: () => createQuickJSBackend({ persistent: true }),
  });
  await activatePiAdapter({ pi, config, trace: /** @type {never} */ (trace) });
  await assert.rejects(
    async () => pi.invoke('session_start'),
    /must not collide with an existing pi tool/,
  );
  assert.deepEqual(pi.getTools(), []);
  assert.ok(trace.events.includes('adapter_dispose'));
});

test('adapter writes epoched ready and clean disposal evidence across activations', async () => {
  const runRoot = mkdtempSync(join(tmpdir(), 'tono-adapter-evidence-'));
  try {
    const evidenceFile = join(runRoot, 'host-evidence.jsonl');
    const runId = `v1:${randomUUID()}`;
    const makeConfig = () =>
      loadAdapterConfig({
        env: adapterEnvironment({
          TONO_RUN_ID: runId,
          TONO_HOST_EVIDENCE_FILE: evidenceFile,
        }),
        adapterBytes: EXTENSION_BYTES,
        backendFactory: () => createQuickJSBackend({ persistent: true }),
      });

    const firstPi = createFakePi([{ name: 'read' }]);
    const first = await activatePiAdapter({
      pi: firstPi,
      config: makeConfig(),
      trace: /** @type {never} */ (createFakeTrace()),
    });
    await firstPi.invoke('session_start');
    await firstPi.invoke('session_shutdown');
    assert.equal(first.snapshot()?.state, 'disposed');

    const secondPi = createFakePi([{ name: 'read' }]);
    const second = await activatePiAdapter({
      pi: secondPi,
      config: makeConfig(),
      trace: /** @type {never} */ (createFakeTrace()),
    });
    await secondPi.invoke('session_start');
    await secondPi.invoke('session_shutdown');
    assert.equal(second.snapshot()?.state, 'disposed');

    const { records, nextEpoch } = readHostEvidenceFile(evidenceFile);
    assert.equal(nextEpoch, 3);
    assert.deepEqual(
      records.map((record) => `${String(record.event)}:${String(record.instanceEpoch)}`),
      ['host_ready:1', 'host_dispose:1', 'host_ready:2', 'host_dispose:2'],
    );
    assert.deepEqual(records[0].existingToolNames, ['read']);
    assert.deepEqual(records[0].registeredToolNames, ['kernel_echo']);
    assert.deepEqual(records[2].existingToolNames, ['read']);
    for (const record of records.filter((entry) => entry.event === 'host_dispose')) {
      assert.equal(record.runId, runId);
      assert.equal(record.exitObserved, true);
      assert.equal(record.retainedResources, 0);
      assert.deepEqual(record.finalRegistrations, []);
      assert.equal(record.trapClass, null);
    }
  } finally {
    rmSync(runRoot, { recursive: true, force: true });
  }
});

test('a stale tool collision cannot emit a successful reloaded readiness record', async () => {
  const runRoot = mkdtempSync(join(tmpdir(), 'tono-adapter-stale-evidence-'));
  try {
    const evidenceFile = join(runRoot, 'host-evidence.jsonl');
    const runId = `v1:${randomUUID()}`;
    const makeConfig = () =>
      loadAdapterConfig({
        env: adapterEnvironment({
          TONO_RUN_ID: runId,
          TONO_HOST_EVIDENCE_FILE: evidenceFile,
        }),
        adapterBytes: EXTENSION_BYTES,
        backendFactory: () => createQuickJSBackend({ persistent: true }),
      });
    const firstPi = createFakePi();
    await activatePiAdapter({
      pi: firstPi,
      config: makeConfig(),
      trace: /** @type {never} */ (createFakeTrace()),
    });
    await firstPi.invoke('session_start');
    await firstPi.invoke('session_shutdown');

    const stalePi = createFakePi([{ name: 'kernel_echo' }]);
    await activatePiAdapter({
      pi: stalePi,
      config: makeConfig(),
      trace: /** @type {never} */ (createFakeTrace()),
    });
    await assert.rejects(
      async () => stalePi.invoke('session_start'),
      /must not collide with an existing pi tool/,
    );
    assert.deepEqual(stalePi.getTools(), []);
    const { records } = readHostEvidenceFile(evidenceFile);
    assert.deepEqual(
      records.map((record) => `${String(record.event)}:${String(record.instanceEpoch)}`),
      ['host_ready:1', 'host_dispose:1', 'host_tool_denied:2', 'host_dispose:2'],
    );
    assert.deepEqual(
      /** @type {Array<{ scope: string, code: string }>} */ (records[2].denials).map(
        ({ scope, code }) => ({ scope, code }),
      ),
      [{ scope: 'tools.register kernel_echo', code: 'E_TOOL_OWNERSHIP' }],
    );
  } finally {
    rmSync(runRoot, { recursive: true, force: true });
  }
});

test('malformed host evidence fails before adapter handlers or guests start', async () => {
  const runRoot = mkdtempSync(join(tmpdir(), 'tono-adapter-malformed-evidence-'));
  try {
    const evidenceFile = join(runRoot, 'host-evidence.jsonl');
    writeFileSync(evidenceFile, '{"schema":', 'utf8');
    const pi = createFakePi();
    const trace = createFakeTrace();
    const config = loadAdapterConfig({
      env: adapterEnvironment({ TONO_HOST_EVIDENCE_FILE: evidenceFile }),
      adapterBytes: EXTENSION_BYTES,
      backendFactory: () => createQuickJSBackend({ persistent: true }),
    });
    await assert.rejects(
      async () => activatePiAdapter({ pi, config, trace: /** @type {never} */ (trace) }),
      /not valid JSON/,
    );
    assert.equal(pi.getHandler('session_start'), undefined);
    assert.equal(pi.getHandler('session_shutdown'), undefined);
    assert.deepEqual(trace.events, ['adapter_import']);
  } finally {
    rmSync(runRoot, { recursive: true, force: true });
  }
});

test('malformed host evidence closes an owned trace writer before rejecting', async () => {
  const runRoot = mkdtempSync(join(tmpdir(), 'tono-adapter-malformed-owned-trace-'));
  try {
    const evidenceFile = join(runRoot, 'host-evidence.jsonl');
    const traceFile = join(runRoot, 'trace.jsonl');
    const renamedTraceFile = join(runRoot, 'trace-renamed.jsonl');
    writeFileSync(evidenceFile, '{"schema":', 'utf8');
    const pi = createFakePi();
    const config = loadAdapterConfig({
      env: adapterEnvironment({
        TONO_HOST_EVIDENCE_FILE: evidenceFile,
        TONO_TRACE_FILE: traceFile,
      }),
      adapterBytes: EXTENSION_BYTES,
      backendFactory: () => createQuickJSBackend({ persistent: true }),
    });
    await assert.rejects(async () => activatePiAdapter({ pi, config }), /not valid JSON/);

    const lines = readFileSync(traceFile, 'utf8').trim().split('\n');
    assert.equal(lines.length, 1);
    assert.equal(JSON.parse(lines[0]).eventType, 'adapter_import');
    // On Windows, renaming an open file fails. A successful rename proves the owned
    // writer was closed on the failure path; other platforms also allow this operation.
    renameSync(traceFile, renamedTraceFile);
    assert.equal(pi.getHandler('session_start'), undefined);
  } finally {
    rmSync(runRoot, { recursive: true, force: true });
  }
});

test('a stale execute closure is denied after disposal while later epochs still work', async () => {
  const runRoot = mkdtempSync(join(tmpdir(), 'tono-adapter-stale-execute-'));
  try {
    const evidenceFile = join(runRoot, 'host-evidence.jsonl');
    const runId = `v1:${randomUUID()}`;
    const makeConfig = () =>
      loadAdapterConfig({
        env: adapterEnvironment({
          TONO_RUN_ID: runId,
          TONO_HOST_EVIDENCE_FILE: evidenceFile,
        }),
        adapterBytes: EXTENSION_BYTES,
        backendFactory: () => createQuickJSBackend({ persistent: true }),
      });
    const execute = async (
      /** @type {{ execute: (id: string, params: unknown) => Promise<Record<string, unknown>> }} */ tool,
    ) => tool.execute('stale-call', { value: 'hello' });

    const firstPi = createFakePi();
    await activatePiAdapter({
      pi: firstPi,
      config: makeConfig(),
      trace: /** @type {never} */ (createFakeTrace()),
    });
    await firstPi.invoke('session_start');
    const firstTool =
      /** @type {{ execute: (id: string, params: unknown) => Promise<Record<string, unknown>> }} */ (
        firstPi.getTools()[0]
      );
    const firstResult = await firstTool.execute('first-call', { value: 'hello' });
    assert.deepEqual(firstResult.content, [
      { type: 'text', text: '{"name":"kernel_echo","value":"hello"}' },
    ]);
    await firstPi.invoke('session_shutdown');

    const secondPi = createFakePi();
    await activatePiAdapter({
      pi: secondPi,
      config: makeConfig(),
      trace: /** @type {never} */ (createFakeTrace()),
    });
    await secondPi.invoke('session_start');
    const staleResult = await execute(firstTool);
    assert.equal(staleResult.isError, true);
    assert.match(
      String(/** @type {Array<{ text?: unknown }>} */ (staleResult.content)[0].text),
      /^membrane tool call denied:/,
    );
    const secondTool =
      /** @type {{ execute: (id: string, params: unknown) => Promise<Record<string, unknown>> }} */ (
        secondPi.getTools()[0]
      );
    const secondResult = await secondTool.execute('second-call', { value: 'hello' });
    assert.deepEqual(secondResult.content, [
      { type: 'text', text: '{"name":"kernel_echo","value":"hello"}' },
    ]);
    await secondPi.invoke('session_shutdown');

    const thirdPi = createFakePi();
    await activatePiAdapter({
      pi: thirdPi,
      config: makeConfig(),
      trace: /** @type {never} */ (createFakeTrace()),
    });
    await thirdPi.invoke('session_start');
    await thirdPi.invoke('session_shutdown');

    const { records, nextEpoch } = readHostEvidenceFile(evidenceFile);
    assert.equal(nextEpoch, 4);
    assert.deepEqual(
      records.map((record) => `${String(record.event)}:${String(record.instanceEpoch)}`),
      [
        'host_ready:1',
        'host_dispose:1',
        'host_ready:2',
        'host_dispose:2',
        'host_ready:3',
        'host_dispose:3',
      ],
    );
    for (const record of records.filter((entry) => entry.event === 'host_dispose')) {
      assert.equal(record.exitObserved, true);
      assert.equal(record.retainedResources, 0);
      assert.deepEqual(record.finalRegistrations, []);
      assert.equal(record.trapClass, null);
    }
  } finally {
    rmSync(runRoot, { recursive: true, force: true });
  }
});

test('malformed evidence before a later activation emits no new readiness record', async () => {
  const runRoot = mkdtempSync(join(tmpdir(), 'tono-adapter-later-malformed-evidence-'));
  try {
    const evidenceFile = join(runRoot, 'host-evidence.jsonl');
    const runId = `v1:${randomUUID()}`;
    const makeConfig = () =>
      loadAdapterConfig({
        env: adapterEnvironment({
          TONO_RUN_ID: runId,
          TONO_HOST_EVIDENCE_FILE: evidenceFile,
        }),
        adapterBytes: EXTENSION_BYTES,
        backendFactory: () => createQuickJSBackend({ persistent: true }),
      });
    const firstPi = createFakePi();
    await activatePiAdapter({
      pi: firstPi,
      config: makeConfig(),
      trace: /** @type {never} */ (createFakeTrace()),
    });
    await firstPi.invoke('session_start');
    await firstPi.invoke('session_shutdown');

    writeFileSync(evidenceFile, '{"schema":', 'utf8');
    const secondPi = createFakePi();
    const secondTrace = createFakeTrace();
    await assert.rejects(
      async () =>
        activatePiAdapter({
          pi: secondPi,
          config: makeConfig(),
          trace: /** @type {never} */ (secondTrace),
        }),
      /not valid JSON/,
    );
    assert.equal(secondPi.getHandler('session_start'), undefined);
    assert.deepEqual(secondTrace.events, ['adapter_import']);
    assert.equal(readFileSync(evidenceFile, 'utf8'), '{"schema":');
  } finally {
    rmSync(runRoot, { recursive: true, force: true });
  }
});

test('host evidence write failures reject activation and still dispose the supervisor', async () => {
  const runRoot = mkdtempSync(join(tmpdir(), 'tono-adapter-write-evidence-'));
  try {
    const evidenceFile = join(runRoot, 'host-evidence.jsonl');
    const pi = createFakePi();
    const trace = createFakeTrace();
    const config = loadAdapterConfig({
      env: adapterEnvironment({ TONO_HOST_EVIDENCE_FILE: evidenceFile }),
      adapterBytes: EXTENSION_BYTES,
      backendFactory: () => createQuickJSBackend({ persistent: true }),
    });
    const handle = await activatePiAdapter({ pi, config, trace: /** @type {never} */ (trace) });
    mkdirSync(evidenceFile);
    await assert.rejects(async () => pi.invoke('session_start'));
    assert.ok(trace.events.includes('adapter_dispose'));
    assert.equal(handle.snapshot()?.state, 'disposed');
  } finally {
    rmSync(runRoot, { recursive: true, force: true });
  }
});

test('shutdown during backend startup prevents readiness and tool registration', async () => {
  const pi = createFakePi();
  const trace = createFakeTrace();
  const backend = createFakeBackend({
    requests: [
      JSON.stringify({
        frame: 'membrane.kernel.v1',
        method: 'capability.request',
        params: {
          capability: 'tools',
          target: 'kernel_echo',
          pluginId: 'host-adapter-fixture',
          instanceEpoch: 1,
        },
      }),
      JSON.stringify({
        frame: 'membrane.kernel.v1',
        method: 'tool.register',
        params: {
          registrations: [
            {
              name: 'kernel_echo',
              description: 'fixture echo tool',
              parameters: { type: 'object' },
              pluginId: 'host-adapter-fixture',
              instanceEpoch: 1,
            },
          ],
        },
      }),
    ],
  });
  const originalStart = backend.start;
  backend.start = async (value) => {
    await new Promise((resolve) => setTimeout(resolve, 50));
    return originalStart(value);
  };
  const config = loadAdapterConfig({
    env: adapterEnvironment(),
    adapterBytes: EXTENSION_BYTES,
    backendFactory: () => backend,
  });
  const handle = await activatePiAdapter({ pi, config, trace: /** @type {never} */ (trace) });

  const starting = /** @type {Promise<void>} */ (pi.invoke('session_start'));
  await new Promise((resolve) => setTimeout(resolve, 10));
  await pi.invoke('session_shutdown');
  await assert.rejects(starting, /disposal/);

  assert.deepEqual(pi.getTools(), []);
  assert.deepEqual(trace.events, ['adapter_import', 'adapter_dispose']);
  assert.equal(handle.snapshot()?.state, 'disposed');
  assert.equal(backend.getDisposeCalls(), 1);
});

test('shutdown during the guest run prevents readiness, registration, and leaks', async () => {
  const pi = createFakePi();
  const trace = createFakeTrace();
  const backend = createFakeBackend({
    requests: [
      JSON.stringify({
        frame: 'membrane.kernel.v1',
        method: 'capability.request',
        params: {
          capability: 'tools',
          target: 'kernel_echo',
          pluginId: 'host-adapter-fixture',
          instanceEpoch: 1,
        },
      }),
      JSON.stringify({
        frame: 'membrane.kernel.v1',
        method: 'tool.register',
        params: {
          registrations: [
            {
              name: 'kernel_echo',
              description: 'fixture echo tool',
              parameters: { type: 'object' },
              pluginId: 'host-adapter-fixture',
              instanceEpoch: 1,
            },
          ],
        },
      }),
    ],
  });
  // Gate the backend's run phase so shutdown lands while the guest boot is in flight.
  /** @type {{ release?: () => void }} */
  const gate = {};
  const originalRun = backend.run;
  backend.run = () =>
    new Promise((resolve) => {
      gate.release = () => {
        resolve(originalRun.call(backend));
      };
    });
  const config = loadAdapterConfig({
    env: adapterEnvironment(),
    adapterBytes: EXTENSION_BYTES,
    backendFactory: () => backend,
  });
  const handle = await activatePiAdapter({ pi, config, trace: /** @type {never} */ (trace) });

  const starting = /** @type {Promise<void>} */ (pi.invoke('session_start'));
  await new Promise((resolve) => setTimeout(resolve, 10));
  await pi.invoke('session_shutdown');
  gate.release?.();
  await assert.rejects(starting, /disposal/);

  assert.deepEqual(pi.getTools(), []);
  assert.deepEqual(trace.events, ['adapter_import', 'adapter_dispose']);
  assert.equal(handle.snapshot()?.state, 'disposed');
  assert.equal(backend.getDisposeCalls(), 1);
});

test('a partial pi registration failure records only successful registrations and denies the retained closure', async () => {
  const runRoot = mkdtempSync(join(tmpdir(), 'tono-adapter-partial-registration-'));
  try {
    const evidenceFile = join(runRoot, 'host-evidence.jsonl');
    const pi = createFakePi([], { failOnRegistrationIndex: 1 });
    const trace = createFakeTrace();
    /** @param {string} name */
    const registrationRequest = (name) =>
      JSON.stringify({
        frame: 'membrane.kernel.v1',
        method: 'tool.register',
        params: {
          registrations: [
            {
              name,
              description: `${name} fixture tool`,
              parameters: { type: 'object' },
              pluginId: 'host-adapter-fixture',
              instanceEpoch: 1,
            },
          ],
        },
      });
    const backend = createFakeBackend({
      requests: [registrationRequest('kernel_echo'), registrationRequest('kernel_sibling')],
    });
    const baseConfig = loadAdapterConfig({
      env: adapterEnvironment({ TONO_HOST_EVIDENCE_FILE: evidenceFile }),
      adapterBytes: EXTENSION_BYTES,
      backendFactory: () => backend,
    });
    const config = /** @type {ReturnType<typeof loadAdapterConfig>} */ ({
      ...baseConfig,
      policy: {
        ...baseConfig.policy,
        capabilities: {
          ...baseConfig.policy.capabilities,
          tools: {
            register: ['kernel_echo', 'kernel_sibling'],
            allowOverrideBuiltins: false,
          },
        },
      },
    });
    const handle = await activatePiAdapter({
      pi,
      config,
      trace: /** @type {never} */ (trace),
    });

    await assert.rejects(async () => pi.invoke('session_start'), /fake pi registration failed/);
    assert.deepEqual(
      pi.getTools().map((tool) => tool.name),
      ['kernel_echo'],
    );
    assert.equal(trace.events.includes('membrane_ready'), false);
    const retainedTool =
      /** @type {{ execute: (id: string, params: unknown) => Promise<Record<string, unknown>> }} */ (
        pi.getTools()[0]
      );
    const denied = await retainedTool.execute('partial-call', { value: 'hello' });
    assert.equal(denied.isError, true);
    const { records } = readHostEvidenceFile(evidenceFile);
    assert.deepEqual(
      records.map((record) => record.event),
      ['host_dispose'],
    );
    assert.deepEqual(records[0].registeredToolNames, ['kernel_echo']);
    assert.equal(handle.snapshot()?.state, 'disposed');
  } finally {
    rmSync(runRoot, { recursive: true, force: true });
  }
});
