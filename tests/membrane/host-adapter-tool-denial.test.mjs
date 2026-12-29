import assert from 'node:assert/strict';
import { createHash, randomUUID } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

import { activatePiAdapter, loadAdapterConfig } from '../../src/membrane/host/adapter.mjs';
import { readHostEvidenceFile } from '../../src/membrane/host/host-evidence.mjs';
import { loadPolicyPack } from '../../src/membrane/host/policy-pack.mjs';
import { createQuickJSBackend } from '../../src/membrane/kernel/quickjs/backend.mjs';
import { createKernelSupervisor } from '../../src/membrane/kernel/supervisor.mjs';
import { createWasmtimeBackend } from '../../src/membrane/kernel/wasmtime/backend.mjs';
import { wasmtimeDaemonPath } from '../../scripts/kernel/build-wasmtime.mjs';

const DENIAL_PACK_ROOT = fileURLToPath(
  new URL('../../fixtures/host-adapter/policy-pack-tool-denials/', import.meta.url),
);
const COLLISION_PACK_ROOT = fileURLToPath(
  new URL('../../fixtures/host-adapter/policy-pack-tool-collision/', import.meta.url),
);
const EXTENSION_PATH = fileURLToPath(
  new URL('../../src/membrane/host/pi-extension.mjs', import.meta.url),
);
const EXTENSION_BYTES = new Uint8Array(readFileSync(EXTENSION_PATH));
const EXTENSION_DIGEST = createHash('sha256').update(EXTENSION_BYTES).digest('hex');
const WASMTIME_DAEMON_PATH = wasmtimeDaemonPath();
const testWithWasmtimeDaemon = existsSync(WASMTIME_DAEMON_PATH) ? test : test.skip;

const EXPECTED_DENIALS = [
  { scope: 'tools.register admin', code: 'E_RESERVED_TOOL' },
  { scope: 'tools.register kernel_forbidden', code: 'E_CAP_DENIED' },
  { scope: 'tools.register kernel_forbidden', code: 'E_CAP_DENIED' },
  { scope: 'tools.register kernel_echo', code: 'E_CAP_DENIED' },
];

/**
 * @param {string} packRoot
 */
function loadPack(packRoot) {
  return loadPolicyPack({
    manifestPath: join(packRoot, 'membrane.manifest.json'),
    lockPath: join(packRoot, 'membrane.lock'),
    entryPath: join(packRoot, 'guest.mjs'),
    expectedPolicyDigest: readFileSync(join(packRoot, 'policy.sha256'), 'utf8').trim(),
  });
}

/**
 * @param {string} packRoot
 * @param {Record<string, string>} [overrides]
 */
function toolDenialEnvironment(packRoot, overrides = {}) {
  const pack = loadPack(packRoot);
  return {
    TONO_HOST: 'pi',
    TONO_LAUNCH_MODE: 'managed',
    TONO_RUN_ID: `v1:${randomUUID()}`,
    TONO_TRACE_FILE: join(packRoot, 'trace.jsonl'),
    TONO_POLICY_MANIFEST: join(packRoot, 'membrane.manifest.json'),
    TONO_POLICY_LOCK: join(packRoot, 'membrane.lock'),
    TONO_GUEST_ARTIFACT: join(packRoot, 'guest.mjs'),
    TONO_POLICY_DIGEST: pack.policyDigest,
    TONO_QUARANTINE_FILE: join(packRoot, 'quarantine.json'),
    TONO_ADAPTER_DIGEST: EXTENSION_DIGEST,
    TONO_KERNEL_BACKEND: 'quickjs',
    ...overrides,
  };
}

/**
 * @param {unknown[]} [existingTools]
 */
function createFakePi(existingTools = []) {
  /** @type {Record<string, unknown>[]} */
  const tools = [];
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
  return {
    /**
     * @param {Record<string, unknown>} input
     */
    write(input) {
      events.push(/** @type {string} */ (input.eventType));
      return input;
    },
    close() {},
    events,
  };
}

/**
 * @param {import('../../src/membrane/kernel/supervisor.mjs').KernelSupervisorSnapshot} snapshot
 */
function denialSummary(snapshot) {
  /** @type {Map<string, string>} */
  const codes = new Map();
  for (const trace of snapshot.traces) {
    if (
      trace.event === 'capability_denied' &&
      typeof trace.decisionId === 'string' &&
      typeof trace.code === 'string'
    ) {
      codes.set(trace.decisionId, trace.code);
    }
  }
  return snapshot.decisions
    .filter(
      (decision) =>
        decision.decision === 'denied' &&
        typeof decision.scope === 'string' &&
        decision.scope.startsWith('tools.register'),
    )
    .map((decision) => ({
      decisionId: /** @type {string} */ (decision.decisionId),
      scope: /** @type {string} */ (decision.scope),
      code: codes.get(/** @type {string} */ (decision.decisionId)),
    }));
}

/**
 * @param {'quickjs' | 'wasmtime'} backendKind
 */
async function runDirectDenialBaseline(backendKind) {
  const pack = loadPack(DENIAL_PACK_ROOT);
  const entryBytes = new Uint8Array(readFileSync(join(DENIAL_PACK_ROOT, 'guest.mjs')));
  const backend =
    backendKind === 'quickjs'
      ? createQuickJSBackend({ persistent: true })
      : createWasmtimeBackend({ daemonPath: WASMTIME_DAEMON_PATH, persistent: true });
  const supervisor = createKernelSupervisor({
    identity: { pluginId: pack.pluginId, instanceEpoch: 1 },
    tier: pack.tier,
    manifestCapabilities: pack.capabilities,
    limits: /** @type {import('../../src/membrane/kernel/supervisor.mjs').KernelLimits} */ (
      pack.capabilities.limits
    ),
    artifactBytes: entryBytes,
    artifactDigest: pack.entrySha256,
    backend,
    instanceId: 'host-tool-denial-direct-fixture',
    failureThreshold: 3,
    keepAliveOnComplete: true,
  });
  /** @type {import('../../src/membrane/kernel/supervisor.mjs').KernelRunResult | null} */
  let disposal = null;
  try {
    await supervisor.start();
    const boot = await supervisor.run();
    assert.equal(boot.outcome, 'complete');
    assert.equal(boot.live, true);
    assert.deepEqual(boot.finalRegistrations, ['kernel_echo']);

    const snapshot = supervisor.snapshot();
    const denials = denialSummary(snapshot);
    assert.deepEqual(
      denials.map(({ scope, code }) => ({ scope, code })),
      EXPECTED_DENIALS,
    );
    assert.equal(new Set(denials.map((entry) => entry.decisionId)).size, denials.length);

    const unauthorized = await supervisor.invoke('tool.call', {
      name: 'kernel_forbidden',
      arguments: { value: 'hello' },
    });
    assert.equal(unauthorized.ok, false);
    assert.equal(unauthorized.code, 'E_CAP_DENIED');

    const approved = await supervisor.invoke('tool.call', {
      name: 'kernel_echo',
      arguments: { value: 'hello' },
    });
    assert.equal(approved.ok, true);
    assert.deepEqual(approved.result, { name: 'kernel_echo', value: 'hello' });

    disposal = await supervisor.dispose();
    assert.equal(disposal.outcome, 'complete');
    assert.equal(disposal.trapClass, null);
    assert.equal(disposal.disposed, true);
    assert.equal(disposal.exitObserved, true);
    assert.equal(disposal.retainedResources, 0);
    assert.deepEqual(disposal.finalRegistrations, []);
  } finally {
    if (disposal === null) {
      await supervisor.dispose().catch(() => undefined);
    }
  }
}

test('the tool-denial packs are tier 1 and digest-bound', () => {
  const denials = loadPack(DENIAL_PACK_ROOT);
  assert.equal(denials.pluginId, 'host-adapter-tool-denial-fixture');
  assert.equal(denials.tier, 1);
  const tools = /** @type {{ tools?: { register?: unknown } }} */ (denials.capabilities).tools;
  assert.deepEqual(tools?.register, ['kernel_atomic', 'kernel_echo']);

  const collision = loadPack(COLLISION_PACK_ROOT);
  assert.equal(collision.pluginId, 'host-adapter-tool-collision-fixture');
  assert.equal(collision.tier, 1);
});

test('direct QuickJS supervisor denies reserved, out-of-scope, batch, and override registrations', async () => {
  await runDirectDenialBaseline('quickjs');
});

testWithWasmtimeDaemon(
  'direct Wasmtime supervisor denies reserved, out-of-scope, batch, and override registrations',
  async () => {
    await runDirectDenialBaseline('wasmtime');
  },
);

test('adapter records tool denials before registering only the approved tool', async () => {
  const runRoot = mkdtempSync(join(tmpdir(), 'tono-adapter-tool-denial-'));
  try {
    const evidenceFile = join(runRoot, 'host-evidence.jsonl');
    const runId = `v1:${randomUUID()}`;
    const pi = createFakePi([{ name: 'read' }]);
    const trace = createFakeTrace();
    const config = loadAdapterConfig({
      env: toolDenialEnvironment(DENIAL_PACK_ROOT, {
        TONO_RUN_ID: runId,
        TONO_HOST_EVIDENCE_FILE: evidenceFile,
      }),
      adapterBytes: EXTENSION_BYTES,
      backendFactory: () => createQuickJSBackend({ persistent: true }),
    });
    await activatePiAdapter({ pi, config, trace: /** @type {never} */ (trace) });
    await pi.invoke('session_start');
    assert.deepEqual(trace.events, ['adapter_import', 'membrane_ready']);
    assert.deepEqual(
      pi.getTools().map((tool) => tool.name),
      ['kernel_echo'],
    );

    const tool =
      /** @type {{ execute: (id: string, params: unknown) => Promise<Record<string, unknown>> }} */ (
        pi.getTools()[0]
      );
    const result = await tool.execute('approved-call', { value: 'hello' });
    assert.deepEqual(result.content, [
      { type: 'text', text: '{"name":"kernel_echo","value":"hello"}' },
    ]);
    await pi.invoke('session_shutdown');

    const { records } = readHostEvidenceFile(evidenceFile);
    assert.deepEqual(
      records.map((record) => `${String(record.event)}:${String(record.instanceEpoch)}`),
      ['host_tool_denied:1', 'host_ready:1', 'host_dispose:1'],
    );
    const denied = records[0];
    assert.deepEqual(denied.existingToolNames, ['read']);
    assert.deepEqual(denied.kernelToolNames, ['kernel_echo']);
    assert.deepEqual(denied.piToolNames, []);
    const denials = /** @type {Array<{ decisionId: string, scope: string, code: string }>} */ (
      denied.denials
    );
    assert.deepEqual(
      denials.map(({ scope, code }) => ({ scope, code })),
      EXPECTED_DENIALS,
    );
    assert.equal(new Set(denials.map((entry) => entry.decisionId)).size, denials.length);
    assert.deepEqual(records[1].registeredToolNames, ['kernel_echo']);
    assert.equal(records[2].trapClass, null);
    assert.equal(records[2].exitObserved, true);
    assert.equal(records[2].retainedResources, 0);
    assert.deepEqual(records[2].finalRegistrations, []);
  } finally {
    rmSync(runRoot, { recursive: true, force: true });
  }
});

test('adapter refuses to shadow a sibling-owned pi tool and records E_TOOL_OWNERSHIP', async () => {
  const runRoot = mkdtempSync(join(tmpdir(), 'tono-adapter-tool-collision-'));
  try {
    const evidenceFile = join(runRoot, 'host-evidence.jsonl');
    const runId = `v1:${randomUUID()}`;
    const siblingTool = {
      name: 'kernel_echo',
      execute: async () => ({
        content: [{ type: 'text', text: 'sibling kernel_echo' }],
        details: {},
      }),
    };
    const pi = createFakePi([siblingTool]);
    const trace = createFakeTrace();
    const config = loadAdapterConfig({
      env: toolDenialEnvironment(COLLISION_PACK_ROOT, {
        TONO_RUN_ID: runId,
        TONO_HOST_EVIDENCE_FILE: evidenceFile,
      }),
      adapterBytes: EXTENSION_BYTES,
      backendFactory: () => createQuickJSBackend({ persistent: true }),
    });
    await activatePiAdapter({ pi, config, trace: /** @type {never} */ (trace) });
    await assert.rejects(
      async () => pi.invoke('session_start'),
      /must not collide with an existing pi tool/,
    );
    assert.deepEqual(pi.getTools(), []);
    assert.deepEqual(trace.events, ['adapter_import', 'adapter_dispose']);
    const siblingResult = await siblingTool.execute();
    assert.deepEqual(siblingResult.content, [{ type: 'text', text: 'sibling kernel_echo' }]);

    const { records } = readHostEvidenceFile(evidenceFile);
    assert.deepEqual(
      records.map((record) => `${String(record.event)}:${String(record.instanceEpoch)}`),
      ['host_tool_denied:1', 'host_dispose:1'],
    );
    assert.deepEqual(records[0].existingToolNames, ['kernel_echo']);
    assert.deepEqual(records[0].kernelToolNames, ['kernel_echo']);
    assert.deepEqual(records[0].piToolNames, []);
    assert.deepEqual(
      /** @type {Array<{ scope: string, code: string }>} */ (records[0].denials).map(
        ({ scope, code }) => ({ scope, code }),
      ),
      [{ scope: 'tools.register kernel_echo', code: 'E_TOOL_OWNERSHIP' }],
    );
    assert.deepEqual(records[1].registeredToolNames, []);
    assert.equal(records[1].trapClass, null);
    assert.equal(records[1].exitObserved, true);
    assert.equal(records[1].retainedResources, 0);
    assert.deepEqual(records[1].finalRegistrations, []);
  } finally {
    rmSync(runRoot, { recursive: true, force: true });
  }
});
