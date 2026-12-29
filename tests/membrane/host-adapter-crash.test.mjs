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
import {
  computeCapabilitiesDigest,
  computeManifestDigest,
} from '../../src/membrane/manifest/manifest-schema.mjs';
import { wasmtimeDaemonPath } from '../../scripts/kernel/build-wasmtime.mjs';

const PACK_ROOT = fileURLToPath(
  new URL('../../fixtures/host-adapter/policy-pack-crash/', import.meta.url),
);
const MANIFEST_PATH = join(PACK_ROOT, 'membrane.manifest.json');
const LOCK_PATH = join(PACK_ROOT, 'membrane.lock');
const ENTRY_PATH = join(PACK_ROOT, 'guest.mjs');
const POLICY_DIGEST = readFileSync(join(PACK_ROOT, 'policy.sha256'), 'utf8').trim();
const EXTENSION_PATH = fileURLToPath(
  new URL('../../src/membrane/host/pi-extension.mjs', import.meta.url),
);
const EXTENSION_BYTES = new Uint8Array(readFileSync(EXTENSION_PATH));
const EXTENSION_DIGEST = createHash('sha256').update(EXTENSION_BYTES).digest('hex');
const WASMTIME_DAEMON_PATH = wasmtimeDaemonPath();
const testWithWasmtimeDaemon = existsSync(WASMTIME_DAEMON_PATH) ? test : test.skip;

function loadCrashPack() {
  return loadPolicyPack({
    manifestPath: MANIFEST_PATH,
    lockPath: LOCK_PATH,
    entryPath: ENTRY_PATH,
    expectedPolicyDigest: POLICY_DIGEST,
  });
}

/**
 * @param {Record<string, string>} [overrides]
 */
function crashAdapterEnvironment(overrides = {}) {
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
 * @param {import('../../src/membrane/kernel/supervisor.mjs').KernelRunResult} disposal
 */
function assertCrashDisposal(disposal) {
  assert.equal(disposal.outcome, 'trap');
  assert.equal(disposal.trapClass, 'backend');
  assert.equal(disposal.disposed, true);
  assert.equal(disposal.exitObserved, true);
  assert.equal(disposal.retainedResources, 0);
  assert.deepEqual(disposal.finalRegistrations, []);
  assert.deepEqual(disposal.committedBeforeTrap, ['kernel_echo']);
  assert.ok(disposal.capabilityDecisionIds.length > 0);
}

/**
 * Direct supervisor baseline (no pi): the crash guest must boot and register before
 * its first invocation traps, and no later invocation may succeed.
 *
 * @param {'quickjs' | 'wasmtime'} backendKind
 */
async function runDirectCrashBaseline(backendKind) {
  const pack = loadCrashPack();
  const entryBytes = new Uint8Array(readFileSync(ENTRY_PATH));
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
    instanceId: 'host-crash-direct-fixture',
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
    assert.deepEqual(
      supervisor.snapshot().toolRegistrations.map((entry) => entry.name),
      ['kernel_echo'],
    );

    const first = await supervisor.invoke('tool.call', {
      name: 'kernel_echo',
      arguments: { value: 'hello' },
    });
    assert.equal(first.ok, false);
    assert.equal(first.code, 'E_TRAP_DESTROYED');

    const second = await supervisor.invoke('tool.call', {
      name: 'kernel_echo',
      arguments: { value: 'hello' },
    });
    assert.equal(second.ok, false);
    assert.equal(second.code, 'E_TRAP_DESTROYED');

    disposal = await supervisor.dispose();
    assertCrashDisposal(disposal);
  } finally {
    if (disposal === null) {
      await supervisor.dispose().catch(() => undefined);
    }
  }
  return disposal;
}

test('the committed crash policy pack is tier 1, digest-bound, and boots before it crashes', () => {
  const pack = loadCrashPack();
  assert.equal(pack.pluginId, 'host-adapter-crash-fixture');
  assert.equal(pack.tier, 1);
  assert.equal(pack.lockEntry.approvalId, 'host-adapter-crash-fixture-0001');
  assert.equal(pack.policyDigest, POLICY_DIGEST);
  const guestBytes = readFileSync(ENTRY_PATH);
  assert.equal(pack.entrySha256, createHash('sha256').update(guestBytes).digest('hex'));
  assert.equal(pack.manifestSha256, computeManifestDigest(pack.manifest));
  assert.equal(pack.capabilitiesSha256, computeCapabilitiesDigest(pack.capabilities));
  const tools = /** @type {{ tools?: { register?: unknown } }} */ (pack.capabilities).tools;
  assert.deepEqual(tools?.register, ['kernel_echo']);

  const source = guestBytes.toString('utf8');
  const handleIndex = source.indexOf('globalThis.membraneHandle');
  assert.ok(handleIndex > 0);
  assert.equal(source.slice(0, handleIndex).includes('throw'), false);
  assert.ok(source.slice(handleIndex).includes('fixture crash during approved tool invocation'));
});

test('direct QuickJS supervisor registers the crash guest before its invocation traps', async () => {
  await runDirectCrashBaseline('quickjs');
});

testWithWasmtimeDaemon(
  'direct Wasmtime supervisor registers the crash guest before its invocation traps',
  async () => {
    await runDirectCrashBaseline('wasmtime');
  },
);

test('adapter crash fencing denies the crashing epoch and the next epoch sees no stale tool', async () => {
  const runRoot = mkdtempSync(join(tmpdir(), 'tono-adapter-crash-'));
  try {
    const evidenceFile = join(runRoot, 'host-evidence.jsonl');
    const runId = `v1:${randomUUID()}`;
    const makeConfig = () =>
      loadAdapterConfig({
        env: crashAdapterEnvironment({
          TONO_RUN_ID: runId,
          TONO_HOST_EVIDENCE_FILE: evidenceFile,
        }),
        adapterBytes: EXTENSION_BYTES,
        backendFactory: () => createQuickJSBackend({ persistent: true }),
      });
    /**
     * @param {Record<string, unknown>} result
     */
    function assertDenied(result) {
      assert.equal(result.isError, true);
      const text = String(/** @type {Array<{ text?: unknown }>} */ (result.content)[0].text);
      assert.match(text, /^membrane tool call denied: E_TRAP_DESTROYED$/);
      assert.equal(text.includes('"value":"hello"'), false);
    }

    const firstPi = createFakePi([{ name: 'read' }]);
    const firstTrace = createFakeTrace();
    await activatePiAdapter({
      pi: firstPi,
      config: makeConfig(),
      trace: /** @type {never} */ (firstTrace),
    });
    await firstPi.invoke('session_start');
    assert.deepEqual(firstTrace.events, ['adapter_import', 'membrane_ready']);
    assert.deepEqual(
      firstPi.getTools().map((tool) => tool.name),
      ['kernel_echo'],
    );
    const firstTool =
      /** @type {{ execute: (id: string, params: unknown) => Promise<Record<string, unknown>> }} */ (
        firstPi.getTools()[0]
      );
    assertDenied(await firstTool.execute('crash-1', { value: 'hello' }));
    assertDenied(await firstTool.execute('crash-2', { value: 'hello' }));
    await firstPi.invoke('session_shutdown');

    const secondPi = createFakePi([{ name: 'read' }]);
    await activatePiAdapter({
      pi: secondPi,
      config: makeConfig(),
      trace: /** @type {never} */ (createFakeTrace()),
    });
    await secondPi.invoke('session_start');
    assert.deepEqual(
      secondPi.getTools().map((tool) => tool.name),
      ['kernel_echo'],
    );
    const secondTool =
      /** @type {{ execute: (id: string, params: unknown) => Promise<Record<string, unknown>> }} */ (
        secondPi.getTools()[0]
      );
    assertDenied(await secondTool.execute('crash-3', { value: 'hello' }));
    await secondPi.invoke('session_shutdown');

    // A captured execute closure from the crashed, disposed epoch can never succeed.
    assertDenied(await firstTool.execute('crash-stale', { value: 'hello' }));

    const { records, nextEpoch } = readHostEvidenceFile(evidenceFile);
    assert.equal(nextEpoch, 3);
    assert.deepEqual(
      records.map((record) => `${String(record.event)}:${String(record.instanceEpoch)}`),
      ['host_ready:1', 'host_dispose:1', 'host_ready:2', 'host_dispose:2'],
    );
    assert.deepEqual(records[0].existingToolNames, ['read']);
    assert.deepEqual(records[0].registeredToolNames, ['kernel_echo']);
    assert.deepEqual(records[2].existingToolNames, ['read']);
    assert.deepEqual(records[2].registeredToolNames, ['kernel_echo']);
    for (const record of records.filter((entry) => entry.event === 'host_dispose')) {
      assert.equal(record.runId, runId);
      assert.equal(record.pluginId, 'host-adapter-crash-fixture');
      assert.equal(record.exitObserved, true);
      assert.equal(record.retainedResources, 0);
      assert.deepEqual(record.finalRegistrations, []);
      assert.deepEqual(record.committedBeforeTrap, ['kernel_echo']);
      assert.equal(record.trapClass, 'backend');
      assert.ok(/** @type {unknown[]} */ (record.capabilityDecisionIds).length > 0);
    }
  } finally {
    rmSync(runRoot, { recursive: true, force: true });
  }
});
