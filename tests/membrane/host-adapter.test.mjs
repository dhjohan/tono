import assert from 'node:assert/strict';
import { createHash, randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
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
import { createQuickJSBackend } from '../../src/membrane/kernel/quickjs/backend.mjs';
import { SchemaError } from '../../src/membrane/schema-error.mjs';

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

  for (const broken of [
    adapterEnvironment({ TONO_HOST: 'dsh' }),
    adapterEnvironment({ TONO_LAUNCH_MODE: 'direct' }),
    adapterEnvironment({ TONO_KERNEL_BACKEND: 'node-vm' }),
    adapterEnvironment({ TONO_CALLER_INSTANCE: '1' }),
    adapterEnvironment({ TONO_POLICY_DIGEST: 'not-a-digest' }),
    adapterEnvironment({ TONO_KERNEL_BACKEND: 'wasmtime' }),
    adapterEnvironment({ TONO_KERNEL_DAEMON: '/tmp/daemon' }),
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
