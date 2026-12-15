import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { TextEncoder } from 'node:util';
import test from 'node:test';

import { createQuickJSBackend } from '../../src/membrane/kernel/quickjs/backend.mjs';
import { createKernelSupervisor } from '../../src/membrane/kernel/supervisor.mjs';
import { KERNEL_CAPABILITIES, KERNEL_IDENTITY, KERNEL_LIMITS } from './kernel-test-helpers.mjs';

const SOURCE = new TextEncoder().encode(`
  membraneRequest('{"frame":"membrane.kernel.v1","method":"capability.request","params":{"capability":"tools","target":"kernel_echo","pluginId":"kernel-fixture","instanceEpoch":1}}');
  globalThis.membraneHandle = function (method, params) {
    return JSON.stringify({ method: method, params: JSON.parse(params) });
  };
`);
const SOURCE_DIGEST = createHash('sha256').update(SOURCE).digest('hex');

test('persistent QuickJS backend boots once and invokes the guest handler', async () => {
  /** @type {string[]} */
  const requests = [];
  const backend = createQuickJSBackend({ persistent: true });
  await backend.start({
    instanceId: 'persistent-fixture',
    pluginId: 'kernel-fixture',
    instanceEpoch: 1,
    artifactBytes: SOURCE,
    artifactDigest: SOURCE_DIGEST,
    limits: {
      memoryBytes: 8 * 1024 * 1024,
      initTimeoutMs: 5000,
      callTimeoutMs: 5000,
      fuelPerCall: 5_000_000,
      maxInflightHostCalls: 4,
    },
    onRequest: async (payload) => {
      requests.push(payload);
      return '{"decision":"granted","decisionId":"dec-0000000000000001","scope":"tools.register kernel_echo"}';
    },
  });
  const boot = await backend.run();
  assert.equal(boot.outcome, 'complete');
  assert.equal(requests.length, 1);

  const invoked = await backend.invoke('tool.echo', '{"value":"hello"}');
  assert.deepEqual(invoked, {
    ok: true,
    result: '{"method":"tool.echo","params":{"value":"hello"}}',
  });

  const disposal = await backend.dispose('test_complete');
  assert.equal(disposal.exitObserved, true);
});

test('supervisor drives a persistent QuickJS guest and sweeps it on disposal', async () => {
  const source = new TextEncoder().encode(`
    membraneRequest('{"frame":"membrane.kernel.v1","method":"capability.request","params":{"capability":"tools","target":"kernel_echo","pluginId":"kernel-fixture","instanceEpoch":1}}');
    membraneRequest('{"frame":"membrane.kernel.v1","method":"tool.register","params":{"registrations":[{"name":"kernel_echo","description":"fixture echo tool","parameters":{"type":"object"},"pluginId":"kernel-fixture","instanceEpoch":1}]}}');
    globalThis.membraneHandle = function (method, params) {
      var parsed = JSON.parse(params);
      return JSON.stringify({
        frame: 'membrane.kernel.v1',
        method: method,
        result: { name: parsed.params.name, value: parsed.params.arguments.value }
      });
    };
  `);
  const digest = createHash('sha256').update(source).digest('hex');
  const supervisor = createKernelSupervisor({
    identity: KERNEL_IDENTITY,
    tier: 1,
    manifestCapabilities: KERNEL_CAPABILITIES,
    limits: KERNEL_LIMITS,
    artifactBytes: source,
    artifactDigest: digest,
    backend: createQuickJSBackend({ persistent: true }),
    instanceId: 'persistent-supervisor-fixture',
    failureThreshold: 3,
    keepAliveOnComplete: true,
  });

  await supervisor.start();
  const boot = await supervisor.run();
  assert.equal(boot.live, true);
  assert.deepEqual(boot.finalRegistrations, ['kernel_echo']);

  const result = await supervisor.invoke('tool.call', {
    name: 'kernel_echo',
    arguments: { value: 'hello' },
  });
  assert.equal(result.ok, true);
  assert.deepEqual(result.result, { name: 'kernel_echo', value: 'hello' });

  const disposal = await supervisor.dispose();
  assert.equal(disposal.outcome, 'complete');
  assert.equal(disposal.disposed, true);
  assert.equal(disposal.exitObserved, true);
  assert.equal(disposal.retainedResources, 0);
  assert.deepEqual(disposal.finalRegistrations, []);
});

test('a fuel-exhausting persistent invocation traps as fuel and disposes cleanly', async () => {
  const source = new TextEncoder().encode(`
    membraneRequest('{"frame":"membrane.kernel.v1","method":"capability.request","params":{"capability":"tools","target":"kernel_echo","pluginId":"kernel-fixture","instanceEpoch":1}}');
    membraneRequest('{"frame":"membrane.kernel.v1","method":"tool.register","params":{"registrations":[{"name":"kernel_echo","description":"fixture echo tool","parameters":{"type":"object"},"pluginId":"kernel-fixture","instanceEpoch":1}]}}');
    globalThis.membraneHandle = function (method, params) {
      while (true) {
        // Infinite loop; the fuel budget must interrupt it.
      }
    };
  `);
  const supervisor = createKernelSupervisor({
    identity: KERNEL_IDENTITY,
    tier: 1,
    manifestCapabilities: KERNEL_CAPABILITIES,
    limits: { ...KERNEL_LIMITS, fuelPerCall: 20_000, callTimeoutMs: 5_000 },
    artifactBytes: source,
    artifactDigest: createHash('sha256').update(source).digest('hex'),
    backend: createQuickJSBackend({ persistent: true }),
    instanceId: 'persistent-fuel-fixture',
    failureThreshold: 3,
    keepAliveOnComplete: true,
  });

  await supervisor.start();
  await supervisor.run();
  const result = await supervisor.invoke('tool.call', {
    name: 'kernel_echo',
    arguments: {},
  });
  assert.equal(result.ok, false);
  assert.equal(result.code, 'E_TRAP_DESTROYED');
  assert.equal(supervisor.snapshot().state, 'disposed');
  const trap = supervisor.snapshot().traces.find((entry) => entry.event === 'guest_trap');
  assert.equal(trap?.trapClass, 'fuel');
  const afterTrap = await supervisor.invoke('tool.call', {
    name: 'kernel_echo',
    arguments: {},
  });
  assert.equal(afterTrap.code, 'E_TRAP_DESTROYED');
});

test('a non-string persistent QuickJS response traps the live instance', async () => {
  const source = new TextEncoder().encode(`
    membraneRequest('{"frame":"membrane.kernel.v1","method":"capability.request","params":{"capability":"tools","target":"kernel_echo","pluginId":"kernel-fixture","instanceEpoch":1}}');
    membraneRequest('{"frame":"membrane.kernel.v1","method":"tool.register","params":{"registrations":[{"name":"kernel_echo","description":"fixture echo tool","parameters":{"type":"object"},"pluginId":"kernel-fixture","instanceEpoch":1}]}}');
    globalThis.membraneHandle = function () { return {}; };
  `);
  const supervisor = createKernelSupervisor({
    identity: KERNEL_IDENTITY,
    tier: 1,
    manifestCapabilities: KERNEL_CAPABILITIES,
    limits: KERNEL_LIMITS,
    artifactBytes: source,
    artifactDigest: createHash('sha256').update(source).digest('hex'),
    backend: createQuickJSBackend({ persistent: true }),
    instanceId: 'persistent-malformed-response-fixture',
    failureThreshold: 3,
    keepAliveOnComplete: true,
  });

  await supervisor.start();
  await supervisor.run();
  const result = await supervisor.invoke('tool.call', {
    name: 'kernel_echo',
    arguments: {},
  });
  assert.equal(result.ok, false);
  assert.equal(result.code, 'E_TRAP_DESTROYED');
  assert.equal(supervisor.snapshot().state, 'disposed');
  const afterTrap = await supervisor.invoke('tool.call', {
    name: 'kernel_echo',
    arguments: {},
  });
  assert.equal(afterTrap.code, 'E_TRAP_DESTROYED');
  await supervisor.dispose();
});

test('persistent QuickJS invocation fails closed after disposal', async () => {
  const backend = createQuickJSBackend({ persistent: true });
  await backend.start({
    instanceId: 'persistent-disposed',
    pluginId: 'kernel-fixture',
    instanceEpoch: 1,
    artifactBytes: SOURCE,
    artifactDigest: SOURCE_DIGEST,
    limits: {
      memoryBytes: 8 * 1024 * 1024,
      initTimeoutMs: 5000,
      callTimeoutMs: 5000,
      fuelPerCall: 5_000_000,
      maxInflightHostCalls: 4,
    },
    onRequest: async () =>
      '{"decision":"granted","decisionId":"dec-0000000000000001","scope":"tools.register kernel_echo"}',
  });
  await backend.run();
  await backend.dispose('test_complete');
  assert.deepEqual(await backend.invoke('tool.echo', '{}'), {
    ok: false,
    code: 'E_TRAP_DESTROYED',
    trapClass: 'backend',
  });
});
