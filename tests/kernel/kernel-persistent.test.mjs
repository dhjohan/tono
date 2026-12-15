import assert from 'node:assert/strict';
import test from 'node:test';

import { createKernelSupervisor } from '../../src/membrane/kernel/supervisor.mjs';
import {
  GRANT_TOOLS_REQUEST,
  KERNEL_LIMITS,
  TOOL_REGISTER_REQUEST,
  createFakeBackend,
  supervisorOptions,
} from './kernel-test-helpers.mjs';

/**
 * @param {ReturnType<typeof createFakeBackend>} backend
 */
function createPersistentSupervisor(backend) {
  return createKernelSupervisor(
    supervisorOptions({
      backend,
      keepAliveOnComplete: true,
    }),
  );
}

test('persistent supervisor keeps the booted guest live and invokes a registered tool', async () => {
  let invokeCalls = 0;
  const backend = createFakeBackend({
    requests: [GRANT_TOOLS_REQUEST, TOOL_REGISTER_REQUEST],
    onInvoke: (method, paramsJson) => {
      invokeCalls += 1;
      const payload = JSON.parse(paramsJson);
      return {
        ok: true,
        result: JSON.stringify({
          frame: 'membrane.kernel.v1',
          method,
          result: { name: payload.params.name, args: payload.params.arguments },
        }),
      };
    },
  });
  const supervisor = createPersistentSupervisor(backend);

  await supervisor.start();
  const boot = await supervisor.run();
  assert.equal(boot.outcome, 'complete');
  assert.equal(boot.live, true);
  assert.equal(boot.disposed, false);
  assert.equal(backend.isDisposed(), false);
  assert.equal(supervisor.snapshot().state, 'live');
  assert.deepEqual(
    supervisor.snapshot().toolRegistrations.map((entry) => entry.name),
    ['kernel_echo'],
  );

  const result = await supervisor.invoke('tool.call', {
    name: 'kernel_echo',
    arguments: { value: 'hello' },
  });
  assert.equal(result.ok, true);
  assert.deepEqual(result.result, {
    name: 'kernel_echo',
    args: { value: 'hello' },
  });
  assert.match(/** @type {string} */ (result.decisionId), /^dec-[0-9a-f]{16}$/);
  assert.equal(invokeCalls, 1);

  const disposal = await supervisor.dispose();
  assert.equal(disposal.outcome, 'complete');
  assert.equal(disposal.trapClass, null);
  assert.equal(disposal.disposed, true);
  assert.equal(disposal.exitObserved, true);
  assert.equal(disposal.retainedResources, 0);
  assert.deepEqual(disposal.finalRegistrations, []);
  assert.equal(backend.isDisposed(), true);

  const afterDispose = await supervisor.invoke('tool.call', {
    name: 'kernel_echo',
    arguments: {},
  });
  assert.deepEqual(afterDispose, {
    ok: false,
    code: 'E_TRAP_DESTROYED',
    decisionId: null,
  });
});

test('a fuel-exhausted persistent invocation traps the live instance as fuel', async () => {
  const backend = createFakeBackend({
    requests: [GRANT_TOOLS_REQUEST, TOOL_REGISTER_REQUEST],
    onInvoke: () => ({ ok: false, code: 'E_TRAP_DESTROYED', trapClass: 'fuel' }),
  });
  const supervisor = createPersistentSupervisor(backend);
  await supervisor.start();
  await supervisor.run();

  const result = await supervisor.invoke('tool.call', {
    name: 'kernel_echo',
    arguments: {},
  });
  assert.equal(result.ok, false);
  assert.equal(result.code, 'E_TRAP_DESTROYED');
  assert.match(String(result.decisionId), /^dec-[0-9a-f]{16}$/);
  assert.equal(supervisor.snapshot().state, 'disposed');
  assert.equal(backend.isDisposed(), true);
  const trap = supervisor.snapshot().traces.find((entry) => entry.event === 'guest_trap');
  assert.equal(trap?.trapClass, 'fuel');
});

test('an invocation failing without a trap class falls back to the backend class', async () => {
  const backend = createFakeBackend({
    requests: [GRANT_TOOLS_REQUEST, TOOL_REGISTER_REQUEST],
    onInvoke: () => ({ ok: false, code: 'E_TRAP_DESTROYED' }),
  });
  const supervisor = createPersistentSupervisor(backend);
  await supervisor.start();
  await supervisor.run();

  const result = await supervisor.invoke('tool.call', {
    name: 'kernel_echo',
    arguments: {},
  });
  assert.equal(result.code, 'E_TRAP_DESTROYED');
  assert.equal(supervisor.snapshot().state, 'disposed');
  const trap = supervisor.snapshot().traces.find((entry) => entry.event === 'guest_trap');
  assert.equal(trap?.trapClass, 'backend');
});

test('disposal initiated during the guest boot keeps the instance disposed and never returns live', async () => {
  const backend = createFakeBackend({
    requests: [GRANT_TOOLS_REQUEST, TOOL_REGISTER_REQUEST],
  });
  /** @type {{ release?: () => void }} */
  const gate = {};
  backend.run = () =>
    new Promise((resolve) => {
      gate.release = () => resolve({ outcome: 'complete' });
    });
  const supervisor = createPersistentSupervisor(backend);
  await supervisor.start();

  const running = supervisor.run();
  const disposing = supervisor.dispose();
  assert.equal(typeof gate.release, 'function');
  gate.release?.();
  const [runResult, disposeResult] = await Promise.all([running, disposing]);

  assert.equal(supervisor.snapshot().state, 'disposed');
  assert.equal(runResult.live, false);
  assert.equal(runResult.disposed, true);
  assert.equal(disposeResult.disposed, true);
  // A disposal-initiated teardown must not record a guest trap or a breaker failure.
  assert.equal(
    supervisor.snapshot().traces.some((entry) => entry.event === 'guest_trap'),
    false,
  );
});

test('persistent invocation denies an unregistered tool before any guest effect', async () => {
  let invokeCalls = 0;
  const backend = createFakeBackend({
    requests: [GRANT_TOOLS_REQUEST, TOOL_REGISTER_REQUEST],
    onInvoke: () => {
      invokeCalls += 1;
      return { ok: false, code: 'E_TRAP_DESTROYED' };
    },
  });
  const supervisor = createPersistentSupervisor(backend);
  await supervisor.start();
  await supervisor.run();

  const result = await supervisor.invoke('tool.call', {
    name: 'kernel_not_registered',
    arguments: {},
  });
  assert.equal(result.ok, false);
  assert.equal(result.code, 'E_CAP_DENIED');
  assert.match(/** @type {string} */ (result.decisionId), /^dec-[0-9a-f]{16}$/);
  assert.equal(invokeCalls, 0);

  const decisions = supervisor.snapshot().decisions;
  const denial = decisions.find((entry) => entry.scope === 'tool.call kernel_not_registered');
  assert.equal(denial?.decision, 'denied');
  await supervisor.dispose();
});

test('persistent invocation rejects a malformed host call without reaching the guest', async () => {
  let invokeCalls = 0;
  const backend = createFakeBackend({
    requests: [GRANT_TOOLS_REQUEST, TOOL_REGISTER_REQUEST],
    onInvoke: () => {
      invokeCalls += 1;
      return { ok: false, code: 'E_TRAP_DESTROYED' };
    },
  });
  const supervisor = createPersistentSupervisor(backend);
  await supervisor.start();
  await supervisor.run();

  for (const params of [
    null,
    {},
    { name: 'Bad Name', arguments: {} },
    { name: 'kernel_echo', extra: 1 },
  ]) {
    const result = await supervisor.invoke('tool.call', params);
    assert.equal(result.ok, false);
    assert.equal(result.code, 'E_SCHEMA_INVALID');
  }
  assert.equal(invokeCalls, 0);
  assert.equal(supervisor.snapshot().state, 'live');
  await supervisor.dispose();
});

test('a malformed guest response traps the live instance and disposes it', async () => {
  const backend = createFakeBackend({
    requests: [GRANT_TOOLS_REQUEST, TOOL_REGISTER_REQUEST],
    onInvoke: () => ({ ok: true, result: 'not-json' }),
  });
  const supervisor = createPersistentSupervisor(backend);
  await supervisor.start();
  await supervisor.run();

  const result = await supervisor.invoke('tool.call', {
    name: 'kernel_echo',
    arguments: {},
  });
  assert.equal(result.ok, false);
  assert.equal(result.code, 'E_SCHEMA_INVALID');
  assert.equal(supervisor.snapshot().state, 'disposed');
  assert.equal(backend.isDisposed(), true);
  const traces = supervisor.snapshot().traces.map((entry) => entry.event);
  assert.ok(traces.includes('guest_trap'));
  assert.ok(traces.includes('guest_dispose'));

  const afterTrap = await supervisor.invoke('tool.call', {
    name: 'kernel_echo',
    arguments: {},
  });
  assert.equal(afterTrap.code, 'E_TRAP_DESTROYED');
});

test('persistent admission rejects a backend without host-call support', () => {
  const backend = createFakeBackend();
  /** @type {Record<string, unknown>} */
  const withoutInvoke = { ...backend };
  delete withoutInvoke.invoke;
  assert.throws(
    () =>
      createKernelSupervisor(
        supervisorOptions({
          backend: /** @type {never} */ (withoutInvoke),
          keepAliveOnComplete: true,
        }),
      ),
    /must be implemented when keepAliveOnComplete is enabled/,
  );
});

test('persistent invocation honours the in-flight host-call budget', async () => {
  /** @type {{ release?: () => void }} */
  const gate = {};
  const backend = createFakeBackend({
    requests: [GRANT_TOOLS_REQUEST, TOOL_REGISTER_REQUEST],
    onInvoke: (method) =>
      new Promise((resolve) => {
        gate.release = () =>
          resolve({
            ok: true,
            result: JSON.stringify({ frame: 'membrane.kernel.v1', method, result: { ok: true } }),
          });
      }),
  });
  const supervisor = createKernelSupervisor(
    supervisorOptions({
      backend,
      keepAliveOnComplete: true,
      limits: { ...KERNEL_LIMITS, maxInflightHostCalls: 1 },
    }),
  );
  await supervisor.start();
  await supervisor.run();

  const first = supervisor.invoke('tool.call', { name: 'kernel_echo', arguments: {} });
  const denied = await supervisor.invoke('tool.call', { name: 'kernel_echo', arguments: {} });
  assert.equal(denied.code, 'E_BACKPRESSURE');
  gate.release?.();
  assert.equal((await first).ok, true);
  await supervisor.dispose();
});

test('explicit live disposal returns one cached result for concurrent and repeated calls', async () => {
  const backend = createFakeBackend({
    requests: [GRANT_TOOLS_REQUEST, TOOL_REGISTER_REQUEST],
  });
  const supervisor = createPersistentSupervisor(backend);
  await supervisor.start();
  await supervisor.run();

  const [first, concurrent] = await Promise.all([supervisor.dispose(), supervisor.dispose()]);
  const repeated = await supervisor.dispose();

  assert.deepEqual(concurrent, first);
  assert.deepEqual(repeated, first);
  assert.equal(first.outcome, 'complete');
  assert.equal(first.trapClass, null);
  assert.equal(backend.getDisposeCalls(), 1);
  assert.equal(
    supervisor.snapshot().traces.filter((entry) => entry.event === 'guest_dispose').length,
    1,
  );
});
