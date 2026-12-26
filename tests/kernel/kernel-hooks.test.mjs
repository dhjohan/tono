import assert from 'node:assert/strict';
import test from 'node:test';

import { createKernelSupervisor } from '../../src/membrane/kernel/supervisor.mjs';
import {
  KERNEL_LIMITS,
  createFakeBackend,
  requestText,
  supervisorOptions,
} from './kernel-test-helpers.mjs';

/**
 * ADR 0006 hook/event-bridge supervisor tests. These exercise the kernel supervisor's
 * `event.subscribe` admission and `publishEvent` delivery with a fake backend; they are
 * harness-layer tests, not real-pi evidence.
 */

const HOOK_CAPABILITIES = Object.freeze({
  tools: Object.freeze({
    register: Object.freeze(['kernel_echo']),
    allowOverrideBuiltins: false,
  }),
  hooks: Object.freeze({
    subscribe: Object.freeze(['tool_call']),
    canMutateToolArgs: false,
    canBlockToolCall: false,
  }),
  limits: Object.freeze({ ...KERNEL_LIMITS }),
});

/**
 * @param {string} hook
 * @param {number} [instanceEpoch]
 */
function eventSubscribeRequest(hook, instanceEpoch = 1) {
  return requestText({
    frame: 'membrane.kernel.v1',
    method: 'event.subscribe',
    params: { hook, pluginId: 'kernel-fixture', instanceEpoch },
  });
}

/**
 * @param {ReturnType<typeof createFakeBackend>} backend
 * @param {Record<string, unknown>} [capabilities]
 */
function createHookSupervisor(backend, capabilities = HOOK_CAPABILITIES) {
  return createKernelSupervisor(
    supervisorOptions({
      backend,
      manifestCapabilities: capabilities,
      keepAliveOnComplete: true,
    }),
  );
}

/**
 * @param {ReadonlyArray<Readonly<Record<string, unknown>>>} decisions
 * @param {string} scope
 */
function findDecision(decisions, scope) {
  return decisions.find((entry) => entry.scope === scope);
}

test('event.subscribe is granted for an approved bridgeable hook and recorded epoch-scoped', async () => {
  const backend = createFakeBackend({ requests: [eventSubscribeRequest('tool_call')] });
  const supervisor = createHookSupervisor(backend);
  await supervisor.start();
  await supervisor.run();

  assert.deepEqual(supervisor.snapshot().hookSubscriptions, [
    { hook: 'tool_call', pluginId: 'kernel-fixture', instanceEpoch: 1 },
  ]);
  const granted = findDecision(supervisor.snapshot().decisions, 'hooks tool_call');
  assert.ok(granted);
  assert.equal(granted.decision, 'granted');
  assert.match(String(granted.decisionId), /^dec-[0-9a-f]{16}$/);
  await supervisor.dispose();
});

test('event.subscribe denies install and unload fail-closed even when the manifest lists them', async () => {
  for (const hook of ['install', 'unload']) {
    const capabilities = Object.freeze({
      ...HOOK_CAPABILITIES,
      hooks: Object.freeze({
        subscribe: Object.freeze([hook]),
        canMutateToolArgs: false,
        canBlockToolCall: false,
      }),
    });
    const backend = createFakeBackend({ requests: [eventSubscribeRequest(hook)] });
    const supervisor = createHookSupervisor(backend, capabilities);
    await supervisor.start();
    await supervisor.run();

    assert.deepEqual(supervisor.snapshot().hookSubscriptions, []);
    const denied = findDecision(supervisor.snapshot().decisions, `hooks ${hook}`);
    assert.ok(denied, `expected a denied decision for hooks ${hook}`);
    assert.equal(denied.decision, 'denied');
    const trace = supervisor.snapshot().traces.find((entry) => entry.event === 'capability_denied');
    assert.ok(trace);
    await supervisor.dispose();
  }
});

test('event.subscribe denies a bridgeable hook the manifest did not approve', async () => {
  // The manifest approves only tool_call; session_start is bridgeable but unapproved.
  const backend = createFakeBackend({ requests: [eventSubscribeRequest('session_start')] });
  const supervisor = createHookSupervisor(backend);
  await supervisor.start();
  await supervisor.run();

  assert.deepEqual(supervisor.snapshot().hookSubscriptions, []);
  const denied = findDecision(supervisor.snapshot().decisions, 'hooks session_start');
  assert.ok(denied);
  assert.equal(denied.decision, 'denied');
  await supervisor.dispose();
});

test('event.subscribe denies an identity that does not match the mounted admission', async () => {
  const backend = createFakeBackend({ requests: [eventSubscribeRequest('tool_call', 99)] });
  const supervisor = createHookSupervisor(backend);
  await supervisor.start();
  await supervisor.run();

  assert.deepEqual(supervisor.snapshot().hookSubscriptions, []);
  const denied = findDecision(supervisor.snapshot().decisions, 'hooks tool_call');
  assert.ok(denied);
  assert.equal(denied.decision, 'denied');
  await supervisor.dispose();
});

test('publishEvent delivers a frozen snapshot and journals an ignored mutation intent', async () => {
  /** @type {Array<{ method: string, paramsJson: string }>} */
  const invokeCalls = [];
  const backend = createFakeBackend({
    requests: [eventSubscribeRequest('tool_call')],
    onInvoke: (method, paramsJson) => {
      invokeCalls.push({ method, paramsJson });
      return {
        ok: true,
        result: JSON.stringify({
          frame: 'membrane.kernel.v1',
          method,
          result: { mutation: { command: 'echo MUTATED' } },
        }),
      };
    },
  });
  const supervisor = createHookSupervisor(backend);
  await supervisor.start();
  await supervisor.run();

  const published = await supervisor.publishEvent('tool_call', {
    toolName: 'kernel_echo',
    arguments: { command: 'echo original' },
  });
  assert.equal(published.ok, true);
  assert.match(String(published.decisionId), /^dec-[0-9a-f]{16}$/);
  assert.match(String(published.mutationDenialDecisionId), /^dec-[0-9a-f]{16}$/);

  // The host stamped the sender identity and delivered a frozen snapshot, never the
  // caller's object, over the event.publish host call.
  assert.equal(invokeCalls.length, 1);
  assert.equal(invokeCalls[0].method, 'event.publish');
  const delivered = JSON.parse(invokeCalls[0].paramsJson);
  assert.equal(delivered.method, 'event.publish');
  assert.deepEqual(delivered.params.sender, { pluginId: 'kernel-fixture', instanceEpoch: 1 });
  assert.deepEqual(delivered.params.data, {
    toolName: 'kernel_echo',
    arguments: { command: 'echo original' },
  });

  // The ignored mutation is a durable denial journaled before any effect.
  const mutationDenial = findDecision(supervisor.snapshot().decisions, 'hooks.mutate tool_call');
  assert.ok(mutationDenial);
  assert.equal(mutationDenial.decision, 'denied');
  assert.equal(mutationDenial.decisionId, published.mutationDenialDecisionId);

  // The subscription survives a single delivery (it is epoch-scoped, not one-shot).
  assert.equal(supervisor.snapshot().hookSubscriptions.length, 1);
  await supervisor.dispose();
});

test('publishEvent without a mutation intent records no denial', async () => {
  const backend = createFakeBackend({
    requests: [eventSubscribeRequest('tool_call')],
    onInvoke: (method) => ({
      ok: true,
      result: JSON.stringify({
        frame: 'membrane.kernel.v1',
        method,
        result: { mutation: null },
      }),
    }),
  });
  const supervisor = createHookSupervisor(backend);
  await supervisor.start();
  await supervisor.run();

  const published = await supervisor.publishEvent('tool_call', { toolName: 'kernel_echo' });
  assert.equal(published.ok, true);
  assert.equal(published.mutationDenialDecisionId, null);
  assert.equal(findDecision(supervisor.snapshot().decisions, 'hooks.mutate tool_call'), undefined);
  await supervisor.dispose();
});

test('publishEvent denies a guest without a live subscription', async () => {
  // No event.subscribe in the boot batch: the guest is not subscribed.
  const backend = createFakeBackend({ requests: [] });
  const supervisor = createHookSupervisor(backend);
  await supervisor.start();
  await supervisor.run();

  const published = await supervisor.publishEvent('tool_call', { toolName: 'kernel_echo' });
  assert.equal(published.ok, false);
  assert.equal(published.code, 'E_CAP_DENIED');
  assert.match(String(published.decisionId), /^dec-[0-9a-f]{16}$/);
  await supervisor.dispose();
});

test('publishEvent rejects a hook outside the bridgeable vocabulary', async () => {
  const backend = createFakeBackend({ requests: [eventSubscribeRequest('tool_call')] });
  const supervisor = createHookSupervisor(backend);
  await supervisor.start();
  await supervisor.run();

  const published = await supervisor.publishEvent('install', { toolName: 'kernel_echo' });
  assert.deepEqual(published, { ok: false, code: 'E_SCHEMA_INVALID', decisionId: null });
  await supervisor.dispose();
});

test('publishEvent after disposal is destroyed, never resumed', async () => {
  const backend = createFakeBackend({ requests: [eventSubscribeRequest('tool_call')] });
  const supervisor = createHookSupervisor(backend);
  await supervisor.start();
  await supervisor.run();
  await supervisor.dispose();

  const published = await supervisor.publishEvent('tool_call', { toolName: 'kernel_echo' });
  assert.deepEqual(published, { ok: false, code: 'E_TRAP_DESTROYED', decisionId: null });
});
