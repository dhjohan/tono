import assert from 'node:assert/strict';
import test from 'node:test';

import { createKernelSupervisor } from '../../src/membrane/kernel/supervisor.mjs';
import { SchemaError } from '../../src/membrane/schema-error.mjs';
import {
  DENY_NET_REQUEST,
  GRANT_TOOLS_REQUEST,
  IDENTITY_MISMATCH_REQUEST,
  KERNEL_ARTIFACT_BYTES,
  KERNEL_ARTIFACT_DIGEST,
  KERNEL_CAPABILITIES,
  KERNEL_IDENTITY,
  KERNEL_LIMITS,
  KERNEL_RUNTIME_DIGEST,
  TOOL_REGISTER_REQUEST,
  createFakeBackend,
  requestText,
  supervisorOptions,
} from './kernel-test-helpers.mjs';

/**
 * @param {() => unknown} action
 * @returns {SchemaError}
 */
function captureKernelFailure(action) {
  try {
    action();
  } catch (error) {
    if (error instanceof SchemaError) {
      assert.equal(error.stage, 'kernel');
      return error;
    }
    throw error;
  }
  throw new Error('expected a kernel failure');
}

const RESERVED_TOOL_REQUEST = requestText({
  frame: 'membrane.kernel.v1',
  method: 'tool.register',
  params: {
    registrations: [
      {
        name: 'host',
        description: 'reserved fixture tool',
        parameters: { type: 'object' },
        pluginId: 'kernel-fixture',
        instanceEpoch: 1,
      },
    ],
  },
});

const MISMATCHED_IDENTITY_TOOL_REQUEST = requestText({
  frame: 'membrane.kernel.v1',
  method: 'tool.register',
  params: {
    registrations: [
      {
        name: 'kernel_echo',
        description: 'fixture echo tool',
        parameters: { type: 'object' },
        pluginId: 'kernel-fixture',
        instanceEpoch: 99,
      },
    ],
  },
});

test('supervisor admission rejects tier 2 and artifact digest drift before start', () => {
  const tierTwo = captureKernelFailure(() =>
    createKernelSupervisor(supervisorOptions({ tier: 2 })),
  );
  assert.match(tierTwo.expected, /tier 2/);

  const badDigest = captureKernelFailure(() =>
    createKernelSupervisor(supervisorOptions({ artifactDigest: 'b'.repeat(64) })),
  );
  assert.match(badDigest.expected, /hash to the supplied artifactDigest/);
});

test('supervisor start requires an exact backend handshake and disposes on mismatch', async () => {
  const backend = createFakeBackend({
    mutateReady: (ready) => ({ ...ready, backendVersion: 'wrong-version' }),
  });
  const supervisor = createKernelSupervisor(supervisorOptions({ backend }));
  await assert.rejects(supervisor.start(), (error) => {
    if (!(error instanceof SchemaError)) {
      return false;
    }
    assert.equal(error.stage, 'kernel');
    return true;
  });
  assert.equal(backend.getDisposeCalls(), 1);
  assert.equal(backend.getDisposeReason(), 'init_failed');
  assert.equal(
    supervisor.snapshot().traces.some((entry) => entry.event === 'guest_instantiate'),
    false,
  );
});

test('supervisor initialization deadline destroys a backend that never becomes ready', async () => {
  const backend = createFakeBackend({ neverStart: true });
  const supervisor = createKernelSupervisor(
    supervisorOptions({
      backend,
      limits: { ...KERNEL_LIMITS, initTimeoutMs: 25 },
    }),
  );
  await assert.rejects(supervisor.start(), (error) => {
    if (!(error instanceof SchemaError)) {
      return false;
    }
    return error.stage === 'kernel';
  });
  assert.equal(backend.getDisposeCalls(), 1);
  assert.equal(backend.isDisposed(), true);
});

test('successful mediation journals both decisions before committing the tool', async () => {
  const backend = createFakeBackend({
    requests: [GRANT_TOOLS_REQUEST, TOOL_REGISTER_REQUEST],
  });
  const supervisor = createKernelSupervisor(supervisorOptions({ backend }));
  await supervisor.start();
  const result = await supervisor.run();

  assert.equal(result.outcome, 'complete');
  assert.equal(result.trapClass, null);
  assert.equal(result.exitObserved, true);
  assert.equal(result.retainedResources, 0);
  assert.deepEqual(result.committedBeforeTrap, ['kernel_echo']);
  assert.deepEqual(result.finalRegistrations, []);
  assert.equal(result.capabilityDecisionIds.length, 2);
  assert.equal(new Set(result.capabilityDecisionIds).size, 2);
  assert.deepEqual(
    result.traces.map((entry) => entry.event),
    [
      'kernel_admit',
      'guest_instantiate',
      'capability_granted',
      'capability_granted',
      'guest_dispose',
      'backend_exit',
    ],
  );
  assert.equal(backend.getResponses().length, 2);
  assert.match(backend.getResponses()[1], /granted/);
  assert.equal(backend.getDisposeCalls(), 1);
  assert.equal(backend.getDisposeReason(), 'complete');
});

test('denied and identity-mismatched requests record denials and perform no effects', async () => {
  const backend = createFakeBackend({
    requests: [
      DENY_NET_REQUEST,
      IDENTITY_MISMATCH_REQUEST,
      RESERVED_TOOL_REQUEST,
      MISMATCHED_IDENTITY_TOOL_REQUEST,
    ],
  });
  const supervisor = createKernelSupervisor(supervisorOptions({ backend }));
  await supervisor.start();
  const result = await supervisor.run();

  assert.equal(result.outcome, 'complete');
  assert.equal(result.capabilityDecisionIds.length, 4);
  assert.deepEqual(result.committedBeforeTrap, []);
  assert.deepEqual(result.finalRegistrations, []);
  const deniedTraceCount = result.traces.filter(
    (entry) => entry.event === 'capability_denied',
  ).length;
  assert.equal(deniedTraceCount, 4);
  for (const response of backend.getResponses()) {
    assert.match(response, /denied/);
  }
});

test('a policy denial response never contains guest-controlled scope text', async () => {
  const backend = createFakeBackend({ requests: [DENY_NET_REQUEST] });
  const supervisor = createKernelSupervisor(supervisorOptions({ backend }));
  await supervisor.start();
  await supervisor.run();
  const response = JSON.parse(backend.getResponses()[0]);
  assert.equal(response.code, 'E_CAP_DENIED');
  assert.equal(typeof response.scope, 'string');
  assert.match(response.scope, /^net\.egress /);
});

test('a malformed guest request is terminal protocol failure with no effects', async () => {
  const backend = createFakeBackend({ requests: ['{"frame":'] });
  const supervisor = createKernelSupervisor(supervisorOptions({ backend }));
  await supervisor.start();
  const result = await supervisor.run();

  assert.equal(result.outcome, 'trap');
  assert.equal(result.trapClass, 'protocol');
  assert.equal(result.exitObserved, true);
  assert.deepEqual(result.committedBeforeTrap, []);
  assert.deepEqual(result.finalRegistrations, []);
  assert.equal(result.capabilityDecisionIds.length, 0);
  assert.equal(
    result.traces.some((entry) => entry.event === 'guest_trap'),
    true,
  );
  assert.equal(backend.getDisposeReason(), 'protocol');
});

test('the external call deadline destroys a non-cooperative guest', async () => {
  const backend = createFakeBackend({ neverFinish: true });
  const supervisor = createKernelSupervisor(
    supervisorOptions({
      backend,
      limits: { ...KERNEL_LIMITS, callTimeoutMs: 25 },
    }),
  );
  await supervisor.start();
  const result = await supervisor.run();

  assert.equal(result.outcome, 'trap');
  assert.equal(result.trapClass, 'deadline');
  assert.equal(result.exitObserved, true);
  assert.equal(backend.getDisposeCalls(), 1);
  assert.equal(backend.getDisposeReason(), 'deadline');
});

test('trap cleanup leaves zero retained resources and preserves pre-trap evidence', async () => {
  const backend = createFakeBackend({
    requests: [GRANT_TOOLS_REQUEST, TOOL_REGISTER_REQUEST],
    outcome: 'trap',
    trapClass: 'guest',
  });
  const supervisor = createKernelSupervisor(supervisorOptions({ backend }));
  await supervisor.start();
  const result = await supervisor.run();

  assert.equal(result.outcome, 'trap');
  assert.equal(result.trapClass, 'guest');
  assert.deepEqual(result.committedBeforeTrap, ['kernel_echo']);
  assert.deepEqual(result.finalRegistrations, []);
  assert.equal(result.retainedResources, 0);
  assert.equal(result.exitObserved, true);
  assert.equal(backend.getDisposeReason(), 'guest');
  const events = result.traces.map((entry) => entry.event);
  assert.ok(events.indexOf('guest_trap') < events.indexOf('guest_dispose'));
  assert.ok(events.indexOf('guest_dispose') < events.indexOf('backend_exit'));
  assert.equal(supervisor.snapshot().breaker.failureCount, 1);
});

test('a sibling instance remains healthy after another instance traps', async () => {
  const hostile = createKernelSupervisor(
    supervisorOptions({
      backend: createFakeBackend({
        requests: [GRANT_TOOLS_REQUEST, TOOL_REGISTER_REQUEST],
        outcome: 'trap',
        trapClass: 'guest',
      }),
    }),
  );
  const healthy = createKernelSupervisor(
    supervisorOptions({
      backend: createFakeBackend({ requests: [GRANT_TOOLS_REQUEST] }),
    }),
  );
  await hostile.start();
  await healthy.start();
  const hostileResult = await hostile.run();
  const healthyResult = await healthy.run();
  assert.equal(hostileResult.outcome, 'trap');
  assert.equal(healthyResult.outcome, 'complete');
});

test('disposal is idempotent and never performs a second successful sweep', async () => {
  const backend = createFakeBackend({ requests: [GRANT_TOOLS_REQUEST] });
  const supervisor = createKernelSupervisor(supervisorOptions({ backend }));
  await supervisor.start();
  await supervisor.run();
  await supervisor.dispose();
  await supervisor.dispose();
  assert.equal(backend.getDisposeCalls(), 1);
});

test('an unobserved backend exit is reported honestly, never as cleanup success', async () => {
  const backend = createFakeBackend({
    requests: [GRANT_TOOLS_REQUEST, TOOL_REGISTER_REQUEST],
    outcome: 'trap',
    trapClass: 'guest',
    disposeExitObserved: false,
  });
  const supervisor = createKernelSupervisor(supervisorOptions({ backend }));
  await supervisor.start();
  const result = await supervisor.run();
  assert.equal(result.outcome, 'trap');
  assert.equal(result.exitObserved, false);
  assert.deepEqual(result.committedBeforeTrap, ['kernel_echo']);
});

test('supervisor rejects backend runtime digest drift at construction', () => {
  captureKernelFailure(() =>
    createKernelSupervisor(
      supervisorOptions({
        backend: createFakeBackend({ runtimeDigest: 'not-a-digest' }),
      }),
    ),
  );
  assert.equal(KERNEL_RUNTIME_DIGEST.length, 64);
  assert.equal(KERNEL_ARTIFACT_BYTES.length > 0, true);
  assert.equal(KERNEL_ARTIFACT_DIGEST.length, 64);
  assert.equal(KERNEL_IDENTITY.pluginId, 'kernel-fixture');
  assert.equal(KERNEL_CAPABILITIES.tools.register.length, 2);
  assert.equal(KERNEL_LIMITS.callTimeoutMs > 0, true);
});

const QUARANTINE_UI_CAPABILITIES = Object.freeze({
  tools: Object.freeze({
    register: Object.freeze(['kernel_echo']),
    allowOverrideBuiltins: false,
  }),
  ui: Object.freeze({
    slots: Object.freeze(['statusline']),
    maxFrameBytes: 64,
    maxHz: 10,
  }),
  limits: Object.freeze({ ...KERNEL_LIMITS }),
});

/**
 * @param {number} revision
 * @returns {string}
 */
function oversizedUiCommitRequest(revision) {
  return requestText({
    frame: 'membrane.kernel.v1',
    method: 'ui.commit_frame',
    params: {
      slot: 'statusline',
      revision,
      nodes: [{ kind: 'text', text: 'x'.repeat(512) }],
    },
  });
}

test('a quarantined live instance denies host tool calls and event deliveries', async () => {
  const backend = createFakeBackend({
    requests: [
      oversizedUiCommitRequest(1),
      oversizedUiCommitRequest(2),
      oversizedUiCommitRequest(3),
    ],
  });
  const supervisor = createKernelSupervisor(
    supervisorOptions({
      backend,
      manifestCapabilities: QUARANTINE_UI_CAPABILITIES,
      failureThreshold: 3,
      keepAliveOnComplete: true,
    }),
  );
  await supervisor.start();
  const run = await supervisor.run();
  assert.equal(run.outcome, 'complete');
  assert.equal(run.live, true);
  const before = supervisor.snapshot();
  assert.equal(before.state, 'live');
  assert.ok(
    before.traces.some((trace) => trace.event === 'guest_quarantine_enter'),
    'expected the third quota drop to quarantine the instance',
  );

  const toolCall = await supervisor.invoke('tool.call', { name: 'kernel_echo', arguments: {} });
  assert.equal(toolCall.ok, false);
  assert.equal(toolCall.code, 'E_GUEST_QUARANTINED');
  assert.match(toolCall.decisionId ?? '', /^dec-[0-9a-f]{16}$/);

  const publish = await supervisor.publishEvent('session_start', { marker: 'quarantined' });
  assert.equal(publish.ok, false);
  assert.equal(publish.code, 'E_GUEST_QUARANTINED');
  assert.match(publish.decisionId ?? '', /^dec-[0-9a-f]{16}$/);

  const after = supervisor.snapshot();
  const quarantineDenials = after.decisions.filter(
    (entry) => entry.decision === 'denied' && entry.scope === 'ui.quarantine',
  );
  assert.equal(quarantineDenials.length, 2);
  const denialTraces = after.traces.filter(
    (entry) => entry.event === 'capability_denied' && entry.code === 'E_GUEST_QUARANTINED',
  );
  assert.deepEqual(
    denialTraces.map((entry) => entry.decisionId),
    [toolCall.decisionId, publish.decisionId],
  );
  // Denials are decided before any guest effect: the backend was never invoked.
  assert.equal(backend.getDisposeCalls(), 0);
  await supervisor.dispose();
});
