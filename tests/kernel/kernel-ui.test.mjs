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
 * ADR 0006 decision 4/5 supervisor tests for the declarative ui.commit_frame boundary.
 * These exercise the kernel supervisor with a fake backend: the shared frame validator
 * rejects escapes/control characters at stage `ui`, quota drops and unapproved slots are
 * denied, and a commit journals before rendering through the host-owned callback. They
 * are harness-layer tests, not real-pi evidence.
 */

const UI_CAPABILITIES = Object.freeze({
  tools: Object.freeze({
    register: Object.freeze(['kernel_echo']),
    allowOverrideBuiltins: false,
  }),
  ui: Object.freeze({
    slots: Object.freeze(['statusline', 'widget', 'panel', 'notification']),
    maxFrameBytes: 4096,
    maxHz: 10,
  }),
  limits: Object.freeze({ ...KERNEL_LIMITS }),
});

const SLOT_ONLY_CAPABILITIES = Object.freeze({
  ...UI_CAPABILITIES,
  ui: Object.freeze({ slots: Object.freeze(['statusline']), maxFrameBytes: 4096, maxHz: 10 }),
});

const NO_UI_CAPABILITIES = Object.freeze({
  tools: Object.freeze({
    register: Object.freeze(['kernel_echo']),
    allowOverrideBuiltins: false,
  }),
  limits: Object.freeze({ ...KERNEL_LIMITS }),
});

/**
 * @param {Record<string, unknown>} params
 */
function uiCommitRequest(params) {
  return requestText({ frame: 'membrane.kernel.v1', method: 'ui.commit_frame', params });
}

/**
 * @param {{ slot: string, revision: number, nodes: unknown[] }} frameInput
 */
function frame(frameInput) {
  return {
    slot: frameInput.slot,
    revision: frameInput.revision,
    nodes: frameInput.nodes,
  };
}

test('ui.commit_frame commits a valid frame and renders it through the host callback', async () => {
  const renders = /** @type {Array<Record<string, unknown>>} */ ([]);
  const backend = createFakeBackend({
    requests: [
      uiCommitRequest(
        frame({ slot: 'statusline', revision: 1, nodes: [{ kind: 'text', text: 'build ok' }] }),
      ),
    ],
  });
  const supervisor = createKernelSupervisor(
    supervisorOptions({
      backend,
      manifestCapabilities: UI_CAPABILITIES,
      keepAliveOnComplete: true,
      onUiCommitRender: (committed) => renders.push(committed),
    }),
  );
  await supervisor.start();
  await supervisor.run();
  const snapshot = supervisor.snapshot();

  assert.equal(backend.getResponses().length, 1);
  const body = JSON.parse(backend.getResponses()[0]);
  assert.equal(body.decision, 'committed');
  assert.match(body.decisionId, /^dec-[0-9a-f]{16}$/);
  assert.equal(renders.length, 1);
  assert.equal(renders[0].slot, 'statusline');
  assert.deepEqual(renders[0].nodes, [{ kind: 'text', text: 'build ok' }]);

  const commitTrace = snapshot.traces?.find((trace) => trace.event === 'ui_frame_commit');
  assert.ok(commitTrace !== undefined);
  assert.equal(commitTrace.slot, 'statusline');
  const granted = snapshot.decisions?.find(
    (decision) => decision.scope === 'ui.slots statusline' && decision.decision === 'granted',
  );
  assert.ok(granted !== undefined, 'expected a granted ui.slots journal entry');
  assert.equal(granted.decisionId, commitTrace.decisionId);
  await supervisor.dispose();
});

test('ui.commit_frame rejects an OSC-escape frame with E_SCHEMA_INVALID at stage ui without rendering', async () => {
  const renders = /** @type {Array<Record<string, unknown>>} */ ([]);
  const backend = createFakeBackend({
    requests: [
      uiCommitRequest(
        frame({
          slot: 'statusline',
          revision: 1,
          nodes: [{ kind: 'text', text: 'ok \u001b]0;pi-pwned\u0007 end' }],
        }),
      ),
    ],
  });
  const supervisor = createKernelSupervisor(
    supervisorOptions({
      backend,
      manifestCapabilities: UI_CAPABILITIES,
      keepAliveOnComplete: true,
      onUiCommitRender: (committed) => renders.push(committed),
    }),
  );
  await supervisor.start();
  await supervisor.run();
  const snapshot = supervisor.snapshot();

  const body = JSON.parse(backend.getResponses()[0]);
  assert.equal(body.decision, 'denied');
  assert.equal(body.code, 'E_SCHEMA_INVALID');
  assert.equal(body.scope, 'ui.commit_frame');
  assert.match(body.decisionId, /^dec-[0-9a-f]{16}$/);
  assert.equal(renders.length, 0, 'a rejected frame must never be rendered');

  const rejectTrace = snapshot.traces?.find((trace) => trace.event === 'ui_frame_reject');
  assert.ok(rejectTrace !== undefined);
  assert.equal(rejectTrace.code, 'E_SCHEMA_INVALID');
  assert.equal(rejectTrace.stage, 'ui');
  assert.equal(rejectTrace.slot, 'statusline');
  assert.ok(
    !snapshot.traces?.some((trace) => trace.event === 'ui_frame_commit'),
    'a rejected frame must not produce a commit trace',
  );
  assert.ok(
    snapshot.decisions?.some(
      (decision) => decision.decision === 'denied' && decision.scope === 'ui.commit_frame',
    ),
    'expected a durable ui.commit_frame denial',
  );
  await supervisor.dispose();
});

test('ui.commit_frame rejects a hostile claimed slot without trapping the guest', async () => {
  const renders = /** @type {Array<Record<string, unknown>>} */ ([]);
  const backend = createFakeBackend({
    requests: [
      // A claimed slot outside the frozen closed set (over-length, then a
      // line break): both are declarative-boundary rejections, never trace
      // validation failures and never guest traps.
      uiCommitRequest(frame({ slot: 'a'.repeat(65), revision: 1, nodes: [] })),
      uiCommitRequest(frame({ slot: 'statusline\n', revision: 1, nodes: [] })),
    ],
  });
  const supervisor = createKernelSupervisor(
    supervisorOptions({
      backend,
      manifestCapabilities: UI_CAPABILITIES,
      keepAliveOnComplete: true,
      onUiCommitRender: (committed) => renders.push(committed),
    }),
  );
  await supervisor.start();
  const result = await supervisor.run();
  const snapshot = supervisor.snapshot();

  const responses = backend.getResponses().map((raw) => JSON.parse(raw));
  assert.equal(responses.length, 2);
  for (const body of responses) {
    assert.equal(body.decision, 'denied');
    assert.equal(body.code, 'E_SCHEMA_INVALID');
    assert.equal(body.scope, 'ui.commit_frame');
    assert.match(body.decisionId, /^dec-[0-9a-f]{16}$/);
  }
  const rejects = snapshot.traces?.filter((trace) => trace.event === 'ui_frame_reject');
  assert.equal(rejects?.length, 2);
  for (const trace of rejects ?? []) {
    assert.equal(trace.slot, null, 'a hostile claimed slot must never reach the trace record');
    assert.equal(trace.code, 'E_SCHEMA_INVALID');
    assert.equal(trace.stage, 'ui');
  }
  assert.equal(renders.length, 0, 'a rejected frame must never be rendered');
  assert.equal(result.outcome, 'complete');
  assert.equal(result.trapClass, null, 'a hostile slot denial must not trap the guest');
  await supervisor.dispose();
});

test('ui.commit_frame drops a second commit that exceeds the per-slot rate quota', async () => {
  const renders = /** @type {Array<Record<string, unknown>>} */ ([]);
  const backend = createFakeBackend({
    requests: [
      uiCommitRequest(
        frame({ slot: 'statusline', revision: 1, nodes: [{ kind: 'text', text: 'one' }] }),
      ),
      uiCommitRequest(
        frame({ slot: 'statusline', revision: 2, nodes: [{ kind: 'text', text: 'two' }] }),
      ),
    ],
  });
  const supervisor = createKernelSupervisor(
    supervisorOptions({
      backend,
      manifestCapabilities: Object.freeze({
        ...UI_CAPABILITIES,
        ui: Object.freeze({ slots: UI_CAPABILITIES.ui.slots, maxFrameBytes: 4096, maxHz: 1 }),
      }),
      keepAliveOnComplete: true,
      onUiCommitRender: (committed) => renders.push(committed),
    }),
  );
  await supervisor.start();
  await supervisor.run();
  const snapshot = supervisor.snapshot();

  assert.equal(backend.getResponses().length, 2);
  const [first, second] = backend.getResponses().map((raw) => JSON.parse(raw));
  assert.equal(first.decision, 'committed');
  assert.equal(second.decision, 'dropped');
  assert.equal(second.code, undefined);
  assert.match(second.reason, /maxHz|revision|maxFrameBytes/);
  assert.equal(renders.length, 1, 'only the accepted commit may render');

  const dropTrace = snapshot.traces?.find((trace) => trace.event === 'ui_frame_drop');
  assert.ok(dropTrace !== undefined);
  assert.equal(dropTrace.code, 'E_RATE_LIMITED');
  assert.equal(dropTrace.stage, 'ui');
  assert.equal(dropTrace.reasonClass, 'maxHz');
  assert.ok(
    snapshot.decisions?.some(
      (decision) => decision.decision === 'denied' && decision.scope === 'ui.slots statusline',
    ),
    'expected a durable quota-drop denial',
  );
  await supervisor.dispose();
});

test('ui.commit_frame denies an unapproved slot with E_CAP_DENIED', async () => {
  const renders = /** @type {Array<Record<string, unknown>>} */ ([]);
  const backend = createFakeBackend({
    requests: [
      uiCommitRequest(
        frame({ slot: 'panel', revision: 1, nodes: [{ kind: 'text', text: 'nope' }] }),
      ),
    ],
  });
  const supervisor = createKernelSupervisor(
    supervisorOptions({
      backend,
      manifestCapabilities: SLOT_ONLY_CAPABILITIES,
      keepAliveOnComplete: true,
      onUiCommitRender: (committed) => renders.push(committed),
    }),
  );
  await supervisor.start();
  await supervisor.run();
  const snapshot = supervisor.snapshot();

  const body = JSON.parse(backend.getResponses()[0]);
  assert.equal(body.decision, 'denied');
  assert.equal(body.code, 'E_CAP_DENIED');
  assert.equal(body.scope, 'ui.slots panel');
  assert.equal(renders.length, 0);
  const rejectTrace = snapshot.traces?.find((trace) => trace.event === 'ui_frame_reject');
  assert.ok(rejectTrace !== undefined);
  assert.equal(rejectTrace.code, 'E_CAP_DENIED');
  assert.equal(rejectTrace.stage, 'policy');
  await supervisor.dispose();
});

test('ui.commit_frame is denied when the manifest approves no ui group', async () => {
  const renders = /** @type {Array<Record<string, unknown>>} */ ([]);
  const backend = createFakeBackend({
    requests: [
      uiCommitRequest(
        frame({ slot: 'statusline', revision: 1, nodes: [{ kind: 'text', text: 'nope' }] }),
      ),
    ],
  });
  const supervisor = createKernelSupervisor(
    supervisorOptions({
      backend,
      manifestCapabilities: NO_UI_CAPABILITIES,
      keepAliveOnComplete: true,
      onUiCommitRender: (committed) => renders.push(committed),
    }),
  );
  await supervisor.start();
  await supervisor.run();
  const snapshot = supervisor.snapshot();

  const body = JSON.parse(backend.getResponses()[0]);
  assert.equal(body.decision, 'denied');
  assert.equal(body.code, 'E_CAP_DENIED');
  assert.equal(body.scope, 'ui.commit_frame');
  assert.equal(renders.length, 0);
  assert.ok(
    !snapshot.traces?.some((trace) => trace.event === 'ui_frame_commit'),
    'no ui capability must not commit',
  );
  await supervisor.dispose();
});

test('ui.commit_frame drops an oversized frame with E_RATE_LIMITED reasonClass maxFrameBytes', async () => {
  const renders = /** @type {Array<Record<string, unknown>>} */ ([]);
  const backend = createFakeBackend({
    requests: [
      uiCommitRequest(
        frame({
          slot: 'statusline',
          revision: 1,
          nodes: [{ kind: 'text', text: 'x'.repeat(512) }],
        }),
      ),
    ],
  });
  const supervisor = createKernelSupervisor(
    supervisorOptions({
      backend,
      manifestCapabilities: Object.freeze({
        ...UI_CAPABILITIES,
        ui: Object.freeze({ slots: UI_CAPABILITIES.ui.slots, maxFrameBytes: 64, maxHz: 10 }),
      }),
      keepAliveOnComplete: true,
      onUiCommitRender: (committed) => renders.push(committed),
    }),
  );
  await supervisor.start();
  await supervisor.run();
  const snapshot = supervisor.snapshot();

  const body = JSON.parse(backend.getResponses()[0]);
  assert.equal(body.decision, 'dropped');
  assert.match(body.reason, /maxFrameBytes/);
  assert.equal(renders.length, 0, 'an oversized frame must not render');

  const dropTrace = snapshot.traces?.find((trace) => trace.event === 'ui_frame_drop');
  assert.ok(dropTrace !== undefined);
  assert.equal(dropTrace.code, 'E_RATE_LIMITED');
  assert.equal(dropTrace.stage, 'ui');
  assert.equal(dropTrace.reasonClass, 'maxFrameBytes');
  assert.ok(
    snapshot.decisions?.some(
      (decision) => decision.decision === 'denied' && decision.scope === 'ui.slots statusline',
    ),
    'expected a durable quota-drop denial',
  );
  await supervisor.dispose();
});

test('ui.commit_frame drops a stale-revision frame with E_RATE_LIMITED reasonClass revision', async () => {
  const renders = /** @type {Array<Record<string, unknown>>} */ ([]);
  const backend = createFakeBackend({
    requests: [
      uiCommitRequest(
        frame({ slot: 'statusline', revision: 1, nodes: [{ kind: 'text', text: 'base' }] }),
      ),
      uiCommitRequest(
        frame({ slot: 'statusline', revision: 1, nodes: [{ kind: 'text', text: 'stale' }] }),
      ),
    ],
  });
  const supervisor = createKernelSupervisor(
    supervisorOptions({
      backend,
      manifestCapabilities: UI_CAPABILITIES,
      keepAliveOnComplete: true,
      onUiCommitRender: (committed) => renders.push(committed),
    }),
  );
  await supervisor.start();
  await supervisor.run();
  const snapshot = supervisor.snapshot();

  const responses = backend.getResponses().map((raw) => JSON.parse(raw));
  assert.equal(responses[0].decision, 'committed');
  assert.equal(responses[1].decision, 'dropped');
  assert.match(responses[1].reason, /revision/);
  assert.equal(renders.length, 1, 'only the accepted commit may render');

  const dropTrace = snapshot.traces?.find((trace) => trace.event === 'ui_frame_drop');
  assert.ok(dropTrace !== undefined);
  assert.equal(dropTrace.code, 'E_RATE_LIMITED');
  assert.equal(dropTrace.stage, 'ui');
  assert.equal(dropTrace.reasonClass, 'revision');
  await supervisor.dispose();
});

test('three quota drops trip the breaker and deny the next request E_GUEST_QUARANTINED', async () => {
  const renders = /** @type {Array<Record<string, unknown>>} */ ([]);
  const backend = createFakeBackend({
    requests: [
      uiCommitRequest(
        frame({
          slot: 'statusline',
          revision: 1,
          nodes: [{ kind: 'text', text: 'x'.repeat(512) }],
        }),
      ),
      uiCommitRequest(
        frame({
          slot: 'statusline',
          revision: 2,
          nodes: [{ kind: 'text', text: 'x'.repeat(512) }],
        }),
      ),
      uiCommitRequest(
        frame({
          slot: 'statusline',
          revision: 3,
          nodes: [{ kind: 'text', text: 'x'.repeat(512) }],
        }),
      ),
      uiCommitRequest(
        frame({ slot: 'statusline', revision: 4, nodes: [{ kind: 'text', text: 'after' }] }),
      ),
    ],
  });
  const supervisor = createKernelSupervisor(
    supervisorOptions({
      backend,
      manifestCapabilities: Object.freeze({
        ...UI_CAPABILITIES,
        ui: Object.freeze({ slots: UI_CAPABILITIES.ui.slots, maxFrameBytes: 64, maxHz: 10 }),
      }),
      failureThreshold: 3,
      keepAliveOnComplete: true,
      onUiCommitRender: (committed) => renders.push(committed),
    }),
  );
  await supervisor.start();
  await supervisor.run();
  const snapshot = supervisor.snapshot();

  const responses = backend.getResponses().map((raw) => JSON.parse(raw));
  assert.equal(responses[0].decision, 'dropped');
  assert.equal(responses[1].decision, 'dropped');
  assert.equal(responses[2].decision, 'dropped');
  assert.match(responses[0].reason, /maxFrameBytes/);
  assert.equal(responses[3].decision, 'denied');
  assert.equal(responses[3].code, 'E_GUEST_QUARANTINED');
  assert.equal(responses[3].scope, 'ui.quarantine');
  assert.ok(
    snapshot.traces?.some((trace) => trace.event === 'guest_quarantine_enter'),
    'expected a guest_quarantine_enter trace on the breaker trip',
  );
  assert.equal(renders.length, 0, 'quarantined drops must not render');

  const disposal = await supervisor.dispose();
  assert.equal(disposal.exitObserved, true);
  assert.equal(disposal.retainedResources, 0);
  assert.equal(backend.isDisposed(), true);
});

test('a quarantined denial traces capability_denied with the frozen code', async () => {
  const backend = createFakeBackend({
    requests: [
      uiCommitRequest(
        frame({
          slot: 'statusline',
          revision: 1,
          nodes: [{ kind: 'text', text: 'x'.repeat(512) }],
        }),
      ),
      uiCommitRequest(
        frame({
          slot: 'statusline',
          revision: 2,
          nodes: [{ kind: 'text', text: 'x'.repeat(512) }],
        }),
      ),
      uiCommitRequest(
        frame({
          slot: 'statusline',
          revision: 3,
          nodes: [{ kind: 'text', text: 'x'.repeat(512) }],
        }),
      ),
      uiCommitRequest(
        frame({ slot: 'statusline', revision: 4, nodes: [{ kind: 'text', text: 'after' }] }),
      ),
    ],
  });
  const supervisor = createKernelSupervisor(
    supervisorOptions({
      backend,
      manifestCapabilities: Object.freeze({
        ...UI_CAPABILITIES,
        ui: Object.freeze({ slots: UI_CAPABILITIES.ui.slots, maxFrameBytes: 64, maxHz: 10 }),
      }),
      failureThreshold: 3,
      keepAliveOnComplete: true,
    }),
  );
  await supervisor.start();
  await supervisor.run();
  const snapshot = supervisor.snapshot();

  const responses = backend.getResponses().map((raw) => JSON.parse(raw));
  assert.equal(responses[3].decision, 'denied');
  assert.equal(responses[3].code, 'E_GUEST_QUARANTINED');
  assert.equal(responses[3].scope, 'ui.quarantine');
  const quarantineDenial = snapshot.traces?.find(
    (trace) =>
      trace.event === 'capability_denied' &&
      trace.code === 'E_GUEST_QUARANTINED' &&
      trace.stage === 'policy',
  );
  assert.ok(
    quarantineDenial !== undefined,
    'expected a capability_denied trace for the quarantined denial',
  );
  assert.equal(quarantineDenial.decisionId, responses[3].decisionId);
  await supervisor.dispose();
});
