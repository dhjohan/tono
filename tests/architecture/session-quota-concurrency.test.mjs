/**
 * Concurrent session quota/rate guard.
 *
 * Session quota and rate decisions read mutable state, await a transport call,
 * then commit resulting accounting. This guard proves the session mutation queue
 * prevents two concurrent operations from approving against stale state.
 */

import assert from 'node:assert/strict';
import test from 'node:test';

import { RPC_FRAME_VERSION } from '../../src/membrane/rpc/wire-schema.mjs';
import { createGuestSession } from '../../src/membrane/sdk/session.mjs';
import { SdkWireError } from '../../src/membrane/sdk/errors.mjs';
import { SchemaError } from '../../src/membrane/schema-error.mjs';

const PLUGIN_ID = 'demo';
const INSTANCE_EPOCH = 1;

/**
 * @typedef {Object} TransportHarness
 * @property {import('../../src/membrane/sdk/session.mjs').GuestTransport} transport
 * @property {Record<string, unknown>[]} frames
 */

/**
 * @param {(frame: Record<string, unknown>) => unknown} handler
 * @returns {TransportHarness}
 */
function createTransport(handler) {
  /** @type {Record<string, unknown>[]} */
  const frames = [];

  return {
    frames,
    transport: {
      /**
       * @param {unknown} frame
       * @returns {Promise<unknown>}
       */
      send: async (frame) => {
        const request = /** @type {Record<string, unknown>} */ (frame);
        frames.push(request);
        return handler(request);
      },
    },
  };
}

/**
 * @param {Record<string, unknown>} request
 * @param {unknown} result
 * @returns {Record<string, unknown>}
 */
function response(request, result) {
  return { frame: RPC_FRAME_VERSION, type: 'response', id: request.id, result };
}

/**
 * @param {TransportHarness} harness
 * @param {Record<string, unknown>} [overrides]
 * @returns {import('../../src/membrane/sdk/session.mjs').GuestSession}
 */
function createSession(harness, overrides = {}) {
  return createGuestSession({
    pluginId: PLUGIN_ID,
    instanceEpoch: INSTANCE_EPOCH,
    transport: harness.transport,
    allowedTools: [],
    egressEntries: [],
    fsScopes: { read: [], write: [] },
    ...overrides,
  });
}

/**
 * @param {PromiseSettledResult<unknown>} result
 * @param {string} code
 */
function assertWireDenial(result, code) {
  assert.equal(result.status, 'rejected');
  const error = /** @type {unknown} */ (result.reason);
  assert.ok(error instanceof SdkWireError, `expected SdkWireError, got ${String(error)}`);
  assert.equal(error.code, code);
  assert.equal(error.stage, 'sdk');
}

test('concurrent kv writes cannot exceed the byte budget', async () => {
  const harness = createTransport((request) => response(request, { ok: true }));
  const session = createSession(harness, { kvMaxBytes: 5 });

  const settled = await Promise.allSettled([
    session.kv({ op: 'set', key: 'alpha', value: 'aa', instanceEpoch: INSTANCE_EPOCH }),
    session.kv({ op: 'set', key: 'beta', value: 'bb', instanceEpoch: INSTANCE_EPOCH }),
  ]);

  const rejections = settled.filter((result) => result.status === 'rejected');
  assert.equal(rejections.length, 1);
  assertWireDenial(rejections[0], 'E_RATE_LIMITED');
  assert.equal(harness.frames.length, 1);
  assert.equal(session.getState().kvBytesUsed, 4);
});

test('concurrent ui commits cannot exceed the per-slot rate limit', async () => {
  const harness = createTransport((request) =>
    response(request, { decision: 'committed', decisionId: 'dec-0123456789abcdef' }),
  );
  const session = createSession(harness, {
    uiLimits: { maxFrameBytes: 1024, maxHz: 1 },
  });

  const settled = await Promise.allSettled([
    session.commitUiFrame({
      slot: 'statusline',
      revision: 1,
      nodes: [{ kind: 'text', text: 'one' }],
    }),
    session.commitUiFrame({
      slot: 'statusline',
      revision: 2,
      nodes: [{ kind: 'text', text: 'two' }],
    }),
  ]);

  const rejections = settled.filter((result) => result.status === 'rejected');
  assert.equal(rejections.length, 1);
  assertWireDenial(rejections[0], 'E_RATE_LIMITED');
  assert.equal(harness.frames.length, 1);
  assert.equal(session.getState().pendingRequestCount, 0);
});

test('boot owns the mutation queue while its initial frame is in flight', async () => {
  /** @type {(value: unknown) => void} */
  let release = () => {};
  const hanging = new Promise((resolve) => {
    release = resolve;
  });
  let uiCalls = 0;
  const harness = createTransport((request) => {
    if (request.method !== 'ui.commit_frame') {
      return response(request, { ok: true });
    }
    uiCalls += 1;
    return uiCalls === 1
      ? hanging
      : response(request, { decision: 'committed', decisionId: 'dec-0123456789abcdef' });
  });
  const session = createSession(harness, {
    uiLimits: { maxFrameBytes: 1024, maxHz: 1 },
  });

  const booting = session.boot({
    capabilities: [],
    hooks: [],
    registrations: [],
    initialFrame: {
      slot: 'statusline',
      revision: 1,
      nodes: [{ kind: 'text', text: 'one' }],
    },
  });
  await new Promise((resolve) => setTimeout(resolve, 0));
  assert.equal(harness.frames.filter((frame) => frame.method === 'ui.commit_frame').length, 1);

  const direct = session.commitUiFrame({
    slot: 'statusline',
    revision: 2,
    nodes: [{ kind: 'text', text: 'two' }],
  });
  await new Promise((resolve) => setTimeout(resolve, 0));
  assert.equal(harness.frames.filter((frame) => frame.method === 'ui.commit_frame').length, 1);

  const firstFrame = harness.frames.find((frame) => frame.method === 'ui.commit_frame');
  assert.ok(firstFrame !== undefined);
  release(response(firstFrame, { decision: 'committed', decisionId: 'dec-0123456789abcdef' }));
  await booting;
  await assert.rejects(direct, (error) => {
    assert.ok(error instanceof SdkWireError);
    assert.equal(error.code, 'E_RATE_LIMITED');
    return true;
  });
  assert.equal(harness.frames.filter((frame) => frame.method === 'ui.commit_frame').length, 1);
  assert.equal(session.getState().pendingRequestCount, 0);
});

test('a rejected state mutation leaves the queue usable', async () => {
  const harness = createTransport((request) => response(request, { ok: true }));
  const session = createSession(harness, { kvMaxBytes: 5 });

  await assert.rejects(
    session.kv({ op: 'set', key: 'alpha', value: 'aaaa', instanceEpoch: INSTANCE_EPOCH }),
    (error) => {
      assert.ok(error instanceof SdkWireError);
      assert.equal(error.code, 'E_RATE_LIMITED');
      assert.equal(error.stage, 'sdk');
      return true;
    },
  );

  await session.kv({ op: 'set', key: 'beta', value: 'bb', instanceEpoch: INSTANCE_EPOCH });
  assert.equal(session.getState().kvBytesUsed, 4);
});

test('the session state queue does not rewrite schema failures as denials', async () => {
  const harness = createTransport((request) => response(request, { ok: true }));
  const session = createSession(harness);

  await assert.rejects(
    session.kv({ op: 'set', key: 'bad', value: undefined, instanceEpoch: INSTANCE_EPOCH }),
    (error) => {
      assert.ok(error instanceof SchemaError);
      assert.equal(error.code, 'E_SCHEMA_INVALID');
      assert.equal(error.stage, 'sdk');
      return true;
    },
  );
});
