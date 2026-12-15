/**
 * Guest session boundary contract.
 *
 * `createGuestSession` is the one place where the payload-schema layer meets an
 * injected fake transport. These tests pin the boundary: outgoing and incoming
 * frames are validated both directions, pending state is cleaned up, ownership is
 * proven before abort or mutation, and schema failures and wire denials remain
 * distinct. No test opens network, disk, storage, or host-process state.
 */

import assert from 'node:assert/strict';
import test from 'node:test';

import { validateAbortEvent } from '../../src/membrane/sdk/abort.mjs';
import { SdkWireError, wireDenial } from '../../src/membrane/sdk/errors.mjs';
import { validateFrame } from '../../src/membrane/rpc/wire-schema.mjs';
import { createGuestSession } from '../../src/membrane/sdk/session.mjs';
import { SchemaError } from '../../src/membrane/schema-error.mjs';

/**
 * @typedef {Object} Harness
 * @property {Array<Record<string, unknown>>} sent
 * @property {{ send: (frame: Record<string, unknown>) => unknown }} transport
 * @property {(request: Record<string, unknown>, ordinal: number) => unknown} respond
 */

const ALLOWED_TOOLS = ['demo_tool'];
const EGRESS_ENTRIES = ['api.example.com:443'];

/**
 * Build one fake transport harness. `respond` is the caller-controlled host side.
 *
 * @param {(request: Record<string, unknown>, ordinal: number) => unknown} respond
 * @returns {Harness}
 */
function createHarness(respond) {
  /** @type {Array<Record<string, unknown>>} */
  const sent = [];

  return {
    sent,
    transport: {
      send: async (request) => {
        sent.push(request);
        return respond(request, sent.length);
      },
    },
    respond,
  };
}

/**
 * Build one valid membrane response matching the request ID.
 *
 * @param {Record<string, unknown>} request
 * @param {unknown} result
 * @returns {Record<string, unknown>}
 */
function responseFor(request, result) {
  return {
    frame: 'membrane.v1',
    type: 'response',
    id: request.id,
    result,
  };
}

/**
 * Build one valid capability decision result.
 *
 * @returns {Record<string, unknown>}
 */
function grantedCapabilityDecision() {
  return {
    decision: 'granted',
    decisionId: 'dec-0123456789abcdef',
    scope: 'net.egress api.example.com:443',
  };
}

/**
 * Build one valid UI commit decision result.
 *
 * @returns {Record<string, unknown>}
 */
function committedUiDecision() {
  return {
    decision: 'committed',
    decisionId: 'dec-0123456789abcd00',
  };
}

/**
 * Build a valid fetch response result.
 *
 * @returns {Record<string, unknown>}
 */
function fetchResponse() {
  return {
    status: 200,
    headers: { 'content-type': 'text/plain' },
    body: 'ok',
    decisionId: 'dec-0123456789abcd01',
  };
}

/**
 * Create one session bound to the expected fake transport.
 *
 * @param {Harness} harness
 * @param {number} kvMaxBytes
 * @returns {import('../../src/membrane/sdk/session.mjs').GuestSession}
 */
function createSession(harness, kvMaxBytes = 256) {
  return createGuestSession({
    pluginId: 'demo',
    instanceEpoch: 1,
    transport: /** @type {import('../../src/membrane/sdk/session.mjs').GuestTransport} */ (
      harness.transport
    ),
    allowedTools: ALLOWED_TOOLS,
    egressEntries: EGRESS_ENTRIES,
    fsScopes: { read: ['$WORKSPACE'], write: ['$WORKSPACE'] },
    kvMaxBytes,
    uiLimits: { maxFrameBytes: 1024, maxHz: 10 },
  });
}

/**
 * Assert a structured SDK schema failure for a synchronous or async call.
 *
 * @param {() => unknown} fn
 */
async function assertSchemaRejection(fn) {
  /** @type {unknown} */
  let caught;
  try {
    await fn();
  } catch (error) {
    caught = error;
  }

  assert.ok(caught instanceof SchemaError, `expected SchemaError, got ${String(caught)}`);
  assert.equal(caught.code, 'E_SCHEMA_INVALID');
  assert.equal(caught.stage, 'sdk');
}

/**
 * Assert a durable wire denial for a synchronous or async call.
 *
 * @param {() => unknown} fn
 * @param {string} code
 */
async function assertWireDenial(fn, code) {
  /** @type {unknown} */
  let caught;
  try {
    await fn();
  } catch (error) {
    caught = error;
  }

  assert.ok(caught instanceof SdkWireError, `expected SdkWireError, got ${String(caught)}`);
  assert.equal(caught.code, code);
  assert.equal(caught.membrane, 'wire-fail');
  assert.equal(caught.stage, 'sdk');
}

test('importing a fresh session module does not construct a transport', async () => {
  const moduleUrl = new URL('../../src/membrane/sdk/session.mjs?import-probe', import.meta.url)
    .href;
  const module = /** @type {Record<string, unknown>} */ (
    /** @type {unknown} */ (await import(moduleUrl))
  );

  assert.equal(typeof module.createGuestSession, 'function');
});

test('the frozen session exposes no transport and validates every sent frame', async () => {
  const harness = createHarness((request) => responseFor(request, grantedCapabilityDecision()));
  const session = createSession(harness);

  assert.equal(Object.isFrozen(session), true);
  assert.equal(Object.prototype.hasOwnProperty.call(session, 'transport'), false);
  assert.equal(Object.prototype.hasOwnProperty.call(session, 'send'), false);
  assert.equal(typeof session.getState, 'function');

  await session.requestCapability({
    capability: 'net',
    target: 'api.example.com:443',
    pluginId: 'demo',
    instanceEpoch: 1,
  });

  assert.equal(harness.sent.length, 1);
  const outgoing = harness.sent[0];
  const validated = validateFrame(outgoing);

  assert.equal(validated.type, 'request');
  assert.equal(validated.method, 'capability.request');
  assert.equal(JSON.stringify(outgoing).includes('function'), false);
});

test('a malformed transport response never reaches the session', async () => {
  /** @type {Record<string, unknown>} */
  const badResponse = {
    frame: 'membrane.v1',
    type: 'response',
  };
  const harness = createHarness(() => ({
    ...badResponse,
    result: () => 'not json',
  }));
  const session = createSession(harness);

  await assert.rejects(
    session.requestCapability({
      capability: 'net',
      target: 'api.example.com:443',
      pluginId: 'demo',
      instanceEpoch: 1,
    }),
    (error) => {
      assert.ok(error instanceof SchemaError, `expected SchemaError, got ${String(error)}`);
      assert.equal(error.code, 'E_SCHEMA_INVALID');
      assert.equal(error.stage, 'sdk');
      return true;
    },
  );

  assert.equal(session.getState().pendingRequestCount, 0);
});

test('the session keeps exactly one pending request while the host call is in flight', async () => {
  /** @type {(value: unknown) => void} */
  let resolveResponse = () => {};
  /** @type {(request: Record<string, unknown>) => void} */
  let entered = () => {};
  const enteredHostCall = new Promise((resolve) => {
    entered = resolve;
  });
  const hostResponse = new Promise((resolve) => {
    resolveResponse = resolve;
  });
  const harness = createHarness((request) => {
    entered(request);
    return request.type === 'request' ? hostResponse : responseFor(request, null);
  });
  const session = createSession(harness);

  const pending = session.requestCapability({
    capability: 'net',
    target: 'api.example.com:443',
    pluginId: 'demo',
    instanceEpoch: 1,
  });

  const request = await enteredHostCall;
  assert.equal(session.getState().pendingRequestCount, 1);

  resolveResponse(
    responseFor(/** @type {Record<string, unknown>} */ (request), grantedCapabilityDecision()),
  );
  await pending;

  assert.equal(session.getState().pendingRequestCount, 0);
});

test('abort enforces request identity and cleans up pending state', async () => {
  /** @type {(value: unknown) => void} */
  let resolveResponse = () => {};
  /** @type {(request: Record<string, unknown>) => void} */
  let entered = () => {};
  const enteredHostCall = new Promise((resolve) => {
    entered = resolve;
  });
  const hostResponse = new Promise((resolve) => {
    resolveResponse = resolve;
  });
  const harness = createHarness((request) => {
    entered(request);
    return request.type === 'request' ? hostResponse : responseFor(request, null);
  });
  const session = createSession(harness);

  const pending = session.requestCapability({
    capability: 'net',
    target: 'api.example.com:443',
    pluginId: 'demo',
    instanceEpoch: 1,
  });
  const request = await enteredHostCall;
  const requestId = /** @type {Record<string, unknown>} */ (request).id;

  await assertWireDenial(
    () =>
      session.abort({
        requestId,
        reason: 'wrong epoch',
        instanceEpoch: 2,
      }),
    'E_CAP_DENIED',
  );

  const validEvent = {
    requestId,
    reason: 'request cancelled',
    instanceEpoch: 1,
  };
  validateAbortEvent(validEvent);
  await session.abort(validEvent);

  assert.equal(session.getState().pendingRequestCount, 1);
  assert.equal(harness.sent.length, 2);
  assert.equal(harness.sent[1].type, 'event');

  const rejection = assertWireDenial(() => pending, 'E_TRAP_DESTROYED');
  resolveResponse(
    responseFor(/** @type {Record<string, unknown>} */ (request), grantedCapabilityDecision()),
  );
  await rejection;
  assert.equal(session.getState().pendingRequestCount, 0);

  await assertWireDenial(() => session.abort(validEvent), 'E_CAP_DENIED');
});

test('tool registration is atomic and ownership-scoped', async () => {
  const harness = createHarness((request) => responseFor(request, null));
  const session = createSession(harness);

  await assertWireDenial(
    () =>
      session.registerTools([
        {
          name: 'host',
          description: 'reserved',
          parameters: { type: 'object' },
          pluginId: 'demo',
          instanceEpoch: 1,
        },
      ]),
    'E_RESERVED_TOOL',
  );
  assert.equal(harness.sent.length, 0);

  await assertWireDenial(
    () =>
      session.registerTools([
        {
          name: 'unknown_tool',
          description: 'not allowed',
          parameters: { type: 'object' },
          pluginId: 'demo',
          instanceEpoch: 1,
        },
      ]),
    'E_CAP_DENIED',
  );
  assert.equal(harness.sent.length, 0);

  await session.registerTools([
    {
      name: 'demo_tool',
      description: 'demo',
      parameters: { type: 'object' },
      pluginId: 'demo',
      instanceEpoch: 1,
    },
  ]);

  assert.equal(harness.sent.length, 1);
  assert.equal(harness.sent[0].method, 'tool.register');
  const committed = session.getCommittedRegistrations();
  assert.equal(committed.length, 1);
  assert.equal(Object.isFrozen(committed), true);
  assert.equal(committed[0].name, 'demo_tool');
});

test('cross-instance capability, vfs, kv, and console requests are denied', async () => {
  const harness = createHarness((request) => responseFor(request, grantedCapabilityDecision()));
  const session = createSession(harness);

  await assertWireDenial(
    () =>
      session.requestCapability({
        capability: 'net',
        target: 'api.example.com:443',
        pluginId: 'other-plugin',
        instanceEpoch: 1,
      }),
    'E_CAP_DENIED',
  );

  await assertWireDenial(
    () =>
      session.vfs({
        op: 'readFile',
        scope: '$WORKSPACE',
        path: 'src/index.mjs',
        instanceEpoch: 2,
      }),
    'E_CAP_DENIED',
  );

  await assertWireDenial(
    () =>
      session.kv({
        op: 'get',
        key: 'prefs.theme',
        instanceEpoch: 2,
      }),
    'E_CAP_DENIED',
  );

  await assertWireDenial(
    () =>
      session.console({
        level: 'info',
        message: 'wrong instance',
        pluginId: 'other-plugin',
        instanceEpoch: 1,
      }),
    'E_CAP_DENIED',
  );

  assert.equal(harness.sent.length, 0);
});

test('fetch, vfs, kv, and ui use the injected crossing point', async () => {
  const harness = createHarness((request) => {
    const params = /** @type {Record<string, unknown>} */ (request.params);
    const tool = params.tool;
    if (tool === 'fetch') {
      return responseFor(request, fetchResponse());
    }
    if (tool === 'vfs') {
      return responseFor(request, { size: 1024, mtime: 0 });
    }
    if (tool === 'kv') {
      return responseFor(request, { mode: 'dark' });
    }
    return responseFor(request, committedUiDecision());
  });
  const session = createSession(harness);

  const fetchResult = await session.fetch({
    url: 'https://api.example.com/status',
    method: 'GET',
    timeoutMs: 1000,
  });
  assert.equal(fetchResult.status, 200);
  assert.equal(harness.sent[0].method, 'tool.call');

  const vfsResult = await session.vfs({
    op: 'stat',
    scope: '$WORKSPACE',
    path: 'src/index.mjs',
    instanceEpoch: 1,
  });
  assert.deepEqual(vfsResult, { size: 1024, mtime: 0 });
  assert.equal(harness.sent[1].method, 'tool.call');

  const kvResult = await session.kv({
    op: 'get',
    key: 'prefs.theme',
    instanceEpoch: 1,
  });
  assert.deepEqual(kvResult, { mode: 'dark' });
  assert.equal(harness.sent[2].method, 'tool.call');

  await session.commitUiFrame({
    slot: 'statusline',
    revision: 1,
    nodes: [{ kind: 'text', text: 'build ok' }],
  });
  assert.equal(harness.sent[3].method, 'ui.commit_frame');

  for (const outgoingFrame of harness.sent) {
    assert.doesNotThrow(() => validateFrame(outgoingFrame));
  }
});

test('fetch denial happens before any request is emitted', async () => {
  const harness = createHarness((request) => responseFor(request, fetchResponse()));
  const session = createSession(harness);

  await assertWireDenial(
    () =>
      session.fetch({
        url: 'https://blocked.example.org/status',
        method: 'GET',
        timeoutMs: 1000,
      }),
    'E_CAP_DENIED',
  );

  await assertSchemaRejection(() =>
    session.fetch({
      url: 'https://1.2.3.4/status',
      method: 'GET',
      timeoutMs: 1000,
    }),
  );

  assert.equal(harness.sent.length, 0);
});

test('kv budget failures are transient and do not reach the transport', async () => {
  const harness = createHarness((request) => responseFor(request, { mode: 'dark' }));
  const session = createSession(harness, 64);

  await session.kv({
    op: 'set',
    key: 'prefs.theme',
    value: 'dark',
    instanceEpoch: 1,
  });
  assert.equal(harness.sent.length, 1);

  await assertWireDenial(
    () =>
      session.kv({
        op: 'set',
        key: 'prefs.other',
        value: 'x'.repeat(512),
        instanceEpoch: 1,
      }),
    'E_RATE_LIMITED',
  );

  assert.equal(harness.sent.length, 1);
  assert.ok(session.getState().kvBytesUsed > 0);
});

test('ui revision and rate limits drop frames without repairing them', async () => {
  const harness = createHarness((request) => responseFor(request, committedUiDecision()));
  const session = createSession(harness);

  await session.commitUiFrame({
    slot: 'statusline',
    revision: 1,
    nodes: [{ kind: 'text', text: 'first' }],
  });
  assert.equal(harness.sent.length, 1);

  await assertWireDenial(
    () =>
      session.commitUiFrame({
        slot: 'statusline',
        revision: 1,
        nodes: [{ kind: 'text', text: 'duplicate revision' }],
      }),
    'E_RATE_LIMITED',
  );

  assert.equal(harness.sent.length, 1);
});

test('session boot performs capabilities, hooks, registrations, and UI in order', async () => {
  const harness = createHarness((request) => {
    if (request.method === 'capability.request') {
      return responseFor(request, grantedCapabilityDecision());
    }
    if (request.method === 'event.subscribe') {
      return responseFor(request, null);
    }
    if (request.method === 'tool.register') {
      return responseFor(request, null);
    }
    return responseFor(request, committedUiDecision());
  });
  const session = createSession(harness);

  const boot = await session.boot({
    capabilities: [
      {
        capability: 'tools',
        target: 'demo_tool',
        pluginId: 'demo',
        instanceEpoch: 1,
      },
    ],
    hooks: ['session_start'],
    registrations: [
      {
        name: 'demo_tool',
        description: 'demo',
        parameters: { type: 'object' },
        pluginId: 'demo',
        instanceEpoch: 1,
      },
    ],
    initialFrame: {
      slot: 'statusline',
      revision: 1,
      nodes: [{ kind: 'text', text: 'ready' }],
    },
  });

  const methods = harness.sent.map((frame) => frame.method);
  assert.deepEqual(methods, [
    'capability.request',
    'event.subscribe',
    'tool.register',
    'ui.commit_frame',
  ]);
  assert.deepEqual(
    boot.steps.map((step) => step.step),
    ['capabilities', 'hooks', 'registrations', 'initialFrame'],
  );
  assert.equal(Object.isFrozen(boot), true);
});

test('wire denials and schema failures do not convert into each other', async () => {
  const denial = wireDenial(
    'E_CAP_DENIED',
    'capability request',
    'must match the session',
    'other',
  );

  assert.ok(denial instanceof SdkWireError);
  assert.ok(!(denial instanceof SchemaError));
  assert.notEqual(denial.membrane, 'schema-fail');

  const schemaFailure = new SchemaError('E_SCHEMA_INVALID', 'sdk', 'field', 'actual');
  assert.ok(schemaFailure instanceof SchemaError);
  assert.ok(!(schemaFailure instanceof SdkWireError));
  assert.notEqual(schemaFailure.membrane, 'wire-fail');
});
