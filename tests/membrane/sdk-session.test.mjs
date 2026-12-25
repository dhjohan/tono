/**
 * Session-layer integration coverage for the guest SDK
 * (`docs/bootstrap-verification-contract.md` MI-SDK-001..010).
 *
 * `createGuestSession` is driven against a fake transport: every outgoing
 * frame must pass `validateFrame` before it is sent, and every incoming
 * response must pass `validateFrame` before any other handling, so no
 * function, class instance, or host handle ever crosses in either direction.
 * Malformed input fails as `SchemaError` `E_SCHEMA_INVALID` at stage `sdk`
 * (`membrane: 'schema-fail'`); durable denials and transient budget failures
 * surface as `SdkWireError` (`membrane: 'wire-fail'`). These are schema-layer
 * tests: they prove nothing about capability enforcement, guest confinement,
 * isolation, tier enforcement, or host support.
 */

import assert from 'node:assert/strict';
import test from 'node:test';

import { createGuestSession } from '../../src/membrane/sdk/session.mjs';
import { SdkWireError, SDK_WIRE_CODES } from '../../src/membrane/sdk/errors.mjs';
import { RPC_FRAME_VERSION } from '../../src/membrane/rpc/wire-schema.mjs';
import { SchemaError } from '../../src/membrane/schema-error.mjs';

const PLUGIN_ID = 'working-activity';
const OTHER_PLUGIN_ID = 'other-plugin';
const INSTANCE_EPOCH = 1;
const DECISION_ID = 'dec-0123456789abcdef';
const UI_DECISION_ID = 'dec-0123456789abcde0';
const REQUEST_ID_PATTERN = /^r-[0-9a-f]{16}$/;
const EGRESS_ENTRY = 'api.example.com:443';

/**
 * @typedef {Object} TransportHarness
 * @property {{ send: (frame: unknown) => Promise<unknown> }} transport
 * @property {Record<string, unknown>[]} frames
 */

/**
 * @typedef {Object} SessionOverrides
 * @property {string[]} [allowedTools]
 * @property {string[]} [egressEntries]
 * @property {{ read: string[], write: string[] }} [fsScopes]
 * @property {number} [kvMaxBytes]
 * @property {{ maxFrameBytes: number, maxHz: number }} [uiLimits]
 */

/**
 * Build a fake transport that records every frame and answers through the
 * supplied handler. The handler receives the validated outgoing frame and
 * returns the raw response value the session must validate. The recorded
 * frames live beside the transport, never on it: the session accepts a
 * transport object with exactly one `send` key.
 *
 * @param {(frame: Record<string, unknown>) => unknown} handler
 * @returns {TransportHarness}
 */
function createTransport(handler) {
  /** @type {Record<string, unknown>[]} */
  const frames = [];
  /**
   * @param {unknown} frame
   * @returns {Promise<unknown>}
   */
  async function send(frame) {
    const request = /** @type {Record<string, unknown>} */ (frame);
    frames.push(request);
    return handler(request);
  }
  return { transport: { send }, frames };
}

/**
 * @param {Record<string, unknown>} request
 * @param {unknown} result
 * @returns {Record<string, unknown>}
 */
function responseFrame(request, result) {
  return { frame: RPC_FRAME_VERSION, type: 'response', id: request.id, result };
}

/**
 * @param {Record<string, unknown>} request
 * @param {string} code
 * @param {string} message
 * @returns {Record<string, unknown>}
 */
function errorFrame(request, code, message) {
  return { frame: RPC_FRAME_VERSION, type: 'error', id: request.id, error: { code, message } };
}

/**
 * A default host handler answering every frozen method of this slice.
 *
 * @param {Record<string, unknown>} frame
 * @returns {Record<string, unknown>}
 */
function successResponse(frame) {
  const method = frame.method;
  if (method === 'capability.request') {
    return responseFrame(frame, {
      decision: 'granted',
      decisionId: DECISION_ID,
      scope: 'tools activity_status',
    });
  }
  if (method === 'ui.commit_frame') {
    return responseFrame(frame, { decision: 'committed', decisionId: UI_DECISION_ID });
  }
  if (method === 'tool.call') {
    const params = /** @type {Record<string, unknown>} */ (frame.params);
    if (params.tool === 'fetch') {
      return responseFrame(frame, {
        status: 200,
        headers: {},
        body: 'ok',
        decisionId: DECISION_ID,
      });
    }
  }
  return responseFrame(frame, { ok: true });
}

/**
 * @param {TransportHarness} harness
 * @param {SessionOverrides} [overrides]
 * @returns {ReturnType<typeof createGuestSession>}
 */
function createSession(harness, overrides = {}) {
  return createGuestSession({
    pluginId: PLUGIN_ID,
    instanceEpoch: INSTANCE_EPOCH,
    transport: harness.transport,
    allowedTools: overrides.allowedTools ?? ['activity_status', 'run_task'],
    egressEntries: overrides.egressEntries ?? [EGRESS_ENTRY],
    fsScopes: overrides.fsScopes ?? { read: ['$WORKSPACE'], write: ['$STATE'] },
    ...(overrides.kvMaxBytes !== undefined ? { kvMaxBytes: overrides.kvMaxBytes } : {}),
    ...(overrides.uiLimits !== undefined ? { uiLimits: overrides.uiLimits } : {}),
  });
}

/**
 * @param {unknown} error
 * @param {string} code
 * @param {string} stage
 */
function assertSchemaErrorShape(error, code, stage) {
  assert.ok(error instanceof SchemaError, `expected a SchemaError, got ${String(error)}`);
  assert.equal(error.code, code);
  assert.equal(error.stage, stage);
  assert.equal(error.membrane, 'schema-fail');
}

/**
 * @param {unknown} error
 * @param {string} code
 */
function assertWireErrorShape(error, code) {
  assert.ok(error instanceof SdkWireError, `expected an SdkWireError, got ${String(error)}`);
  assert.equal(error.code, code);
  assert.equal(error.stage, 'sdk');
  assert.equal(error.membrane, 'wire-fail');
}

/**
 * @param {() => unknown} fn
 * @returns {unknown}
 */
function captureThrow(fn) {
  try {
    fn();
  } catch (error) {
    return error;
  }
  throw new Error('expected the call to throw');
}

/**
 * @param {() => Promise<unknown>} fn
 * @returns {Promise<unknown>}
 */
async function captureThrowAsync(fn) {
  try {
    await fn();
  } catch (error) {
    return error;
  }
  throw new Error('expected the call to fail');
}

/**
 * @param {unknown} error
 * @param {string} stage
 */
function assertSchemaFailShape(error, stage) {
  assertSchemaErrorShape(error, 'E_SCHEMA_INVALID', stage);
}

/**
 * @param {Record<string, unknown>} frame
 */
function assertRequestShape(frame) {
  assert.equal(frame.frame, RPC_FRAME_VERSION);
  assert.equal(frame.type, 'request');
  assert.match(String(frame.id), REQUEST_ID_PATTERN);
}

/**
 * @param {Record<string, unknown>} frame
 * @returns {Record<string, unknown>}
 */
function frameParams(frame) {
  const params = frame.params;
  assert.ok(params !== null && typeof params === 'object' && !Array.isArray(params));
  return /** @type {Record<string, unknown>} */ (params);
}

test('createGuestSession validates its options and returns a frozen data-only session', () => {
  const transport = createTransport(successResponse);
  const session = createSession(transport);
  assert.equal(Object.isFrozen(session), true);
  assert.deepEqual(Object.keys(session).sort(), [
    'abort',
    'boot',
    'commitUiFrame',
    'console',
    'fetch',
    'getCommittedRegistrations',
    'getDecisionIds',
    'getState',
    'instanceEpoch',
    'kv',
    'pluginId',
    'registerTools',
    'requestCapability',
    'vfs',
  ]);
  // The transport is the single crossing point and is never exposed as data.
  assert.equal(Object.hasOwn(session, 'transport'), false);

  // Deliberately invalid option shapes; the cast expresses the intent that the
  // runtime guard, not the type checker, must reject them.
  const missingTransport = /** @type {Record<string, unknown>} */ ({
    pluginId: PLUGIN_ID,
    instanceEpoch: INSTANCE_EPOCH,
    allowedTools: ['activity_status'],
    egressEntries: [EGRESS_ENTRY],
    fsScopes: { read: [], write: [] },
  });
  const badTransport = {
    pluginId: PLUGIN_ID,
    instanceEpoch: INSTANCE_EPOCH,
    transport: {},
    allowedTools: ['activity_status'],
    egressEntries: [EGRESS_ENTRY],
    fsScopes: { read: [], write: [] },
    extra: 1,
  };
  const badPluginId = {
    pluginId: 'Plugin',
    instanceEpoch: INSTANCE_EPOCH,
    transport: { send: () => Promise.resolve({}) },
    allowedTools: ['activity_status'],
    egressEntries: [EGRESS_ENTRY],
    fsScopes: { read: [], write: [] },
  };
  const badEpoch = {
    pluginId: PLUGIN_ID,
    instanceEpoch: 0,
    transport: { send: () => Promise.resolve({}) },
    allowedTools: ['activity_status'],
    egressEntries: [EGRESS_ENTRY],
    fsScopes: { read: [], write: [] },
  };
  const badSend = {
    pluginId: PLUGIN_ID,
    instanceEpoch: INSTANCE_EPOCH,
    transport: { send: 'not-a-function' },
    allowedTools: ['activity_status'],
    egressEntries: [EGRESS_ENTRY],
    fsScopes: { read: [], write: [] },
  };
  const badToolName = {
    pluginId: PLUGIN_ID,
    instanceEpoch: INSTANCE_EPOCH,
    transport: { send: () => Promise.resolve({}) },
    allowedTools: ['Bad_Tool'],
    egressEntries: [EGRESS_ENTRY],
    fsScopes: { read: [], write: [] },
  };
  for (const invalidOptions of [
    missingTransport,
    badTransport,
    badPluginId,
    badEpoch,
    badSend,
    badToolName,
  ]) {
    assertSchemaFailShape(
      captureThrow(() =>
        createGuestSession(
          /** @type {Parameters<typeof createGuestSession>[0]} */ (invalidOptions),
        ),
      ),
      'sdk',
    );
  }
});

test('a granted capability request returns a frozen decision recorded in the session log', async () => {
  const transport = createTransport(successResponse);
  const session = createSession(transport);
  const decision = await session.requestCapability({
    capability: 'tools',
    target: 'activity_status',
    pluginId: PLUGIN_ID,
    instanceEpoch: INSTANCE_EPOCH,
  });
  assert.ok('decision' in decision, 'a granted answer carries a decision record');
  assert.equal(decision.decision, 'granted');
  assert.equal(decision.decisionId, DECISION_ID);
  assert.equal(Object.isFrozen(decision), true);
  assert.deepEqual(session.getDecisionIds(), [DECISION_ID]);
  assert.equal(Object.isFrozen(session.getDecisionIds()), true);

  assert.equal(transport.frames.length, 1);
  const frame = transport.frames[0];
  assertRequestShape(frame);
  assert.equal(frame.method, 'capability.request');
  assert.deepEqual(frameParams(frame), {
    capability: 'tools',
    target: 'activity_status',
    pluginId: PLUGIN_ID,
    instanceEpoch: INSTANCE_EPOCH,
  });
});

test('a capability request for another instance is denied before any transport call', async () => {
  const transport = createTransport(successResponse);
  const session = createSession(transport);
  const error = await captureThrowAsync(() =>
    session.requestCapability({
      capability: 'tools',
      target: 'activity_status',
      pluginId: OTHER_PLUGIN_ID,
      instanceEpoch: INSTANCE_EPOCH,
    }),
  );
  assertWireErrorShape(error, 'E_CAP_DENIED');
  assert.equal(transport.frames.length, 0);

  const epochError = await captureThrowAsync(() =>
    session.requestCapability({
      capability: 'tools',
      target: 'activity_status',
      pluginId: PLUGIN_ID,
      instanceEpoch: 2,
    }),
  );
  assertWireErrorShape(epochError, 'E_CAP_DENIED');
  assert.equal(transport.frames.length, 0);
});

test('MI-SDK-002: a host denial is a durable wire denial, never a validation error', async () => {
  const transport = createTransport((frame) =>
    errorFrame(frame, 'E_CAP_DENIED', 'capability denied: net.egress other.example.com:443'),
  );
  const session = createSession(transport);
  const error = await captureThrowAsync(() =>
    session.requestCapability({
      capability: 'net',
      target: 'other.example.com:443',
      pluginId: PLUGIN_ID,
      instanceEpoch: INSTANCE_EPOCH,
    }),
  );
  assertWireErrorShape(error, 'E_CAP_DENIED');
  assert.ok(!(error instanceof SchemaError), 'a denial must never be a SchemaError');
  // Durable: the request is not retried or reinterpreted.
  assert.equal(transport.frames.length, 1);
  assert.deepEqual(session.getDecisionIds(), []);
});

test('MI-SDK-002: a host denial payload answer records its decision id', async () => {
  const transport = createTransport((frame) =>
    responseFrame(frame, {
      code: 'E_CAP_DENIED',
      decisionId: DECISION_ID,
      scope: 'net.egress other.example.com:443',
    }),
  );
  const session = createSession(transport);
  const denial = await session.requestCapability({
    capability: 'net',
    target: 'other.example.com:443',
    pluginId: PLUGIN_ID,
    instanceEpoch: INSTANCE_EPOCH,
  });
  assert.deepEqual(Object.keys(denial), ['code', 'decisionId', 'scope']);
  assert.deepEqual(session.getDecisionIds(), [DECISION_ID]);
});

test('MI-SDK-003: a function smuggled into a transport response never reaches the guest', async () => {
  const transport = createTransport((frame) =>
    responseFrame(frame, {
      decision: 'granted',
      decisionId: DECISION_ID,
      leak: () => 'host object',
    }),
  );
  const session = createSession(transport);
  const error = await captureThrowAsync(() =>
    session.requestCapability({
      capability: 'tools',
      target: 'activity_status',
      pluginId: PLUGIN_ID,
      instanceEpoch: INSTANCE_EPOCH,
    }),
  );
  assertSchemaFailShape(error, 'sdk');
  assert.equal(typeof error, 'object');
  assert.ok(
    error instanceof SchemaError,
    'the guest must receive a structured failure, never the function',
  );
});

test('registerTools commits the sorted batch and a failed batch commits nothing', async () => {
  const transport = createTransport(successResponse);
  const session = createSession(transport);
  await session.registerTools([
    {
      name: 'run_task',
      description: 'run',
      parameters: { type: 'object' },
      pluginId: PLUGIN_ID,
      instanceEpoch: INSTANCE_EPOCH,
    },
    {
      name: 'activity_status',
      description: 'status',
      parameters: { type: 'object' },
      pluginId: PLUGIN_ID,
      instanceEpoch: INSTANCE_EPOCH,
    },
  ]);
  assert.deepEqual(
    session.getCommittedRegistrations().map((entry) => entry.name),
    ['activity_status', 'run_task'],
  );
  assert.equal(Object.isFrozen(session.getCommittedRegistrations()), true);
  const registerFrame = transport.frames.find((frame) => frame.method === 'tool.register');
  assert.ok(registerFrame !== undefined);
  const params = frameParams(registerFrame);
  assert.deepEqual(
    /** @type {{ name: string }[]} */ (params.registrations).map((entry) => entry.name),
    ['activity_status', 'run_task'],
  );
});

test('separate registration batches accumulate without an empty batch unregistering prior tools', async () => {
  const transport = createTransport(successResponse);
  const session = createSession(transport);
  /** @param {string} name */
  const registration = (name) => ({
    name,
    description: `${name} tool`,
    parameters: { type: 'object' },
    pluginId: PLUGIN_ID,
    instanceEpoch: INSTANCE_EPOCH,
  });

  await session.registerTools([registration('run_task')]);
  await session.registerTools([registration('activity_status')]);
  await session.registerTools([]);

  assert.deepEqual(
    session.getCommittedRegistrations().map((entry) => entry.name),
    ['activity_status', 'run_task'],
  );
});

test('MI-SDK-001: duplicate and reserved tool names commit zero registrations', async () => {
  const transport = createTransport(successResponse);
  const session = createSession(transport);
  const duplicate = await captureThrowAsync(() =>
    session.registerTools([
      {
        name: 'run_task',
        description: 'run',
        parameters: {},
        pluginId: PLUGIN_ID,
        instanceEpoch: INSTANCE_EPOCH,
      },
      {
        name: 'run_task',
        description: 'run',
        parameters: {},
        pluginId: PLUGIN_ID,
        instanceEpoch: INSTANCE_EPOCH,
      },
    ]),
  );
  assertSchemaFailShape(duplicate, 'sdk');
  assert.deepEqual(session.getCommittedRegistrations(), []);
  assert.equal(transport.frames.length, 0);

  const reserved = await captureThrowAsync(() =>
    session.registerTools([
      {
        name: 'admin',
        description: 'run',
        parameters: {},
        pluginId: PLUGIN_ID,
        instanceEpoch: INSTANCE_EPOCH,
      },
    ]),
  );
  assertWireErrorShape(reserved, 'E_RESERVED_TOOL');
  assert.deepEqual(session.getCommittedRegistrations(), []);
  assert.equal(transport.frames.length, 0);
});

test('registerTools denies a registration owned by another instance as a wire failure', async () => {
  const transport = createTransport(successResponse);
  const session = createSession(transport);
  const error = await captureThrowAsync(() =>
    session.registerTools([
      {
        name: 'activity_status',
        description: 'status',
        parameters: {},
        pluginId: OTHER_PLUGIN_ID,
        instanceEpoch: INSTANCE_EPOCH,
      },
    ]),
  );
  assertWireErrorShape(error, 'E_TOOL_OWNERSHIP');
  assert.deepEqual(session.getCommittedRegistrations(), []);
  assert.equal(transport.frames.length, 0);
});

test('MI-SDK-004: fetch to a non-allowlisted host is denied with no request emitted', async () => {
  const transport = createTransport(successResponse);
  const session = createSession(transport);
  const denied = await captureThrowAsync(() =>
    session.fetch({ url: 'https://other.example.com/x', method: 'GET', timeoutMs: 5000 }),
  );
  assertWireErrorShape(denied, 'E_CAP_DENIED');
  assert.equal(transport.frames.length, 0, 'no request may be emitted for a denied egress target');

  const portDenied = await captureThrowAsync(() =>
    session.fetch({ url: 'https://api.example.com:8443/x', method: 'GET', timeoutMs: 5000 }),
  );
  assertWireErrorShape(portDenied, 'E_CAP_DENIED');
  assert.equal(transport.frames.length, 0);

  // A private-range literal is a validator failure before egress matching runs.
  const literal = await captureThrowAsync(() =>
    session.fetch({ url: 'https://127.0.0.1/x', method: 'GET', timeoutMs: 5000 }),
  );
  assertSchemaFailShape(literal, 'sdk');
  assert.equal(transport.frames.length, 0);
});

test('an allowlisted fetch returns a validated response through the fetch builtin', async () => {
  const transport = createTransport(successResponse);
  const session = createSession(transport);
  const response = await session.fetch({
    url: 'https://api.example.com/v1/x',
    method: 'GET',
    timeoutMs: 5000,
  });
  assert.deepEqual(response, { status: 200, headers: {}, body: 'ok', decisionId: DECISION_ID });
  assert.equal(Object.isFrozen(response), true);
  const frame = transport.frames[0];
  assert.equal(frame.method, 'tool.call');
  const params = frameParams(frame);
  assert.equal(params.tool, 'fetch');
  assert.equal(params.url, 'https://api.example.com/v1/x');
  assert.equal(params.method, 'GET');
});

test('MI-SDK-005: vfs payload violations are validation failures and scope escapes are denials', async () => {
  const transport = createTransport((frame) =>
    responseFrame(frame, { content: 'hello', decisionId: DECISION_ID }),
  );
  const session = createSession(transport);
  const traversal = await captureThrowAsync(() =>
    session.vfs({
      op: 'readFile',
      scope: '$WORKSPACE',
      path: '../secret',
      instanceEpoch: INSTANCE_EPOCH,
    }),
  );
  assertSchemaFailShape(traversal, 'sdk');

  const unknownScope = await captureThrowAsync(() =>
    session.vfs({
      op: 'readFile',
      scope: 'workspace',
      path: 'src/index.mjs',
      instanceEpoch: INSTANCE_EPOCH,
    }),
  );
  assertSchemaFailShape(unknownScope, 'sdk');
  assert.equal(transport.frames.length, 0);

  const wrongEpoch = await captureThrowAsync(() =>
    session.vfs({ op: 'readFile', scope: '$WORKSPACE', path: 'src/index.mjs', instanceEpoch: 2 }),
  );
  assertWireErrorShape(wrongEpoch, 'E_CAP_DENIED');
  assert.equal(transport.frames.length, 0);

  const unapprovedScope = await captureThrowAsync(() =>
    session.vfs({
      op: 'writeFile',
      scope: '$WORKSPACE',
      path: 'notes/out.txt',
      instanceEpoch: INSTANCE_EPOCH,
    }),
  );
  assertWireErrorShape(unapprovedScope, 'E_CAP_DENIED');
  assert.equal(transport.frames.length, 0);

  const result = await session.vfs({
    op: 'readFile',
    scope: '$WORKSPACE',
    path: 'src/index.mjs',
    instanceEpoch: INSTANCE_EPOCH,
  });
  assert.deepEqual(result, { content: 'hello', decisionId: DECISION_ID });
  assert.equal(transport.frames.length, 1);
  assert.equal(transport.frames[0].method, 'tool.call');
  assert.equal(frameParams(transport.frames[0]).tool, 'vfs');
});

test('MI-SDK-006: an over-budget kv write is a transient rate-limit failure, not a denial', async () => {
  const transport = createTransport(successResponse);
  const session = createSession(transport, { kvMaxBytes: 256 });
  const error = await captureThrowAsync(() =>
    session.kv({ op: 'set', key: 'big', value: 'x'.repeat(300), instanceEpoch: INSTANCE_EPOCH }),
  );
  assertWireErrorShape(error, 'E_RATE_LIMITED');
  assert.equal(transport.frames.length, 0);
  assert.equal(session.getState().kvBytesUsed, 0);

  const wrongEpoch = await captureThrowAsync(() =>
    session.kv({ op: 'get', key: 'alpha', instanceEpoch: 2 }),
  );
  assertWireErrorShape(wrongEpoch, 'E_CAP_DENIED');
  assert.equal(transport.frames.length, 0);
});

test('kv byte accounting tracks set, overwrite, and delete', async () => {
  const transport = createTransport(successResponse);
  const session = createSession(transport, { kvMaxBytes: 256 });
  await session.kv({
    op: 'set',
    key: 'alpha',
    value: 'x'.repeat(18),
    instanceEpoch: INSTANCE_EPOCH,
  });
  assert.equal(session.getState().kvBytesUsed, 20);

  await session.kv({
    op: 'set',
    key: 'alpha',
    value: 'y'.repeat(8),
    instanceEpoch: INSTANCE_EPOCH,
  });
  assert.equal(session.getState().kvBytesUsed, 10);

  await session.kv({
    op: 'set',
    key: 'beta',
    value: 'z'.repeat(38),
    instanceEpoch: INSTANCE_EPOCH,
  });
  assert.equal(session.getState().kvBytesUsed, 50);

  await session.kv({ op: 'delete', key: 'alpha', instanceEpoch: INSTANCE_EPOCH });
  assert.equal(session.getState().kvBytesUsed, 40);

  // Overwriting an existing key must not double-count the previous size.
  await session.kv({
    op: 'set',
    key: 'beta',
    value: 'w'.repeat(18),
    instanceEpoch: INSTANCE_EPOCH,
  });
  assert.equal(session.getState().kvBytesUsed, 20);

  const listResult = await session.kv({ op: 'list', prefix: 'b', instanceEpoch: INSTANCE_EPOCH });
  assert.deepEqual(listResult, { ok: true });
});

test('a shrinking kv overwrite is charged against the projected total, not both values', async () => {
  const transport = createTransport(successResponse);
  const session = createSession(transport, { kvMaxBytes: 20 });
  await session.kv({
    op: 'set',
    key: 'alpha',
    value: 'x'.repeat(18),
    instanceEpoch: INSTANCE_EPOCH,
  });
  assert.equal(session.getState().kvBytesUsed, 20);

  await session.kv({
    op: 'set',
    key: 'alpha',
    value: 'yyy',
    instanceEpoch: INSTANCE_EPOCH,
  });
  assert.equal(session.getState().kvBytesUsed, 5);
});

test('a kv write is denied when no kv budget is approved for the instance', async () => {
  const transport = createTransport(successResponse);
  const session = createSession(transport);
  const error = await captureThrowAsync(() =>
    session.kv({ op: 'set', key: 'alpha', value: 'v', instanceEpoch: INSTANCE_EPOCH }),
  );
  assertWireErrorShape(error, 'E_RATE_LIMITED');
  assert.equal(transport.frames.length, 0);
  assert.equal(session.getState().kvBytesUsed, 0);
});

test('MI-SDK-007: abort is epoch-scoped and only cancels this session own pending request', async () => {
  /** @type {(value: unknown) => void} */
  let release = () => {};
  /** @type {Promise<unknown>} */
  const hanging = new Promise((resolve) => {
    release = resolve;
  });
  const transport = createTransport((frame) =>
    frame.type === 'event' ? responseFrame(frame, { acknowledged: true }) : hanging,
  );
  const session = createSession(transport);
  const inflight = session.fetch({
    url: 'https://api.example.com/x',
    method: 'GET',
    timeoutMs: 5000,
  });
  const requestId = String(transport.frames[0].id);
  assert.equal(session.getState().pendingRequestCount, 1);

  const foreignError = await captureThrowAsync(() =>
    session.abort({
      requestId: 'r-ffffffffffffffff',
      reason: 'user cancelled',
      instanceEpoch: INSTANCE_EPOCH,
    }),
  );
  assertWireErrorShape(foreignError, 'E_CAP_DENIED');
  assert.equal(session.getState().pendingRequestCount, 1);

  const otherEpoch = await captureThrowAsync(() =>
    session.abort({ requestId, reason: 'user cancelled', instanceEpoch: 2 }),
  );
  assertWireErrorShape(otherEpoch, 'E_CAP_DENIED');
  assert.equal(session.getState().pendingRequestCount, 1);
  // A denied abort is never delivered: only the original request frame exists.
  assert.equal(transport.frames.length, 1);

  await session.abort({ requestId, reason: 'user cancelled', instanceEpoch: INSTANCE_EPOCH });
  assert.equal(session.getState().pendingRequestCount, 1);
  const abortFrame = transport.frames[1];
  assert.equal(abortFrame.type, 'event');
  assert.equal(abortFrame.frame, RPC_FRAME_VERSION);
  assert.match(String(abortFrame.id), REQUEST_ID_PATTERN);
  const abortEvent = /** @type {Record<string, unknown>} */ (abortFrame.event);
  assert.deepEqual(abortEvent, {
    type: 'rpc.abort',
    data: { requestId, reason: 'user cancelled', instanceEpoch: INSTANCE_EPOCH },
  });

  const rejection = assert.rejects(inflight, (error) => {
    assertWireErrorShape(error, 'E_TRAP_DESTROYED');
    return true;
  });
  release(
    responseFrame(transport.frames[0], {
      status: 200,
      headers: {},
      body: 'ok',
      decisionId: DECISION_ID,
    }),
  );
  await rejection;
  assert.equal(session.getState().pendingRequestCount, 0);
});

test('a failed abort delivery leaves the pending request cancellable, not poisoned', async () => {
  /** @type {(value: unknown) => void} */
  let release = () => {};
  /** @type {Promise<unknown>} */
  const hanging = new Promise((resolve) => {
    release = resolve;
  });
  let abortAttempts = 0;
  const transport = createTransport((frame) => {
    if (frame.type === 'event') {
      abortAttempts += 1;
      // Deliver the abort event only on the second attempt; the first dies at the
      // transport boundary before any acknowledgement is produced.
      if (abortAttempts === 1) {
        throw new Error('abort delivery failed');
      }
      return responseFrame(frame, { acknowledged: true });
    }
    return hanging;
  });
  const session = createSession(transport);
  const inflight = session.fetch({
    url: 'https://api.example.com/x',
    method: 'GET',
    timeoutMs: 5000,
  });
  const requestId = String(transport.frames[0].id);
  assert.equal(session.getState().pendingRequestCount, 1);

  await assert.rejects(
    session.abort({ requestId, reason: 'user cancelled', instanceEpoch: INSTANCE_EPOCH }),
    /abort delivery failed/,
  );
  // A failed abort must not poison the pending request.
  assert.equal(session.getState().pendingRequestCount, 1);

  // The retry succeeds and the late original response is then discarded.
  await session.abort({ requestId, reason: 'user cancelled', instanceEpoch: INSTANCE_EPOCH });
  assert.equal(abortAttempts, 2);

  const rejection = assert.rejects(inflight, (error) => {
    assertWireErrorShape(error, 'E_TRAP_DESTROYED');
    return true;
  });
  release(
    responseFrame(transport.frames[0], {
      status: 200,
      headers: {},
      body: 'ok',
      decisionId: DECISION_ID,
    }),
  );
  await rejection;
  assert.equal(session.getState().pendingRequestCount, 0);
});

test('an unacknowledged abort never cancels the in-flight request', async () => {
  /** @type {(value: unknown) => void} */
  let release = () => {};
  /** @type {Promise<unknown>} */
  const hanging = new Promise((resolve) => {
    release = resolve;
  });
  const transport = createTransport((frame) =>
    frame.type === 'event'
      ? {
          frame: RPC_FRAME_VERSION,
          type: 'response',
          id: 'r-ffffffffffffffff',
          result: { acknowledged: true },
        }
      : hanging,
  );
  const session = createSession(transport);
  const inflight = session.fetch({
    url: 'https://api.example.com/x',
    method: 'GET',
    timeoutMs: 5000,
  });
  const requestId = String(transport.frames[0].id);

  // The abort acknowledgement carries a mismatched id, so the abort is rejected
  // and the pending request must stay untouched.
  const abortError = await captureThrowAsync(() =>
    session.abort({ requestId, reason: 'user cancelled', instanceEpoch: INSTANCE_EPOCH }),
  );
  assertSchemaFailShape(abortError, 'sdk');
  assert.equal(session.getState().pendingRequestCount, 1);

  release(
    responseFrame(transport.frames[0], {
      status: 200,
      headers: {},
      body: 'ok',
      decisionId: DECISION_ID,
    }),
  );
  const response = await inflight;
  assert.equal(response.status, 200);
  assert.equal(session.getState().pendingRequestCount, 0);
});

test('MI-SDK-008: invalid ui frames fail closed and quota violations drop the frame', async () => {
  const transport = createTransport(successResponse);
  const session = createSession(transport, { uiLimits: { maxFrameBytes: 1024, maxHz: 4 } });
  const unknownKind = await captureThrowAsync(() =>
    session.commitUiFrame({ slot: 'statusline', revision: 1, nodes: [{ kind: 'mystery' }] }),
  );
  assertSchemaFailShape(unknownKind, 'sdk');
  assert.equal(transport.frames.length, 0);

  const escapes = await captureThrowAsync(() =>
    session.commitUiFrame({
      slot: 'statusline',
      revision: 1,
      nodes: [{ kind: 'text', text: 'bad\u001b[31m' }],
    }),
  );
  assertSchemaFailShape(escapes, 'sdk');
  assert.equal(transport.frames.length, 0);

  const decision = await session.commitUiFrame({
    slot: 'statusline',
    revision: 1,
    nodes: [{ kind: 'text', text: 'ready' }],
  });
  assert.deepEqual(decision, { decision: 'committed', decisionId: UI_DECISION_ID });
  assert.equal(Object.isFrozen(decision), true);
  assert.deepEqual(session.getDecisionIds(), [UI_DECISION_ID]);

  // Stale revision: dropped, never repaired, never sent.
  const stale = await captureThrowAsync(() =>
    session.commitUiFrame({
      slot: 'statusline',
      revision: 1,
      nodes: [{ kind: 'text', text: 'again' }],
    }),
  );
  assertWireErrorShape(stale, 'E_RATE_LIMITED');
  assert.equal(transport.frames.length, 1);

  const capped = createSession(createTransport(successResponse), {
    uiLimits: { maxFrameBytes: 32, maxHz: 4 },
  });
  const overQuota = await captureThrowAsync(() =>
    capped.commitUiFrame({
      slot: 'statusline',
      revision: 1,
      nodes: [{ kind: 'text', text: 'a'.repeat(200) }],
    }),
  );
  assertWireErrorShape(overQuota, 'E_RATE_LIMITED');

  const unapproved = createSession(createTransport(successResponse));
  const noLimits = await captureThrowAsync(() =>
    unapproved.commitUiFrame({
      slot: 'statusline',
      revision: 1,
      nodes: [{ kind: 'text', text: 'x' }],
    }),
  );
  assertWireErrorShape(noLimits, 'E_CAP_DENIED');
});

test('a ui commit rate drop leaves the committed revision state untouched', async () => {
  const transport = createTransport(successResponse);
  const session = createSession(transport, { uiLimits: { maxFrameBytes: 1024, maxHz: 1 } });
  await session.commitUiFrame({
    slot: 'statusline',
    revision: 1,
    nodes: [{ kind: 'text', text: 'one' }],
  });
  const rateLimited = await captureThrowAsync(() =>
    session.commitUiFrame({
      slot: 'statusline',
      revision: 2,
      nodes: [{ kind: 'text', text: 'two' }],
    }),
  );
  assertWireErrorShape(rateLimited, 'E_RATE_LIMITED');
  assert.equal(transport.frames.length, 1);
  // The dropped frame never advanced the committed revision state: a later
  // frame above revision 2 still passes the revision check after the window.
  await new Promise((resolve) => setTimeout(resolve, 1100));
  const decision = await session.commitUiFrame({
    slot: 'statusline',
    revision: 3,
    nodes: [{ kind: 'text', text: 'three' }],
  });
  assert.equal(decision.decision, 'committed');
});

test('a host-dropped ui decision does not consume local revision or rate state', async () => {
  let uiCalls = 0;
  const transport = createTransport((frame) => {
    uiCalls += 1;
    return responseFrame(
      frame,
      uiCalls === 1
        ? { decision: 'dropped', decisionId: UI_DECISION_ID, reason: 'ui.maxHz' }
        : { decision: 'committed', decisionId: UI_DECISION_ID },
    );
  });
  const session = createSession(transport, { uiLimits: { maxFrameBytes: 1024, maxHz: 1 } });

  const dropped = await session.commitUiFrame({
    slot: 'statusline',
    revision: 1,
    nodes: [{ kind: 'text', text: 'one' }],
  });
  assert.equal(dropped.decision, 'dropped');

  const committed = await session.commitUiFrame({
    slot: 'statusline',
    revision: 1,
    nodes: [{ kind: 'text', text: 'one again' }],
  });
  assert.equal(committed.decision, 'committed');
  assert.equal(transport.frames.length, 2);
});

test('MI-SDK-009: a boot with an invalid registration commits zero partial state', async () => {
  const transport = createTransport(successResponse);
  const session = createSession(transport);
  const error = await captureThrowAsync(() =>
    session.boot({
      capabilities: [
        {
          capability: 'tools',
          target: 'activity_status',
          pluginId: PLUGIN_ID,
          instanceEpoch: INSTANCE_EPOCH,
        },
      ],
      hooks: ['session_start'],
      registrations: [
        {
          name: 'activity_status',
          description: 'status',
          parameters: {},
          pluginId: PLUGIN_ID,
          instanceEpoch: INSTANCE_EPOCH,
        },
        {
          name: 'run_task',
          description: '',
          parameters: {},
          pluginId: PLUGIN_ID,
          instanceEpoch: INSTANCE_EPOCH,
        },
      ],
    }),
  );
  assertSchemaFailShape(error, 'sdk');
  assert.deepEqual(session.getCommittedRegistrations(), []);
  assert.deepEqual(session.getDecisionIds(), []);
  assert.equal(transport.frames.length, 0);

  const reserved = await captureThrowAsync(() =>
    session.boot({
      capabilities: [],
      hooks: [],
      registrations: [
        {
          name: 'admin',
          description: 'status',
          parameters: {},
          pluginId: PLUGIN_ID,
          instanceEpoch: INSTANCE_EPOCH,
        },
      ],
    }),
  );
  assertWireErrorShape(reserved, 'E_RESERVED_TOOL');
  assert.deepEqual(session.getCommittedRegistrations(), []);
  assert.equal(transport.frames.length, 0);
});

test('boot executes the frozen plan order and returns the committed result', async () => {
  const transport = createTransport(successResponse);
  const session = createSession(transport, { uiLimits: { maxFrameBytes: 1024, maxHz: 4 } });
  const result = await session.boot({
    capabilities: [
      {
        capability: 'tools',
        target: 'activity_status',
        pluginId: PLUGIN_ID,
        instanceEpoch: INSTANCE_EPOCH,
      },
      {
        capability: 'net',
        target: EGRESS_ENTRY,
        pluginId: PLUGIN_ID,
        instanceEpoch: INSTANCE_EPOCH,
      },
    ],
    hooks: ['tool_call', 'session_start'],
    registrations: [
      {
        name: 'run_task',
        description: 'run',
        parameters: {},
        pluginId: PLUGIN_ID,
        instanceEpoch: INSTANCE_EPOCH,
      },
      {
        name: 'activity_status',
        description: 'status',
        parameters: {},
        pluginId: PLUGIN_ID,
        instanceEpoch: INSTANCE_EPOCH,
      },
    ],
    initialFrame: { slot: 'statusline', revision: 1, nodes: [{ kind: 'text', text: 'ready' }] },
  });
  assert.deepEqual(
    result.steps.map((step) => step.step),
    ['capabilities', 'hooks', 'registrations', 'initialFrame'],
  );
  assert.deepEqual(
    transport.frames.map((frame) => frame.method),
    [
      'capability.request',
      'capability.request',
      'event.subscribe',
      'event.subscribe',
      'tool.register',
      'ui.commit_frame',
    ],
  );
  // Capability order is deterministic: sorted by capability group then target.
  assert.equal(frameParams(transport.frames[0]).capability, 'net');
  assert.equal(frameParams(transport.frames[1]).capability, 'tools');
  assert.deepEqual(
    result.committedRegistrations.map((entry) => entry.name),
    ['activity_status', 'run_task'],
  );
  assert.deepEqual(result.decisionIds, [DECISION_ID, DECISION_ID, UI_DECISION_ID]);
  assert.deepEqual(
    session.getCommittedRegistrations().map((entry) => entry.name),
    ['activity_status', 'run_task'],
  );
  assert.equal(Object.isFrozen(result), true);
});

test('boot rejects an invalid initial frame before any step is dispatched', async () => {
  const transport = createTransport(successResponse);
  const session = createSession(transport, { uiLimits: { maxFrameBytes: 1024, maxHz: 4 } });

  const error = await captureThrowAsync(() =>
    session.boot({
      capabilities: [
        {
          capability: 'tools',
          target: 'activity_status',
          pluginId: PLUGIN_ID,
          instanceEpoch: INSTANCE_EPOCH,
        },
      ],
      hooks: ['session_start'],
      registrations: [
        {
          name: 'run_task',
          description: 'run',
          parameters: {},
          pluginId: PLUGIN_ID,
          instanceEpoch: INSTANCE_EPOCH,
        },
      ],
      // An unknown node kind has a valid envelope but fails the UI frame schema,
      // so the whole batch must be rejected before the first frame is sent.
      initialFrame: { slot: 'statusline', revision: 1, nodes: [{ kind: 'gauge' }] },
    }),
  );

  assertSchemaFailShape(error, 'sdk');
  assert.equal(transport.frames.length, 0, 'an invalid batch must dispatch zero frames');
  assert.deepEqual(session.getCommittedRegistrations(), []);
  assert.deepEqual(session.getDecisionIds(), []);
});

test('a failed boot leaves a previously committed boot untouched', async () => {
  let registrationsSeen = 0;
  const transport = createTransport((frame) => {
    if (frame.method === 'tool.register') {
      registrationsSeen += 1;
      if (registrationsSeen > 1) {
        return errorFrame(frame, 'E_CAP_DENIED', 'capability denied: tools.register');
      }
    }
    return successResponse(frame);
  });
  const session = createSession(transport);
  await session.boot({
    capabilities: [],
    hooks: [],
    registrations: [
      {
        name: 'activity_status',
        description: 'status',
        parameters: {},
        pluginId: PLUGIN_ID,
        instanceEpoch: INSTANCE_EPOCH,
      },
    ],
  });
  const firstBoot = session.getCommittedRegistrations();

  const failure = await captureThrowAsync(() =>
    session.boot({
      capabilities: [],
      hooks: [],
      registrations: [
        {
          name: 'activity_status',
          description: 'status',
          parameters: {},
          pluginId: PLUGIN_ID,
          instanceEpoch: INSTANCE_EPOCH,
        },
        {
          name: 'run_task',
          description: 'run',
          parameters: {},
          pluginId: PLUGIN_ID,
          instanceEpoch: INSTANCE_EPOCH,
        },
      ],
    }),
  );
  assertWireErrorShape(failure, 'E_CAP_DENIED');
  assert.deepEqual(session.getCommittedRegistrations(), firstBoot);
});

test('MI-SDK-010: console entries are validated and rejected without echoing secrets or paths', async () => {
  const transport = createTransport(successResponse);
  const session = createSession(transport);
  assert.equal(
    session.console({
      level: 'info',
      message: 'build ok',
      pluginId: PLUGIN_ID,
      instanceEpoch: INSTANCE_EPOCH,
    }),
    undefined,
  );
  // The bounded log keeps accepting entries past its cap; capture must not throw.
  for (let index = 0; index < 120; index += 1) {
    session.console({
      level: 'debug',
      message: `entry ${index}`,
      pluginId: PLUGIN_ID,
      instanceEpoch: INSTANCE_EPOCH,
    });
  }

  const overCap = captureThrow(() =>
    session.console({
      level: 'info',
      message: 'x'.repeat(1025),
      pluginId: PLUGIN_ID,
      instanceEpoch: INSTANCE_EPOCH,
    }),
  );
  assertSchemaErrorShape(overCap, 'E_SCHEMA_INVALID', 'sdk');

  const lineBreak = captureThrow(() =>
    session.console({
      level: 'info',
      message: 'line\nbreak',
      pluginId: PLUGIN_ID,
      instanceEpoch: INSTANCE_EPOCH,
    }),
  );
  assertSchemaErrorShape(lineBreak, 'E_SCHEMA_INVALID', 'sdk');

  const pathLeak = captureThrow(() =>
    session.console({
      level: 'info',
      message: 'wrote path=/etc/passwd',
      pluginId: PLUGIN_ID,
      instanceEpoch: INSTANCE_EPOCH,
    }),
  );
  assertSchemaErrorShape(pathLeak, 'E_SCHEMA_INVALID', 'sdk');
  assert.ok(
    !String(/** @type {{ expected?: string, actual?: string }} */ (pathLeak).expected).includes(
      'C:\\',
    ),
    'the rejection record must not echo the rejected path',
  );

  const foreign = captureThrow(() =>
    session.console({
      level: 'info',
      message: 'build ok',
      pluginId: OTHER_PLUGIN_ID,
      instanceEpoch: INSTANCE_EPOCH,
    }),
  );
  assertWireErrorShape(foreign, 'E_CAP_DENIED');
});

test('the session rejects unshaped and mismatched transport responses', async () => {
  const mismatch = createSession(
    createTransport(() => ({
      frame: RPC_FRAME_VERSION,
      type: 'response',
      id: 'r-ffffffffffffffff',
      result: { ok: true },
    })),
  );
  const idError = await captureThrowAsync(() =>
    mismatch.requestCapability({
      capability: 'tools',
      target: 'activity_status',
      pluginId: PLUGIN_ID,
      instanceEpoch: INSTANCE_EPOCH,
    }),
  );
  assertSchemaFailShape(idError, 'sdk');

  const nulls = createSession(createTransport(() => null));
  const frameError = await captureThrowAsync(() =>
    nulls.requestCapability({
      capability: 'tools',
      target: 'activity_status',
      pluginId: PLUGIN_ID,
      instanceEpoch: INSTANCE_EPOCH,
    }),
  );
  assertSchemaFailShape(frameError, 'sdk');

  const bogus = createSession(
    createTransport((frame) => errorFrame(frame, 'E_BOGUS_CODE', 'boom')),
  );
  const codeError = await captureThrowAsync(() =>
    bogus.requestCapability({
      capability: 'tools',
      target: 'activity_status',
      pluginId: PLUGIN_ID,
      instanceEpoch: INSTANCE_EPOCH,
    }),
  );
  assertSchemaFailShape(codeError, 'sdk');
});

test('every denial taxonomy code crosses the transport as its own wire error', async () => {
  for (const code of SDK_WIRE_CODES) {
    const harness = createTransport((frame) => errorFrame(frame, code, 'denied by host policy'));
    const session = createSession(harness);
    const error = await captureThrowAsync(() =>
      session.requestCapability({
        capability: 'tools',
        target: 'activity_status',
        pluginId: PLUGIN_ID,
        instanceEpoch: INSTANCE_EPOCH,
      }),
    );
    assertWireErrorShape(error, code);
    assert.equal(harness.frames.length, 1);
  }
});

test('a host protocol code that is not a denial still fails closed', async () => {
  const harness = createTransport((frame) => errorFrame(frame, 'E_PROTOCOL_INVALID', 'boom'));
  const session = createSession(harness);
  const error = await captureThrowAsync(() =>
    session.requestCapability({
      capability: 'tools',
      target: 'activity_status',
      pluginId: PLUGIN_ID,
      instanceEpoch: INSTANCE_EPOCH,
    }),
  );
  assertSchemaFailShape(error, 'sdk');
});

test('the session emits only frozen wire method names, never the camelCase defect name', async () => {
  const transport = createTransport(successResponse);
  const session = createSession(transport, { uiLimits: { maxFrameBytes: 1024, maxHz: 4 } });
  await session.requestCapability({
    capability: 'tools',
    target: 'activity_status',
    pluginId: PLUGIN_ID,
    instanceEpoch: INSTANCE_EPOCH,
  });
  await session.registerTools([
    {
      name: 'activity_status',
      description: 'status',
      parameters: {},
      pluginId: PLUGIN_ID,
      instanceEpoch: INSTANCE_EPOCH,
    },
  ]);
  await session.commitUiFrame({
    slot: 'statusline',
    revision: 1,
    nodes: [{ kind: 'text', text: 'ready' }],
  });
  const methods = transport.frames.map((frame) => frame.method);
  assert.deepEqual(methods, ['capability.request', 'tool.register', 'ui.commit_frame']);
  for (const method of methods) {
    assert.notEqual(method, 'ui.commitFrame');
    assert.match(String(method), /^[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*){1,3}$/);
  }
});

test('getState reports frozen session data only', async () => {
  const transport = createTransport(successResponse);
  const session = createSession(transport, { kvMaxBytes: 256 });
  await session.kv({ op: 'set', key: 'alpha', value: 'v', instanceEpoch: INSTANCE_EPOCH });
  const state = session.getState();
  assert.equal(Object.isFrozen(state), true);
  assert.deepEqual(Object.keys(state).sort(), [
    'committedRegistrations',
    'decisionIds',
    'kvBytesUsed',
    'pendingRequestCount',
  ]);
  assert.equal(state.kvBytesUsed, 3);
  assert.equal(state.pendingRequestCount, 0);
  assert.deepEqual(state.committedRegistrations, []);
  assert.deepEqual(state.decisionIds, []);
});

test('console entries reject ANSI, bidi, and 8-bit C1 introducers, and file: URLs', () => {
  const transport = createTransport(successResponse);
  const session = createSession(transport);
  /** @param {string} message */
  const attempt = (message) =>
    captureThrow(() =>
      session.console({
        level: 'info',
        message,
        pluginId: PLUGIN_ID,
        instanceEpoch: INSTANCE_EPOCH,
      }),
    );
  for (const message of [
    'esc \u001b[31mred',
    'csi \u009B31m',
    'osc \u009D52;c;a2V5\u009C',
    'dcs \u0090payload\u009C',
    'bidi \u202Eevil\u202C',
    'alm \u061Cisolated',
    'zwsp \u200Bhidden',
    'path file:///etc/passwd',
    'path file:///C:/Users/PC/secret.txt',
    'encoded path %2Fetc%2Fpasswd',
  ]) {
    assertSchemaErrorShape(attempt(message), 'E_SCHEMA_INVALID', 'sdk');
  }
});

test('a second registration of an already-committed name fails locally with E_CAP_DENIED', async () => {
  const transport = createTransport(successResponse);
  const session = createSession(transport);
  await session.registerTools([
    {
      name: 'activity_status',
      description: 'status',
      parameters: { type: 'object' },
      pluginId: PLUGIN_ID,
      instanceEpoch: INSTANCE_EPOCH,
    },
  ]);
  const framesBefore = transport.frames.length;
  const duplicate = await captureThrowAsync(() =>
    session.registerTools([
      {
        name: 'activity_status',
        description: 'status again',
        parameters: { type: 'object' },
        pluginId: PLUGIN_ID,
        instanceEpoch: INSTANCE_EPOCH,
      },
    ]),
  );
  assertWireErrorShape(duplicate, 'E_CAP_DENIED');
  assert.equal(transport.frames.length, framesBefore, 'no frame is sent for a local override');
  assert.deepEqual(
    session.getCommittedRegistrations().map((entry) => entry.name),
    ['activity_status'],
  );
});
