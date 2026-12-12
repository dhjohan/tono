import assert from 'node:assert/strict';
import test from 'node:test';

import { SchemaError } from '../../src/membrane/schema-error.mjs';
import {
  RPC_ERROR_CODES,
  RPC_FRAME_TYPES,
  RPC_FRAME_VERSION,
  RPC_METHODS,
  validateFrame,
} from '../../src/membrane/rpc/wire-schema.mjs';

const FRAME_ID = 'r-0123456789abcdef';

/**
 * @param {Record<string, unknown>} value
 * @returns {Record<string, unknown>}
 */
function clone(value) {
  return /** @type {Record<string, unknown>} */ (JSON.parse(JSON.stringify(value)));
}

/**
 * @param {() => unknown} fn
 * @param {string} code
 * @param {string} stage
 */
function assertSchemaFail(fn, code, stage) {
  assert.throws(fn, (error) => {
    assert.ok(error instanceof SchemaError, `expected a SchemaError, got ${String(error)}`);
    assert.equal(error.code, code);
    assert.equal(error.stage, stage);
    return true;
  });
}

function requestFrame() {
  return {
    frame: 'membrane.v1',
    type: 'request',
    id: FRAME_ID,
    method: 'tool.call',
    params: { name: 'activity_status', args: {} },
  };
}

function responseFrame() {
  return { frame: 'membrane.v1', type: 'response', id: FRAME_ID, result: { ok: true } };
}

function errorFrame() {
  return {
    frame: 'membrane.v1',
    type: 'error',
    id: FRAME_ID,
    error: { code: 'E_CAP_DENIED', message: 'capability denied: net.egress' },
  };
}

function eventFrame() {
  return {
    frame: 'membrane.v1',
    type: 'event',
    id: FRAME_ID,
    event: { type: 'hook.tool_call', data: { toolName: 'activity_status' } },
  };
}

test('declares the frozen frame version and namespaces', () => {
  assert.equal(RPC_FRAME_VERSION, 'membrane.v1');
  assert.deepEqual([...RPC_FRAME_TYPES], ['request', 'response', 'error', 'event']);
  assert.deepEqual([...RPC_ERROR_CODES].slice(0, 3), [
    'E_SCHEMA_INVALID',
    'E_INTEGRITY_MISMATCH',
    'E_CAP_DENIED',
  ]);
  assert.ok(RPC_METHODS.includes('tool.call'));
  assert.ok(RPC_METHODS.includes('tier2.process.start'));
});

test('validates each frame type and returns frozen clones', () => {
  const request = validateFrame(requestFrame());
  const response = validateFrame(responseFrame());
  const failure = validateFrame(errorFrame());
  const event = validateFrame(eventFrame());
  const responseResult = /** @type {Record<string, unknown>} */ (response.result);
  const failureError = /** @type {{ code: string }} */ (failure.error);
  const eventPayload = /** @type {{ type: string }} */ (event.event);

  assert.equal(request.method, 'tool.call');
  assert.equal(Object.isFrozen(request), true);
  assert.equal(Object.isFrozen(request.params), true);
  assert.equal(responseResult.ok, true);
  assert.equal(failureError.code, 'E_CAP_DENIED');
  assert.equal(eventPayload.type, 'hook.tool_call');
  assert.equal(Object.isFrozen(event.event), true);
});

test('accepts a request without params', () => {
  const frame = clone(requestFrame());
  delete frame.params;

  assert.doesNotThrow(() => validateFrame(frame));
});

test('accepts a response with a null result', () => {
  const frame = clone(responseFrame());
  frame.result = null;

  assert.doesNotThrow(() => validateFrame(frame));
});

test('rejects an incorrect frame version', () => {
  for (const version of ['membrane.v2', 'membrane', 'membrane.v1.0', 1]) {
    assertSchemaFail(
      () => validateFrame({ frame: version, type: 'request', id: FRAME_ID, method: 'tool.call' }),
      'E_SCHEMA_INVALID',
      'rpc',
    );
  }
});

test('rejects an unknown frame type', () => {
  assertSchemaFail(
    () => validateFrame({ frame: 'membrane.v1', type: 'cancel', id: FRAME_ID }),
    'E_SCHEMA_INVALID',
    'rpc',
  );
});

test('rejects malformed frame identifiers', () => {
  for (const id of [
    'r-0123456789ABCDEF',
    'r-short',
    'req-0123456789abcdef',
    '0123456789abcdef',
    '',
    'r-0123456789abcde',
  ]) {
    assertSchemaFail(
      () => validateFrame({ frame: 'membrane.v1', type: 'request', id, method: 'tool.call' }),
      'E_SCHEMA_INVALID',
      'rpc',
    );
  }
});

test('rejects a missing frame identifier', () => {
  const frame = clone(requestFrame());
  delete frame.id;

  assertSchemaFail(() => validateFrame(frame), 'E_SCHEMA_INVALID', 'rpc');
});

test('rejects unknown frame fields', () => {
  const frame = clone(requestFrame());
  frame.opcode = 1;

  assertSchemaFail(() => validateFrame(frame), 'E_SCHEMA_INVALID', 'rpc');
});

test('rejects cross-type fields', () => {
  assertSchemaFail(
    () => validateFrame({ ...responseFrame(), params: {} }),
    'E_SCHEMA_INVALID',
    'rpc',
  );
  assertSchemaFail(
    () => validateFrame({ ...responseFrame(), method: 'tool.call' }),
    'E_SCHEMA_INVALID',
    'rpc',
  );
  assertSchemaFail(() => validateFrame({ ...eventFrame(), result: {} }), 'E_SCHEMA_INVALID', 'rpc');
  assertSchemaFail(
    () => validateFrame({ ...errorFrame(), event: { type: 'hook.tool_call', data: {} } }),
    'E_SCHEMA_INVALID',
    'rpc',
  );
});

test('rejects a request missing its method', () => {
  const frame = clone(requestFrame());
  delete frame.method;

  assertSchemaFail(() => validateFrame(frame), 'E_SCHEMA_INVALID', 'rpc');
});

test('rejects unknown and malformed method names', () => {
  for (const method of ['tools.list', 'tool', 'TOOLS', 'tool..call', 'tool call', 1]) {
    assertSchemaFail(() => validateFrame({ ...requestFrame(), method }), 'E_SCHEMA_INVALID', 'rpc');
  }
});

test('rejects non-serializable params', () => {
  const functionParams = clone(requestFrame());
  functionParams.params = { call: () => 1 };

  const prototypeParams = clone(requestFrame());
  prototypeParams.params = JSON.parse('{"__proto__":{"polluted":true}}');

  const nonFiniteParams = clone(requestFrame());
  nonFiniteParams.params = { value: NaN };

  const instanceParams = clone(requestFrame());
  instanceParams.params = { when: new Date('2026-01-01') };

  const scalarParams = clone(requestFrame());
  scalarParams.params = 'not-an-object';

  for (const frame of [
    functionParams,
    prototypeParams,
    nonFiniteParams,
    instanceParams,
    scalarParams,
  ]) {
    assertSchemaFail(() => validateFrame(frame), 'E_SCHEMA_INVALID', 'rpc');
  }
});

test('rejects non-serializable result payloads', () => {
  const frame = clone(responseFrame());
  frame.result = { map: new Map([['a', 1]]) };

  assertSchemaFail(() => validateFrame(frame), 'E_SCHEMA_INVALID', 'rpc');
});

test('rejects an unknown error code', () => {
  assertSchemaFail(
    () =>
      validateFrame({
        ...errorFrame(),
        error: { code: 'E_NOPE', message: 'unknown' },
      }),
    'E_SCHEMA_INVALID',
    'rpc',
  );
});

test('rejects malformed error payloads', () => {
  for (const error of [
    { code: 'E_CAP_DENIED' },
    { message: 'capability denied' },
    { code: 'E_CAP_DENIED', message: '' },
    { code: 'E_CAP_DENIED', message: 'x'.repeat(257) },
    { code: 'E_CAP_DENIED', message: 'line\nbreak' },
    { code: 'E_CAP_DENIED', message: 'denied', extra: true },
    'not-an-object',
  ]) {
    assertSchemaFail(
      () => validateFrame({ frame: 'membrane.v1', type: 'error', id: FRAME_ID, error }),
      'E_SCHEMA_INVALID',
      'rpc',
    );
  }
});

test('rejects malformed event payloads', () => {
  for (const event of [
    { type: 'hook.tool_call' },
    { data: {} },
    { type: 'Hook.ToolCall', data: {} },
    { type: 'hook', data: {} },
    { type: 'hook.tool_call', data: JSON.parse('{"constructor":{"prototype":{}}}') },
    { type: 'hook.tool_call', data: {}, extra: true },
    'not-an-object',
  ]) {
    assertSchemaFail(
      () => validateFrame({ frame: 'membrane.v1', type: 'event', id: FRAME_ID, event }),
      'E_SCHEMA_INVALID',
      'rpc',
    );
  }
});

test('rejects frames that are not plain objects', () => {
  for (const value of [[], 'frame', null, 1]) {
    assertSchemaFail(() => validateFrame(value), 'E_SCHEMA_INVALID', 'rpc');
  }
});

/**
 * Build a container whose own fields look well-formed but whose prototype is not
 * `Object.prototype`. Such a value must never pass a boundary container check, even
 * though every field it carries is individually valid. Pass `null` for a
 * null-prototype object; the default parameter only substitutes for `undefined`.
 *
 * @param {Record<string, unknown>} fields
 * @param {object | null} [proto]
 * @returns {Record<string, unknown>}
 */
function nonPlainContainer(fields, proto = Object.prototype) {
  return Object.assign(Object.create(proto), fields);
}

test('rejects non-plain frame containers at the boundary', () => {
  const responseFields = {
    frame: 'membrane.v1',
    type: 'response',
    id: FRAME_ID,
    result: { ok: true },
  };
  class ResponseFrame {
    constructor() {
      this.frame = 'membrane.v1';
      this.type = 'response';
      this.id = FRAME_ID;
      this.result = { ok: true };
    }
  }

  for (const value of [
    new ResponseFrame(),
    nonPlainContainer(responseFields, null),
    nonPlainContainer(responseFields, { inherited: true }),
    new Map(Object.entries(responseFields)),
  ]) {
    assertSchemaFail(() => validateFrame(value), 'E_SCHEMA_INVALID', 'rpc');
  }
});

test('rejects non-plain error and event payload containers', () => {
  class ErrorPayload {
    constructor() {
      this.code = 'E_CAP_DENIED';
      this.message = 'capability denied: net.egress';
    }
  }
  class EventPayload {
    constructor() {
      this.type = 'hook.tool_call';
      this.data = { toolName: 'activity_status' };
    }
  }

  const errorFields = { code: 'E_CAP_DENIED', message: 'capability denied: net.egress' };
  const eventFields = { type: 'hook.tool_call', data: { toolName: 'activity_status' } };

  for (const payload of [
    new ErrorPayload(),
    nonPlainContainer(errorFields, null),
    nonPlainContainer(errorFields, { inherited: true }),
  ]) {
    assertSchemaFail(
      () => validateFrame({ frame: 'membrane.v1', type: 'error', id: FRAME_ID, error: payload }),
      'E_SCHEMA_INVALID',
      'rpc',
    );
  }

  for (const payload of [
    new EventPayload(),
    nonPlainContainer(eventFields, null),
    nonPlainContainer(eventFields, { inherited: true }),
  ]) {
    assertSchemaFail(
      () => validateFrame({ frame: 'membrane.v1', type: 'event', id: FRAME_ID, event: payload }),
      'E_SCHEMA_INVALID',
      'rpc',
    );
  }
});

test('the plain-object boundary check still accepts plain payload containers', () => {
  const error = validateFrame(clone(errorFrame()));
  assert.deepEqual(error.error, { code: 'E_CAP_DENIED', message: 'capability denied: net.egress' });
  assert.equal(Object.isFrozen(error.error), true);

  const event = validateFrame(clone(eventFrame()));
  assert.deepEqual(event.event, { type: 'hook.tool_call', data: { toolName: 'activity_status' } });
  assert.equal(Object.isFrozen(event.event), true);
});
