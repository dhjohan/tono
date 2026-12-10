import assert from 'node:assert/strict';
import test from 'node:test';

import { validateFrame } from '../../src/membrane/rpc/wire-schema.mjs';
import { SchemaError } from '../../src/membrane/schema-error.mjs';

const FRAME_ID = 'r-0123456789abcdef';

/**
 * @param {() => unknown} fn
 */
function assertSchemaFail(fn) {
  assert.throws(fn, (error) => {
    assert.ok(error instanceof SchemaError, `expected a SchemaError, got ${String(error)}`);
    assert.equal(error.code, 'E_SCHEMA_INVALID');
    assert.equal(error.stage, 'rpc');
    assert.ok(error.expected.length > 0);
    assert.ok(error.actual.length > 0);
    return true;
  });
}

test('validateFrame returns owned request params and freezes only the returned clone', () => {
  /** @type {{ nested: { value: number } }} */
  const params = { nested: { value: 1 } };
  const frame = validateFrame({
    frame: 'membrane.v1',
    type: 'request',
    id: FRAME_ID,
    method: 'tool.call',
    params,
  });
  const returnedParams = /** @type {typeof params} */ (frame.params);

  assert.notEqual(returnedParams, params);
  assert.notEqual(returnedParams.nested, params.nested);
  assert.equal(Object.isFrozen(returnedParams), true);
  assert.equal(Object.isFrozen(returnedParams.nested), true);
  assert.equal(Object.isFrozen(params), false);
  assert.equal(Object.isFrozen(params.nested), false);
});

test('validateFrame returns owned response result and event data', () => {
  /** @type {{ ok: { nested: boolean } }} */
  const result = { ok: { nested: true } };
  const response = validateFrame({
    frame: 'membrane.v1',
    type: 'response',
    id: FRAME_ID,
    result,
  });
  const returnedResult = /** @type {typeof result} */ (response.result);

  assert.notEqual(returnedResult, result);
  assert.notEqual(returnedResult.ok, result.ok);
  assert.equal(Object.isFrozen(returnedResult), true);
  assert.equal(Object.isFrozen(returnedResult.ok), true);
  assert.equal(Object.isFrozen(result), false);

  /** @type {{ nested: { value: number } }} */
  const data = { nested: { value: 1 } };
  const event = validateFrame({
    frame: 'membrane.v1',
    type: 'event',
    id: FRAME_ID,
    event: { type: 'hook.tool_call', data },
  });
  const eventPayload = /** @type {{ data: typeof data }} */ (event.event);

  assert.notEqual(eventPayload.data, data);
  assert.notEqual(eventPayload.data.nested, data.nested);
  assert.equal(Object.isFrozen(eventPayload.data.nested), true);
  assert.equal(Object.isFrozen(data), false);
});

test('validateFrame accepts scalar result values and event data', () => {
  const response = validateFrame({
    frame: 'membrane.v1',
    type: 'response',
    id: FRAME_ID,
    result: 42,
  });
  const event = validateFrame({
    frame: 'membrane.v1',
    type: 'event',
    id: FRAME_ID,
    event: { type: 'hook.tool_call', data: 'ready' },
  });

  assert.equal(response.result, 42);
  assert.equal(/** @type {{ data: string }} */ (event.event).data, 'ready');
});

test('validateFrame rejects request params that are not objects or arrays', () => {
  for (const params of [42, 'tool', true, null]) {
    assertSchemaFail(() =>
      validateFrame({
        frame: 'membrane.v1',
        type: 'request',
        id: FRAME_ID,
        method: 'tool.call',
        params,
      }),
    );
  }
});

test('validateFrame rejects absolute host paths in diagnostic messages', () => {
  for (const message of [
    'failed at /home/user/secret.txt',
    'failed at C:\\Users\\PC\\secret.txt',
    'failed at \\\\server\\share\\trace.jsonl',
  ]) {
    assertSchemaFail(() =>
      validateFrame({
        frame: 'membrane.v1',
        type: 'error',
        id: FRAME_ID,
        error: { code: 'E_CAP_DENIED', message },
      }),
    );
  }
});
