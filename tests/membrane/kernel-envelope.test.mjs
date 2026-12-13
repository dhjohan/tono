import assert from 'node:assert/strict';
import test from 'node:test';

import {
  decodeKernelRequest,
  encodeKernelError,
  encodeKernelResponse,
  KERNEL_FRAME_VERSION,
} from '../../src/membrane/kernel/envelope.mjs';
import { SchemaError } from '../../src/membrane/schema-error.mjs';

/**
 * @param {unknown} value
 * @returns {value is Record<string, unknown>}
 */
function isRecord(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * @param {() => unknown} action
 * @returns {SchemaError}
 */
function captureKernelFailure(action) {
  try {
    action();
  } catch (error) {
    if (error instanceof SchemaError) {
      assert.equal(error.code, 'E_SCHEMA_INVALID');
      assert.equal(error.stage, 'kernel');
      return error;
    }
    throw error;
  }
  throw new Error('expected a kernel failure');
}

test('the kernel envelope accepts exactly the frozen frame and closed methods', () => {
  const decoded = decodeKernelRequest(
    JSON.stringify({
      frame: KERNEL_FRAME_VERSION,
      method: 'capability.request',
      params: {
        capability: 'tools',
        target: 'kernel_echo',
        pluginId: 'kernel-fixture',
        instanceEpoch: 1,
      },
    }),
  );
  assert.equal(decoded.frame, KERNEL_FRAME_VERSION);
  assert.equal(decoded.method, 'capability.request');
  assert.equal(Object.isFrozen(decoded), true);
  assert.equal(Object.isFrozen(decoded.params), true);
});

test('the kernel envelope rejects malformed, duplicate-key, oversized, and unknown input', () => {
  captureKernelFailure(() => decodeKernelRequest('{"frame":'));
  captureKernelFailure(() =>
    decodeKernelRequest(
      '{"frame":"membrane.kernel.v1","frame":"membrane.kernel.v1","method":"capability.request","params":{}}',
    ),
  );
  captureKernelFailure(() =>
    decodeKernelRequest(
      JSON.stringify({
        frame: KERNEL_FRAME_VERSION,
        method: 'tool.shadow',
        params: {},
      }),
    ),
  );
  captureKernelFailure(() =>
    decodeKernelRequest(
      JSON.stringify({
        frame: KERNEL_FRAME_VERSION,
        method: 'capability.request',
        params: {},
        extra: true,
      }),
    ),
  );
  captureKernelFailure(() => decodeKernelRequest('x'.repeat(65_537)));
});

test('host responses and sanitized error responses are bounded plain JSON', () => {
  const response = encodeKernelResponse({
    decision: 'granted',
    decisionId: 'dec-0000000000000001',
    scope: 'tools.register kernel_echo',
  });
  const parsed = JSON.parse(response);
  assert.equal(isRecord(parsed), true);
  assert.equal(parsed.decision, 'granted');
  /** @type {Array<'E_SCHEMA_INVALID' | 'E_CAP_DENIED' | 'E_BACKPRESSURE' | 'E_TRAP_DESTROYED' | 'E_GUEST_QUARANTINED'>} */
  const codes = [
    'E_SCHEMA_INVALID',
    'E_CAP_DENIED',
    'E_BACKPRESSURE',
    'E_TRAP_DESTROYED',
    'E_GUEST_QUARANTINED',
  ];
  for (const code of codes) {
    const errorResponse = JSON.parse(encodeKernelError(code));
    assert.equal(isRecord(errorResponse), true);
    assert.equal(isRecord(errorResponse.error), true);
    assert.equal(errorResponse.error.code, code);
    assert.equal(typeof errorResponse.error.message, 'string');
    assert.doesNotMatch(errorResponse.error.message, /[\r\n]/);
  }
});
