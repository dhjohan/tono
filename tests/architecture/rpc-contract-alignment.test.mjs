import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

import {
  RPC_ERROR_CODES,
  RPC_METHODS,
  RPC_FRAME_TYPES,
  RPC_FRAME_VERSION,
  validateFrame,
} from '../../src/membrane/rpc/wire-schema.mjs';
import { SchemaError } from '../../src/membrane/schema-error.mjs';

const specPath = fileURLToPath(new URL('../../docs/capability-rpc-wire-spec.md', import.meta.url));

/**
 * @param {() => unknown} fn
 */
function assertLocalSchemaFailure(fn) {
  assert.throws(fn, (error) => {
    assert.ok(error instanceof SchemaError, `expected a SchemaError, got ${String(error)}`);
    assert.equal(error.code, 'E_SCHEMA_INVALID');
    assert.equal(error.stage, 'rpc');
    assert.ok(error.expected.length > 0);
    assert.ok(error.actual.length > 0);
    return true;
  });
}

test('the RPC spec records the local validator error code as E_SCHEMA_INVALID', () => {
  const spec = readFileSync(specPath, 'utf8');

  assert.match(spec, /local validator with `E_SCHEMA_INVALID`/);
  assert.match(spec, /peer sends back in an `error` frame/);
});

test('validateFrame uses the documented local validator error code', () => {
  const frame = {
    frame: 'membrane.v1',
    type: 'request',
    id: 'r-0123456789abcdef',
    method: 'unknown.method',
  };

  assertLocalSchemaFailure(() => validateFrame(frame));
});

test('the frozen RPC namespaces remain documented and frozen', () => {
  assert.equal(RPC_FRAME_VERSION, 'membrane.v1');
  assert.equal(Object.isFrozen(RPC_FRAME_TYPES), true);
  assert.equal(Object.isFrozen(RPC_ERROR_CODES), true);
  assert.equal(Object.isFrozen(RPC_METHODS), true);
  assert.equal(RPC_ERROR_CODES.includes('E_PROTOCOL_INVALID'), true);
  assert.equal(RPC_METHODS.includes('tool.call'), true);
});
