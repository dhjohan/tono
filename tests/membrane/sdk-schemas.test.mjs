/**
 * Unit coverage for the guest SDK payload validators
 * (`docs/bootstrap-verification-contract.md` MI-SDK-001..010 validator layer).
 *
 * Every negative assertion checks the structured failure shape: validator
 * failures are `SchemaError` with code `E_SCHEMA_INVALID` at stage `sdk`
 * (`membrane: 'schema-fail'`), while reserved names, allowlist escapes, scope
 * escapes, and budget failures are durable or transient wire-code denials
 * (`SdkWireError`, `membrane: 'wire-fail'`). The two shapes are never
 * conflated. These are schema-layer tests: they prove nothing about capability
 * enforcement, guest confinement, isolation, tier enforcement, or host
 * support.
 */

import assert from 'node:assert/strict';
import { Buffer } from 'node:buffer';
import test from 'node:test';

import {
  CAPABILITY_GROUPS,
  validateCapabilityDecision,
  validateCapabilityRequest,
} from '../../src/membrane/sdk/capability-request.mjs';
import { SdkWireError } from '../../src/membrane/sdk/errors.mjs';
import {
  assertEgressAllowed,
  validateFetchRequest,
  validateFetchResponse,
} from '../../src/membrane/sdk/fetch-proxy.mjs';
import {
  HOOK_NAMES,
  planBootOrder,
  validateBootBatch,
} from '../../src/membrane/sdk/boot-batch.mjs';
import { assertKvBudgetAllowed, validateKvOperation } from '../../src/membrane/sdk/kv-schema.mjs';
import { SchemaError } from '../../src/membrane/schema-error.mjs';
import {
  ABORT_EVENT_TYPE,
  assertAbortAllowed,
  validateAbortEvent,
} from '../../src/membrane/sdk/abort.mjs';
import { validateConsoleEntry } from '../../src/membrane/sdk/console-capture.mjs';
import {
  RESERVED_TOOL_NAMES,
  TOOL_NAME_PATTERN,
  validateToolRegistrationBatch,
} from '../../src/membrane/sdk/tool-register.mjs';
import {
  measureUiFrameInputBytesForHost,
  UI_NODE_KINDS,
  UI_SLOTS,
  UI_STYLES,
  assertUiFrameQuotas,
  validateUiFrame,
} from '../../src/membrane/sdk/ui-frame.mjs';
import { assertVfsScopeAllowed, validateVfsOperation } from '../../src/membrane/sdk/vfs-schema.mjs';

const PLUGIN_ID = 'working-activity';
const INSTANCE_EPOCH = 1;
const DECISION_ID = 'dec-0123456789abcdef';
const REQUEST_ID = 'r-0123456789abcdef';
const EGRESS_HOST = 'api.example.com:443';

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
 * @param {unknown} value
 */
function assertDeepFrozen(value) {
  if (typeof value !== 'object' || value === null) {
    return;
  }
  assert.equal(Object.isFrozen(value), true, `expected a frozen value: ${String(value)}`);
  for (const nested of Object.values(value)) {
    assertDeepFrozen(nested);
  }
}

/**
 * Assert a call throws a schema failure with the expected code and stage.
 *
 * @param {() => unknown} fn
 * @param {string} stage
 */
function assertSchemaFail(fn, stage) {
  assertSchemaErrorShape(captureThrow(fn), 'E_SCHEMA_INVALID', stage);
}

/**
 * Assert a call throws a wire-code denial with the expected code.
 *
 * @param {() => unknown} fn
 * @param {string} code
 */
function assertWireFail(fn, code) {
  assertWireErrorShape(captureThrow(fn), code);
}

/**
 * @param {unknown} value
 * @returns {string}
 */
function snapshot(value) {
  return JSON.stringify(value);
}

/**
 * @param {Record<string, unknown>} overrides
 * @returns {{ name: string, description: string, parameters: Record<string, unknown>, pluginId: string, instanceEpoch: number }}
 */
function registration(overrides = {}) {
  return {
    name: 'activity_status',
    description: 'report activity status',
    parameters: { type: 'object' },
    pluginId: PLUGIN_ID,
    instanceEpoch: INSTANCE_EPOCH,
    ...overrides,
  };
}

/**
 * Build `depth` nested group nodes around one text leaf. Depth 8 is the closed
 * maximum; depth 9 must fail.
 *
 * @param {number} depth
 * @returns {Record<string, unknown>}
 */
function nestedGroupNodes(depth) {
  /** @type {Record<string, unknown>} */
  let node = { kind: 'text', text: 'leaf' };
  for (let index = 0; index < depth; index += 1) {
    node = { kind: 'group', direction: 'row', children: [node] };
  }
  return node;
}

/**
 * @param {Record<string, unknown>} overrides
 * @returns {Record<string, unknown>}
 */
function uiFrame(overrides = {}) {
  return {
    slot: 'statusline',
    revision: 1,
    nodes: [{ kind: 'text', text: 'ready' }],
    ...overrides,
  };
}

test('the closed SDK vocabularies are frozen arrays', () => {
  for (const vocabulary of [
    CAPABILITY_GROUPS,
    HOOK_NAMES,
    RESERVED_TOOL_NAMES,
    ABORT_EVENT_TYPE,
    UI_SLOTS,
    UI_NODE_KINDS,
    UI_STYLES,
  ]) {
    if (typeof vocabulary === 'string') {
      continue;
    }
    assert.equal(Object.isFrozen(vocabulary), true);
    assert.ok(vocabulary.length > 0);
  }
  assert.deepEqual(CAPABILITY_GROUPS, [
    'tools',
    'hooks',
    'ui',
    'fs',
    'net',
    'secrets',
    'kv',
    'limits',
  ]);
  assert.deepEqual(RESERVED_TOOL_NAMES, ['host', 'membrane', 'system', 'admin']);
  assert.equal(TOOL_NAME_PATTERN.test('activity_status'), true);
  assert.equal(TOOL_NAME_PATTERN.test('Activity_Status'), false);
});

test('validateCapabilityRequest returns a frozen clone in canonical field order', () => {
  const input = {
    capability: 'net',
    target: EGRESS_HOST,
    pluginId: PLUGIN_ID,
    instanceEpoch: INSTANCE_EPOCH,
  };
  const before = snapshot(input);
  const result = validateCapabilityRequest(input);
  assert.deepEqual(Object.keys(result), ['capability', 'target', 'pluginId', 'instanceEpoch']);
  assert.deepEqual(result, input);
  assertDeepFrozen(result);
  assert.equal(snapshot(input), before, 'the caller input must not be mutated');
});

test('validateCapabilityRequest rejects closed-key, group, target, and identity violations', () => {
  const base = {
    capability: 'tools',
    target: 'activity_status',
    pluginId: PLUGIN_ID,
    instanceEpoch: INSTANCE_EPOCH,
  };
  assertSchemaFail(() => validateCapabilityRequest({ ...base, extra: 1 }), 'sdk');
  assertSchemaFail(() => validateCapabilityRequest({ ...base, capability: 'memory' }), 'sdk');
  assertSchemaFail(() => validateCapabilityRequest({ ...base, instanceEpoch: 0 }), 'sdk');
  assertSchemaFail(() => validateCapabilityRequest({ ...base, pluginId: 'Working' }), 'sdk');
  assertSchemaFail(() => validateCapabilityRequest({ ...base, pluginId: 'plugin-' }), 'sdk');
  assertSchemaFail(
    () => validateCapabilityRequest({ ...base, capability: 'net', target: '10.0.0.1:443' }),
    'sdk',
  );
  assertSchemaFail(
    () => validateCapabilityRequest({ ...base, capability: 'net', target: 'api.example.com:0443' }),
    'sdk',
  );
  assertSchemaFail(() => validateCapabilityRequest({ ...base, target: '' }), 'sdk');
  assertSchemaFail(() => validateCapabilityRequest({ ...base, target: 'line\nbreak' }), 'sdk');
});

test('validateCapabilityRequest enforces the net egress target grammar', () => {
  const request = validateCapabilityRequest({
    capability: 'net',
    target: 'api.example.com:8443',
    pluginId: PLUGIN_ID,
    instanceEpoch: INSTANCE_EPOCH,
  });
  assert.equal(request.target, 'api.example.com:8443');
  assertSchemaFail(
    () =>
      validateCapabilityRequest({
        capability: 'net',
        target: 'api.example.com',
        pluginId: PLUGIN_ID,
        instanceEpoch: INSTANCE_EPOCH,
      }),
    'sdk',
  );
  assertSchemaFail(
    () =>
      validateCapabilityRequest({
        capability: 'net',
        target: 'localhost:3000',
        pluginId: PLUGIN_ID,
        instanceEpoch: INSTANCE_EPOCH,
      }),
    'sdk',
  );
});

test('validateCapabilityDecision accepts decision records and denial payloads only', () => {
  const granted = validateCapabilityDecision({
    decision: 'granted',
    decisionId: DECISION_ID,
    scope: 'tools activity_status',
  });
  assert.deepEqual(Object.keys(granted), ['decision', 'decisionId', 'scope']);
  assertDeepFrozen(granted);

  const denied = validateCapabilityDecision({
    decision: 'denied',
    decisionId: DECISION_ID,
    scope: 'secrets api',
  });
  assert.ok('decision' in denied, 'a denied decision record carries the decision field');
  assert.equal(denied.decision, 'denied');

  const denial = validateCapabilityDecision({
    code: 'E_CAP_DENIED',
    decisionId: DECISION_ID,
    scope: 'net.egress other.example.com:443',
  });
  assert.deepEqual(Object.keys(denial), ['code', 'decisionId', 'scope']);
  assertDeepFrozen(denial);

  assertSchemaFail(
    () => validateCapabilityDecision({ decision: 'granted', decisionId: 'dec-xyz', scope: 'x' }),
    'sdk',
  );
  assertSchemaFail(
    () =>
      validateCapabilityDecision({
        decision: 'granted',
        decisionId: DECISION_ID,
        scope: 'x',
        extra: 1,
      }),
    'sdk',
  );
  assertSchemaFail(
    () =>
      validateCapabilityDecision({
        decision: 'maybe',
        decisionId: DECISION_ID,
        scope: 'x',
      }),
    'sdk',
  );
  assertSchemaFail(
    () =>
      validateCapabilityDecision({ code: 'E_SCHEMA_INVALID', decisionId: DECISION_ID, scope: 'x' }),
    'sdk',
  );
  assertSchemaFail(
    () => validateCapabilityDecision({ decisionId: DECISION_ID, scope: 'x' }),
    'sdk',
  );
});

test('validateToolRegistrationBatch commits atomically, sorted by name, deeply frozen', () => {
  const input = {
    registrations: [registration({ name: 'run_task' }), registration({ name: 'activity_status' })],
  };
  const before = snapshot(input);
  const result = validateToolRegistrationBatch(input, {
    allowedNames: ['activity_status', 'run_task'],
  });
  assert.deepEqual(
    result.map((entry) => entry.name),
    ['activity_status', 'run_task'],
  );
  assertDeepFrozen(result);
  assert.equal(snapshot(input), before, 'the caller input must not be mutated');
});

test('validateToolRegistrationBatch rejects duplicates and non-plain parameters', () => {
  const duplicate = {
    registrations: [registration({ name: 'run_task' }), registration({ name: 'run_task' })],
  };
  assertSchemaFail(
    () => validateToolRegistrationBatch(duplicate, { allowedNames: ['run_task'] }),
    'sdk',
  );

  assertSchemaFail(
    () =>
      validateToolRegistrationBatch(
        { registrations: [registration({ parameters: () => ({}) })] },
        { allowedNames: ['activity_status'] },
      ),
    'sdk',
  );

  class Parameters {}
  assertSchemaFail(
    () =>
      validateToolRegistrationBatch(
        { registrations: [registration({ parameters: new Parameters() })] },
        { allowedNames: ['activity_status'] },
      ),
    'sdk',
  );

  assertSchemaFail(
    () =>
      validateToolRegistrationBatch(
        { registrations: [registration({ name: 'Bad_Name' })] },
        { allowedNames: ['activity_status'] },
      ),
    'sdk',
  );
  assertSchemaFail(
    () =>
      validateToolRegistrationBatch(
        { registrations: [registration({ description: '' })] },
        { allowedNames: ['activity_status'] },
      ),
    'sdk',
  );
  assertSchemaFail(
    () =>
      validateToolRegistrationBatch(
        { registrations: [registration()], extra: 1 },
        { allowedNames: ['activity_status'] },
      ),
    'sdk',
  );
});

test('validateToolRegistrationBatch denies reserved and non-allowlisted names as wire failures', () => {
  const reserved = { registrations: [registration({ name: 'admin' })] };
  assertWireFail(
    () => validateToolRegistrationBatch(reserved, { allowedNames: ['admin'] }),
    'E_RESERVED_TOOL',
  );

  const outside = { registrations: [registration({ name: 'unknown_tool' })] };
  assertWireFail(
    () => validateToolRegistrationBatch(outside, { allowedNames: ['activity_status'] }),
    'E_CAP_DENIED',
  );

  // A batch with one invalid entry commits nothing: the throw happens before
  // any array is returned, so zero partial state exists.
  const mixed = {
    registrations: [registration({ name: 'run_task' }), registration({ name: 'admin' })],
  };
  assertWireFail(
    () => validateToolRegistrationBatch(mixed, { allowedNames: ['activity_status', 'run_task'] }),
    'E_RESERVED_TOOL',
  );

  // An empty batch is structurally valid: it commits zero registrations.
  const empty = validateToolRegistrationBatch({ registrations: [] }, { allowedNames: [] });
  assert.deepEqual(empty, []);
});

test('validateFetchRequest accepts https DNS hosts and rejects everything else', () => {
  const input = { url: 'https://api.example.com/v1/x', method: 'GET', timeoutMs: 5000 };
  const before = snapshot(input);
  const result = validateFetchRequest(input);
  assert.deepEqual(Object.keys(result), ['url', 'method', 'timeoutMs']);
  assert.equal(result.url, input.url);
  assertDeepFrozen(result);
  assert.equal(snapshot(input), before, 'the caller input must not be mutated');

  const full = validateFetchRequest({
    url: 'https://api.example.com:8443/x',
    method: 'POST',
    headers: { 'X-Trace': 'abc' },
    body: 'payload',
    timeoutMs: 1000,
  });
  assert.deepEqual(Object.keys(full), ['url', 'method', 'headers', 'body', 'timeoutMs']);

  assertSchemaFail(
    () => validateFetchRequest({ url: 'http://api.example.com/x', method: 'GET', timeoutMs: 1 }),
    'sdk',
  );
  assertSchemaFail(
    () => validateFetchRequest({ url: 'https://127.0.0.1/x', method: 'GET', timeoutMs: 1 }),
    'sdk',
  );
  assertSchemaFail(
    () => validateFetchRequest({ url: 'https://[::1]/x', method: 'GET', timeoutMs: 1 }),
    'sdk',
  );
  assertSchemaFail(
    () =>
      validateFetchRequest({ url: 'https://api.example.com:0443/x', method: 'GET', timeoutMs: 1 }),
    'sdk',
  );
  assertSchemaFail(
    () =>
      validateFetchRequest({
        url: 'https://user:pw@api.example.com/x',
        method: 'GET',
        timeoutMs: 1,
      }),
    'sdk',
  );
  assertSchemaFail(
    () => validateFetchRequest({ url: 'https://api.example.com/x', method: 'get', timeoutMs: 1 }),
    'sdk',
  );
  assertSchemaFail(
    () => validateFetchRequest({ url: 'https://api.example.com/x', method: 'GET', timeoutMs: 0 }),
    'sdk',
  );
  assertSchemaFail(
    () =>
      validateFetchRequest({
        url: 'https://api.example.com/x',
        method: 'GET',
        timeoutMs: 1,
        headers: { 'bad header': 'x' },
      }),
    'sdk',
  );
  assertSchemaFail(
    () =>
      validateFetchRequest({
        url: 'https://api.example.com/x',
        method: 'GET',
        timeoutMs: 1,
        headers: { 'X-Trace': 'line\nbreak' },
      }),
    'sdk',
  );
  assertSchemaFail(
    () =>
      validateFetchRequest({
        url: 'https://api.example.com/x',
        method: 'GET',
        timeoutMs: 1,
        body: 'x'.repeat(65537),
      }),
    'sdk',
  );
  assertSchemaFail(
    () =>
      validateFetchRequest({
        url: 'https://api.example.com/x',
        method: 'GET',
        timeoutMs: 1,
        extra: 1,
      }),
    'sdk',
  );
});

test('validateFetchResponse accepts the closed response schema only', () => {
  const response = validateFetchResponse({
    status: 200,
    headers: { 'Content-Type': 'text/plain' },
    body: 'ok',
    decisionId: DECISION_ID,
  });
  assert.deepEqual(Object.keys(response), ['status', 'headers', 'body', 'decisionId']);
  assertDeepFrozen(response);

  assertSchemaFail(
    () => validateFetchResponse({ status: 99, headers: {}, body: 'ok', decisionId: DECISION_ID }),
    'sdk',
  );
  assertSchemaFail(
    () => validateFetchResponse({ status: 200, headers: {}, body: 'ok', decisionId: 'dec-zz' }),
    'sdk',
  );
  assertSchemaFail(() => validateFetchResponse({ ok: true, decisionId: DECISION_ID }), 'sdk');
  assertSchemaFail(
    () =>
      validateFetchResponse({
        status: 200,
        headers: {},
        body: 'ok',
        decisionId: DECISION_ID,
        extra: 1,
      }),
    'sdk',
  );
});

test('assertEgressAllowed matches host:port with the 443 default and denies anything else', () => {
  assert.equal(assertEgressAllowed('https://api.example.com/x', [EGRESS_HOST]), EGRESS_HOST);
  assert.equal(
    assertEgressAllowed('https://api.example.com:8443/x', ['api.example.com:8443']),
    'api.example.com:8443',
  );
  assertWireFail(
    () => assertEgressAllowed('https://other.example.com/x', [EGRESS_HOST]),
    'E_CAP_DENIED',
  );
  assertWireFail(
    () => assertEgressAllowed('https://api.example.com:8443/x', [EGRESS_HOST]),
    'E_CAP_DENIED',
  );
  assertWireFail(
    () => assertEgressAllowed('http://api.example.com/x', [EGRESS_HOST]),
    'E_CAP_DENIED',
  );
  assertWireFail(
    () => assertEgressAllowed('https://user:pass@api.example.com/x', [EGRESS_HOST]),
    'E_CAP_DENIED',
  );
  assertWireFail(
    () => assertEgressAllowed('https://user@api.example.com/x', [EGRESS_HOST]),
    'E_CAP_DENIED',
  );
  assertWireFail(() => assertEgressAllowed('not-a-url', [EGRESS_HOST]), 'E_CAP_DENIED');
  assertWireFail(() => assertEgressAllowed('https://api.example.com/x', undefined), 'E_CAP_DENIED');
});

test('validateVfsOperation validates relative POSIX paths and refuses entry-shaped writes', () => {
  const read = validateVfsOperation({
    op: 'readFile',
    scope: '$WORKSPACE',
    path: 'src/index.mjs',
    instanceEpoch: INSTANCE_EPOCH,
  });
  assert.deepEqual(Object.keys(read), ['op', 'scope', 'path', 'instanceEpoch']);
  assertDeepFrozen(read);

  const write = validateVfsOperation({
    op: 'writeFile',
    scope: '$STATE',
    path: 'notes/out.txt',
    instanceEpoch: INSTANCE_EPOCH,
  });
  assert.equal(write.path, 'notes/out.txt');

  assertSchemaFail(
    () =>
      validateVfsOperation({
        op: 'writeFile',
        scope: '$STATE',
        path: 'dist/bundle.mjs',
        instanceEpoch: INSTANCE_EPOCH,
      }),
    'sdk',
  );
  assertSchemaFail(
    () =>
      validateVfsOperation({
        op: 'delete',
        scope: '$STATE',
        path: 'dist/bundle.cjs',
        instanceEpoch: INSTANCE_EPOCH,
      }),
    'sdk',
  );
  for (const path of [
    'dist/bundle.MJS',
    'dist/bundle.mjs.',
    'dist/bundle.mjs::$DATA',
    'dist/bundle.mjs ',
    'notes/out.txt ',
  ]) {
    assertSchemaFail(
      () =>
        validateVfsOperation({
          op: 'writeFile',
          scope: '$STATE',
          path,
          instanceEpoch: INSTANCE_EPOCH,
        }),
      'sdk',
    );
  }
  assertSchemaFail(
    () =>
      validateVfsOperation({
        op: 'readFile',
        scope: '$WORKSPACE',
        path: '../secret',
        instanceEpoch: INSTANCE_EPOCH,
      }),
    'sdk',
  );
  assertSchemaFail(
    () =>
      validateVfsOperation({
        op: 'readFile',
        scope: '$WORKSPACE',
        path: '/etc/passwd',
        instanceEpoch: INSTANCE_EPOCH,
      }),
    'sdk',
  );
  assertSchemaFail(
    () =>
      validateVfsOperation({
        op: 'readFile',
        scope: '$WORKSPACE',
        path: 'C:\\Users\\PC\\x',
        instanceEpoch: INSTANCE_EPOCH,
      }),
    'sdk',
  );
  assertSchemaFail(
    () =>
      validateVfsOperation({
        op: 'readFile',
        scope: '$WORKSPACE',
        path: './index.mjs',
        instanceEpoch: INSTANCE_EPOCH,
      }),
    'sdk',
  );
  assertSchemaFail(
    () =>
      validateVfsOperation({
        op: 'readFile',
        scope: '$WORKSPACE',
        path: 'a//b',
        instanceEpoch: INSTANCE_EPOCH,
      }),
    'sdk',
  );
  assertSchemaFail(
    () =>
      validateVfsOperation({
        op: 'readFile',
        scope: 'workspace',
        path: 'src/index.mjs',
        instanceEpoch: INSTANCE_EPOCH,
      }),
    'sdk',
  );
  assertSchemaFail(
    () =>
      validateVfsOperation({
        op: 'copy',
        scope: '$WORKSPACE',
        path: 'src/index.mjs',
        instanceEpoch: INSTANCE_EPOCH,
      }),
    'sdk',
  );
});

test('assertVfsScopeAllowed denies unapproved scopes and unknown operations as wire failures', () => {
  assert.equal(
    assertVfsScopeAllowed('$WORKSPACE', 'stat', { read: ['$WORKSPACE'], write: [] }),
    undefined,
  );
  assertWireFail(
    () => assertVfsScopeAllowed('$WORKSPACE', 'writeFile', { read: ['$WORKSPACE'], write: [] }),
    'E_CAP_DENIED',
  );
  assertWireFail(
    () =>
      assertVfsScopeAllowed('$WORKSPACE', 'writeFile', { read: ['$WORKSPACE'], write: ['$STATE'] }),
    'E_CAP_DENIED',
  );
  assertWireFail(
    () => assertVfsScopeAllowed('$STATE', 'chmod', { read: [], write: [] }),
    'E_CAP_DENIED',
  );
  assertWireFail(() => assertVfsScopeAllowed('$STATE', 'readFile', null), 'E_CAP_DENIED');
  assertWireFail(
    () => assertVfsScopeAllowed('$STATE', 'readFile', { read: 'nope', write: [] }),
    'E_CAP_DENIED',
  );
});

test('validateKvOperation enforces per-operation closed field sets and key grammar', () => {
  const get = validateKvOperation({ op: 'get', key: 'alpha', instanceEpoch: INSTANCE_EPOCH });
  assert.deepEqual(Object.keys(get), ['op', 'key', 'instanceEpoch']);
  assertDeepFrozen(get);

  const set = validateKvOperation({
    op: 'set',
    key: 'alpha.beta',
    value: { count: 1 },
    instanceEpoch: INSTANCE_EPOCH,
  });
  assert.deepEqual(Object.keys(set), ['op', 'key', 'value', 'instanceEpoch']);

  const list = validateKvOperation({
    op: 'list',
    prefix: 'alpha',
    instanceEpoch: INSTANCE_EPOCH,
  });
  assert.deepEqual(Object.keys(list), ['op', 'prefix', 'instanceEpoch']);

  assertSchemaFail(() => validateKvOperation({ op: 'get', instanceEpoch: INSTANCE_EPOCH }), 'sdk');
  assertSchemaFail(
    () => validateKvOperation({ op: 'set', key: 'alpha', instanceEpoch: INSTANCE_EPOCH }),
    'sdk',
  );
  assertSchemaFail(
    () => validateKvOperation({ op: 'list', key: 'alpha', instanceEpoch: INSTANCE_EPOCH }),
    'sdk',
  );
  assertSchemaFail(
    () => validateKvOperation({ op: 'get', key: 'Alpha', instanceEpoch: INSTANCE_EPOCH }),
    'sdk',
  );
  assertSchemaFail(
    () => validateKvOperation({ op: 'get', key: 'a'.repeat(129), instanceEpoch: INSTANCE_EPOCH }),
    'sdk',
  );
  assertSchemaFail(
    () =>
      validateKvOperation({
        op: 'set',
        key: 'alpha',
        value: () => 'host object',
        instanceEpoch: INSTANCE_EPOCH,
      }),
    'sdk',
  );
  assertSchemaFail(() => validateKvOperation({ op: 'purge', key: 'a', instanceEpoch: 1 }), 'sdk');
});

test('assertKvBudgetAllowed treats an over-budget write as a transient rate-limit failure', () => {
  // The size measure is the JSON serialization length, quotes included.
  assert.equal(assertKvBudgetAllowed(0, 'x'.repeat(254), 256), undefined);
  assertWireFail(() => assertKvBudgetAllowed(0, 'x'.repeat(255), 256), 'E_RATE_LIMITED');
  assertWireFail(() => assertKvBudgetAllowed(200, 'x'.repeat(100), 256), 'E_RATE_LIMITED');
  assertSchemaFail(() => assertKvBudgetAllowed(-1, 'x', 256), 'sdk');
  assertSchemaFail(() => assertKvBudgetAllowed(0, 'x', 0), 'sdk');
});

test('validateAbortEvent validates the r- request identifier and reason bounds', () => {
  const event = validateAbortEvent({
    requestId: REQUEST_ID,
    reason: 'user cancelled',
    instanceEpoch: INSTANCE_EPOCH,
  });
  assert.deepEqual(Object.keys(event), ['requestId', 'reason', 'instanceEpoch']);
  assertDeepFrozen(event);

  assertSchemaFail(
    () => validateAbortEvent({ requestId: 'R-0123456789ABCDEF', reason: 'x', instanceEpoch: 1 }),
    'sdk',
  );
  assertSchemaFail(
    () => validateAbortEvent({ requestId: REQUEST_ID, reason: 'x'.repeat(257), instanceEpoch: 1 }),
    'sdk',
  );
  assertSchemaFail(
    () => validateAbortEvent({ requestId: REQUEST_ID, reason: 'line\nbreak', instanceEpoch: 1 }),
    'sdk',
  );
  assertSchemaFail(
    () => validateAbortEvent({ requestId: REQUEST_ID, reason: 'x', instanceEpoch: 0 }),
    'sdk',
  );
  assertSchemaFail(
    () => validateAbortEvent({ requestId: REQUEST_ID, reason: 'x', instanceEpoch: 1, extra: 1 }),
    'sdk',
  );
});

test('assertAbortAllowed requires exactly one same-epoch pending match', () => {
  const event = { requestId: REQUEST_ID, reason: 'user cancelled', instanceEpoch: INSTANCE_EPOCH };
  assert.equal(
    assertAbortAllowed(event, [{ requestId: REQUEST_ID, instanceEpoch: INSTANCE_EPOCH }]),
    undefined,
  );
  assertWireFail(() => assertAbortAllowed(event, []), 'E_CAP_DENIED');
  assertWireFail(
    () => assertAbortAllowed(event, [{ requestId: REQUEST_ID, instanceEpoch: 2 }]),
    'E_CAP_DENIED',
  );
  assertWireFail(
    () =>
      assertAbortAllowed(event, [
        { requestId: REQUEST_ID, instanceEpoch: INSTANCE_EPOCH },
        { requestId: REQUEST_ID, instanceEpoch: INSTANCE_EPOCH },
      ]),
    'E_CAP_DENIED',
  );
  assertWireFail(() => assertAbortAllowed(null, []), 'E_CAP_DENIED');
  assertWireFail(() => assertAbortAllowed(event, undefined), 'E_CAP_DENIED');
});

test('validateConsoleEntry enforces the level enum, bounds, and host-path rejection', () => {
  const entry = validateConsoleEntry({
    level: 'info',
    message: 'build ok',
    pluginId: PLUGIN_ID,
    instanceEpoch: INSTANCE_EPOCH,
  });
  assert.deepEqual(Object.keys(entry), ['level', 'message', 'pluginId', 'instanceEpoch']);
  assertDeepFrozen(entry);

  assertSchemaFail(
    () =>
      validateConsoleEntry({
        level: 'trace',
        message: 'build ok',
        pluginId: PLUGIN_ID,
        instanceEpoch: INSTANCE_EPOCH,
      }),
    'sdk',
  );
  assertSchemaFail(
    () =>
      validateConsoleEntry({
        level: 'info',
        message: '',
        pluginId: PLUGIN_ID,
        instanceEpoch: INSTANCE_EPOCH,
      }),
    'sdk',
  );
  assertSchemaFail(
    () =>
      validateConsoleEntry({
        level: 'info',
        message: 'x'.repeat(1025),
        pluginId: PLUGIN_ID,
        instanceEpoch: INSTANCE_EPOCH,
      }),
    'sdk',
  );
  assertSchemaFail(
    () =>
      validateConsoleEntry({
        level: 'info',
        message: 'line\nbreak',
        pluginId: PLUGIN_ID,
        instanceEpoch: INSTANCE_EPOCH,
      }),
    'sdk',
  );
  assertSchemaFail(
    () =>
      validateConsoleEntry({
        level: 'info',
        message: 'wrote C:\\Users\\PC\\out.txt',
        pluginId: PLUGIN_ID,
        instanceEpoch: INSTANCE_EPOCH,
      }),
    'sdk',
  );
  assertSchemaFail(
    () =>
      validateConsoleEntry({
        level: 'info',
        message: 'wrote /etc/passwd',
        pluginId: PLUGIN_ID,
        instanceEpoch: INSTANCE_EPOCH,
      }),
    'sdk',
  );
  assertSchemaFail(
    () =>
      validateConsoleEntry({
        level: 'info',
        message: 'wrote \\\\server\\share\\out.txt',
        pluginId: PLUGIN_ID,
        instanceEpoch: INSTANCE_EPOCH,
      }),
    'sdk',
  );
  assertSchemaFail(
    () =>
      validateConsoleEntry({
        level: 'info',
        message: 'build ok',
        pluginId: 'Plugin',
        instanceEpoch: INSTANCE_EPOCH,
      }),
    'sdk',
  );
});

test('validateUiFrame accepts every closed node kind and rejects unknown shapes', () => {
  const text = validateUiFrame(
    uiFrame({ nodes: [{ kind: 'text', text: 'ready', style: ['bold', 'dim'] }] }),
  );
  assert.deepEqual(text.nodes[0], { kind: 'text', text: 'ready', style: ['bold', 'dim'] });
  assertDeepFrozen(text);

  const label = validateUiFrame(
    uiFrame({ nodes: [{ kind: 'label', labelKey: 'status.ready', values: { count: 1 } }] }),
  );
  assert.equal(label.nodes[0].kind, 'label');

  const list = validateUiFrame(
    uiFrame({
      nodes: [
        {
          kind: 'list',
          maxItems: 2,
          items: [
            { kind: 'text', text: 'a' },
            { kind: 'text', text: 'b' },
          ],
        },
      ],
    }),
  );
  assert.equal(list.nodes[0].kind, 'list');

  const group = validateUiFrame(
    uiFrame({
      nodes: [{ kind: 'group', direction: 'column', children: [{ kind: 'spacer', size: 4 }] }],
    }),
  );
  assert.equal(group.nodes[0].kind, 'group');

  assertSchemaFail(() => validateUiFrame(uiFrame({ nodes: [{ kind: 'mystery' }] })), 'sdk');
  assertSchemaFail(
    () => validateUiFrame(uiFrame({ nodes: [{ kind: 'text', text: 'bad\u001b[31m' }] })),
    'sdk',
  );
  assertSchemaFail(() => validateUiFrame(uiFrame({ nodes: [{ kind: 'text', text: '' }] })), 'sdk');
  assertSchemaFail(
    () => validateUiFrame(uiFrame({ nodes: [{ kind: 'text', text: 'ok', style: ['blink'] }] })),
    'sdk',
  );
  assertSchemaFail(
    () =>
      validateUiFrame(uiFrame({ nodes: [{ kind: 'text', text: 'ok', style: ['bold', 'bold'] }] })),
    'sdk',
  );
  assertSchemaFail(
    () => validateUiFrame(uiFrame({ nodes: [{ kind: 'label', labelKey: 'Status', values: {} }] })),
    'sdk',
  );
  assertSchemaFail(
    () => validateUiFrame(uiFrame({ nodes: [{ kind: 'label', labelKey: 'a.b', values: 'no' }] })),
    'sdk',
  );
  assertSchemaFail(
    () =>
      validateUiFrame(
        uiFrame({
          nodes: [
            {
              kind: 'list',
              maxItems: 1,
              items: [
                { kind: 'text', text: 'a' },
                { kind: 'text', text: 'b' },
              ],
            },
          ],
        }),
      ),
    'sdk',
  );
  assertSchemaFail(
    () =>
      validateUiFrame(
        uiFrame({ nodes: [{ kind: 'list', maxItems: 2, items: [{ kind: 'spacer', size: 1 }] }] }),
      ),
    'sdk',
  );
  assertSchemaFail(
    () =>
      validateUiFrame(uiFrame({ nodes: [{ kind: 'group', direction: 'diagonal', children: [] }] })),
    'sdk',
  );
  assertSchemaFail(() => validateUiFrame(uiFrame({ nodes: [{ kind: 'spacer', size: 0 }] })), 'sdk');
  assertSchemaFail(
    () => validateUiFrame(uiFrame({ nodes: [{ kind: 'spacer', size: 65 }] })),
    'sdk',
  );
  assertSchemaFail(() => validateUiFrame(uiFrame({ slot: 'tray' })), 'sdk');
  assertSchemaFail(() => validateUiFrame(uiFrame({ revision: 0 })), 'sdk');
  assertSchemaFail(() => validateUiFrame(uiFrame({ nodes: 'text' })), 'sdk');
  assertSchemaFail(() => validateUiFrame(uiFrame({ extra: 1 })), 'sdk');
});

test('validateUiFrame allows group nesting to depth 8 and rejects depth 9', () => {
  const deep = validateUiFrame(uiFrame({ nodes: [nestedGroupNodes(8)] }));
  assert.equal(deep.nodes[0].kind, 'group');
  assertSchemaFail(() => validateUiFrame(uiFrame({ nodes: [nestedGroupNodes(9)] })), 'sdk');
});

test('UI text rejects default-ignorable direction and format controls', () => {
  // The Unicode default-ignorable set, including U+061C ARABIC LETTER MARK and
  // the invisible format/tag/musical/filler controls used for text spoofing.
  for (const character of [
    '\u061c',
    '\u{e0001}',
    '\u{e0041}',
    '\u3164',
    '\u{1d173}',
    '\u2060',
    '\u200b',
    '\u202e',
    '\u00ad',
  ]) {
    assertSchemaFail(
      () => validateUiFrame(uiFrame({ nodes: [{ kind: 'text', text: `safe${character}hidden` }] })),
      'sdk',
    );
  }
  // Ordinary whitespace and non-control scripts stay admissible.
  const accepted = validateUiFrame(
    uiFrame({
      nodes: [{ kind: 'text', text: 'plain ASCII \u4e2d\u6587\u00a0nbsp\u2002en-space ok' }],
    }),
  );
  assert.equal(accepted.nodes[0].text, 'plain ASCII \u4e2d\u6587\u00a0nbsp\u2002en-space ok');
});

test('the UI frame preflight counts object key bytes in the aggregate string budget', () => {
  // 2000 keys x 40 bytes = ~80 KiB of key bytes over tiny numeric values.
  // Before key bytes were counted this frame passed the preflight on its ~6 KB
  // of value bytes alone; the aggregate string budget now rejects it.
  /** @type {Record<string, number>} */
  const values = {};
  for (let index = 0; index < 2000; index += 1) {
    values[`k${index}`.padEnd(40, 'x')] = index;
  }
  assertSchemaFail(
    () =>
      validateUiFrame(uiFrame({ nodes: [{ kind: 'label', labelKey: 'build.status', values }] })),
    'sdk',
  );
});

test('the host UI frame byte measurement matches the SDK serializer exactly', () => {
  /**
   * @param {unknown} value
   * @returns {number}
   */
  const serializedBytes = (value) => Buffer.byteLength(JSON.stringify(value), 'utf8');
  const corpus = [
    { slot: 'statusline', revision: 1, nodes: [] },
    {
      slot: 'statusline',
      revision: -0,
      nodes: [
        {
          kind: 'text',
          text: 'quote " backslash \\ tab \t newline \n unicode \u4e2d\u6587 emoji \u{1f600}',
        },
      ],
    },
    { 'with spaces and "quotes"': [1, 2, 3], nested: { deep: { deeper: true } } },
    { arr: [null, true, false, 0, -1.5, 1e21, 1e-7] },
    { slot: 'statusline', revision: 2, nodes: [{ kind: 'text', text: 'x'.repeat(4096) }] },
    { slot: 'statusline', revision: 3, nodes: [{ kind: 'text', text: 'plain' }], extra: [[]] },
  ];
  for (const value of corpus) {
    assert.equal(measureUiFrameInputBytesForHost(value), serializedBytes(value));
  }
});

test('assertUiFrameQuotas drops over-quota, stale, and over-rate frames as wire failures', () => {
  const frame = validateUiFrame(uiFrame());
  assert.equal(
    assertUiFrameQuotas(frame, {
      maxFrameBytes: 4096,
      maxHz: 4,
      lastRevision: 0,
      recentCommitTimestamps: [],
    }),
    undefined,
  );
  assertWireFail(
    () =>
      assertUiFrameQuotas(frame, {
        maxFrameBytes: 8,
        maxHz: 4,
        lastRevision: 0,
        recentCommitTimestamps: [],
      }),
    'E_RATE_LIMITED',
  );
  assertWireFail(
    () =>
      assertUiFrameQuotas(frame, {
        maxFrameBytes: 4096,
        maxHz: 4,
        lastRevision: 1,
        recentCommitTimestamps: [],
      }),
    'E_RATE_LIMITED',
  );
  assertWireFail(
    () =>
      assertUiFrameQuotas(frame, {
        maxFrameBytes: 4096,
        maxHz: 4,
        lastRevision: 0,
        recentCommitTimestamps: [1, 2, 3, 4],
      }),
    'E_RATE_LIMITED',
  );
  assertSchemaFail(
    () =>
      assertUiFrameQuotas(frame, { maxFrameBytes: 8, lastRevision: 0, recentCommitTimestamps: [] }),
    'sdk',
  );
});

test('validateBootBatch normalizes deterministically and returns a frozen clone', () => {
  const input = {
    capabilities: [
      {
        capability: 'tools',
        target: 'activity_status',
        pluginId: PLUGIN_ID,
        instanceEpoch: INSTANCE_EPOCH,
      },
      {
        capability: 'net',
        target: EGRESS_HOST,
        pluginId: PLUGIN_ID,
        instanceEpoch: INSTANCE_EPOCH,
      },
    ],
    hooks: ['tool_call', 'session_start'],
    registrations: [registration({ name: 'run_task' }), registration({ name: 'activity_status' })],
    initialFrame: { slot: 'statusline', revision: 1, nodes: [{ kind: 'text', text: 'ready' }] },
  };
  const before = snapshot(input);
  const batch = validateBootBatch(input, { allowedNames: ['activity_status', 'run_task'] });
  assert.deepEqual(
    batch.capabilities.map((entry) => entry.capability),
    ['net', 'tools'],
  );
  assert.deepEqual(batch.hooks, ['session_start', 'tool_call']);
  assert.deepEqual(
    batch.registrations.map((entry) => entry.name),
    ['activity_status', 'run_task'],
  );
  assert.equal(batch.initialFrame?.revision, 1);
  assertDeepFrozen(batch);
  assert.equal(snapshot(input), before, 'the caller input must not be mutated');
});

test('validateBootBatch rejects malformed batches and propagates wire denials unchanged', () => {
  const base = {
    capabilities: [],
    hooks: [],
    registrations: [],
  };
  assertSchemaFail(
    () =>
      validateBootBatch(
        { ...base, registrations: [registration({ description: '' })] },
        { allowedNames: ['activity_status'] },
      ),
    'sdk',
  );
  assertSchemaFail(
    () => validateBootBatch({ capabilities: [], registrations: [] }, { allowedNames: [] }),
    'sdk',
  );
  assertSchemaFail(() => validateBootBatch({ ...base, extra: 1 }, { allowedNames: [] }), 'sdk');
  assertSchemaFail(
    () =>
      validateBootBatch(
        { ...base, hooks: ['session_start', 'session_start'] },
        { allowedNames: [] },
      ),
    'sdk',
  );
  assertSchemaFail(
    () => validateBootBatch({ ...base, hooks: ['mounted'] }, { allowedNames: [] }),
    'sdk',
  );
  assertSchemaFail(
    () =>
      validateBootBatch({ ...base, initialFrame: { slot: 'statusline' } }, { allowedNames: [] }),
    'sdk',
  );
  assertSchemaFail(
    () =>
      validateBootBatch(
        { ...base, initialFrame: { slot: 'statusline', revision: 0 } },
        { allowedNames: [] },
      ),
    'sdk',
  );
  assertWireFail(
    () =>
      validateBootBatch(
        { ...base, registrations: [registration({ name: 'admin' })] },
        { allowedNames: ['admin'] },
      ),
    'E_RESERVED_TOOL',
  );
  assertWireFail(
    () =>
      validateBootBatch(
        { ...base, registrations: [registration({ name: 'unknown_tool' })] },
        { allowedNames: ['activity_status'] },
      ),
    'E_CAP_DENIED',
  );
});

test('planBootOrder emits the frozen step order and never plans manifest.validate', () => {
  const batch = validateBootBatch(
    {
      capabilities: [
        {
          capability: 'net',
          target: EGRESS_HOST,
          pluginId: PLUGIN_ID,
          instanceEpoch: INSTANCE_EPOCH,
        },
      ],
      hooks: ['session_start'],
      registrations: [registration()],
      initialFrame: { slot: 'statusline', revision: 1, nodes: [{ kind: 'text', text: 'ready' }] },
    },
    { allowedNames: ['activity_status'] },
  );
  const plan = planBootOrder(batch);
  assert.deepEqual(
    plan.map((step) => step.step),
    ['capabilities', 'hooks', 'registrations', 'initialFrame'],
  );
  assert.equal(Object.isFrozen(plan), true);

  const withoutFrame = planBootOrder(
    validateBootBatch({ capabilities: [], hooks: [], registrations: [] }, { allowedNames: [] }),
  );
  assert.deepEqual(
    withoutFrame.map((step) => step.step),
    ['capabilities', 'hooks', 'registrations'],
  );
});
