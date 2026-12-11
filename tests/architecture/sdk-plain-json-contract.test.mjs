/**
 * Shared SDK plain-JSON payload contract.
 *
 * Guest SDK validators are payload schemas over one frozen crossing point. A
 * validator must never execute a caller's getter, accept a hidden property after
 * closed-key validation, accept a symbol-keyed property, or repair a non-JSON
 * value. Every rejection must be a structured `SchemaError` at stage `sdk` with
 * non-empty `expected` and `actual` fields.
 */

import assert from 'node:assert/strict';
import test from 'node:test';

import { validateAbortEvent } from '../../src/membrane/sdk/abort.mjs';
import { validateBootBatch } from '../../src/membrane/sdk/boot-batch.mjs';
import {
  validateCapabilityDecision,
  validateCapabilityRequest,
} from '../../src/membrane/sdk/capability-request.mjs';
import { validateConsoleEntry } from '../../src/membrane/sdk/console-capture.mjs';
import {
  validateSdkDnsHost,
  validateSdkEgressTarget,
} from '../../src/membrane/sdk/sdk-dns-host.mjs';
import {
  assertEgressAllowed,
  cloneSdkJsonValue,
  validateFetchRequest,
  validateFetchResponse,
} from '../../src/membrane/sdk/fetch-proxy.mjs';
import {
  assertPlainStructuralShape,
  isPlainObject,
  readSdkPayloadObject,
} from '../../src/membrane/sdk/json-payload.mjs';
import { assertKvBudgetAllowed, validateKvOperation } from '../../src/membrane/sdk/kv-schema.mjs';
import { createGuestSession } from '../../src/membrane/sdk/session.mjs';
import { validateToolRegistrationBatch } from '../../src/membrane/sdk/tool-register.mjs';
import { validateUiFrame } from '../../src/membrane/sdk/ui-frame.mjs';
import { validateVfsOperation } from '../../src/membrane/sdk/vfs-schema.mjs';
import { SchemaError } from '../../src/membrane/schema-error.mjs';

/**
 * @typedef {Object} ValidatorCase
 * @property {() => Record<string, unknown>} payload
 * @property {(value: unknown) => unknown} validate
 * @property {string} field
 */

const MAIN_ALLOWED_TOOLS = ['demo_tool', 'zulu_tool'];

/**
 * @returns {Record<string, unknown>}
 */
function abortPayload() {
  return {
    requestId: 'r-0123456789abcdef',
    reason: 'request cancelled',
    instanceEpoch: 1,
  };
}

/**
 * @returns {Record<string, unknown>}
 */
function consolePayload() {
  return {
    level: 'info',
    message: 'build ok',
    pluginId: 'demo',
    instanceEpoch: 1,
  };
}

/**
 * @returns {Record<string, unknown>}
 */
function capabilityPayload() {
  return {
    capability: 'net',
    target: 'api.example.com:443',
    pluginId: 'demo',
    instanceEpoch: 1,
  };
}

/**
 * @returns {Record<string, unknown>}
 */
function capabilityDecisionPayload() {
  return {
    decision: 'granted',
    decisionId: 'dec-0123456789abcdef',
    scope: 'net.egress api.example.com:443',
  };
}

/**
 * @returns {Record<string, unknown>}
 */
function fetchPayload() {
  return {
    url: 'https://api.example.com/status',
    method: 'GET',
    timeoutMs: 1000,
  };
}

/**
 * @returns {Record<string, unknown>}
 */
function fetchResponsePayload() {
  return {
    status: 200,
    headers: { 'content-type': 'text/plain' },
    body: 'ok',
    decisionId: 'dec-0123456789abcdef',
  };
}

/**
 * @returns {Record<string, unknown>}
 */
function toolRegistrationPayload() {
  return {
    registrations: [
      {
        name: 'demo_tool',
        description: 'demo tool',
        parameters: { type: 'object', properties: {} },
        pluginId: 'demo',
        instanceEpoch: 1,
      },
    ],
  };
}

/**
 * @returns {Record<string, unknown>}
 */
function bootPayload() {
  return {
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
        description: 'demo tool',
        parameters: { type: 'object', properties: {} },
        pluginId: 'demo',
        instanceEpoch: 1,
      },
    ],
  };
}

/**
 * @returns {Record<string, unknown>}
 */
function kvPayload() {
  return {
    op: 'set',
    key: 'prefs.theme',
    value: { mode: 'dark', nested: { enabled: true } },
    instanceEpoch: 1,
  };
}

/**
 * @returns {Record<string, unknown>}
 */
function vfsPayload() {
  return {
    op: 'readFile',
    scope: '$WORKSPACE',
    path: 'src/index.mjs',
    instanceEpoch: 1,
  };
}

/**
 * @returns {Record<string, unknown>}
 */
function uiFramePayload() {
  return {
    slot: 'statusline',
    revision: 1,
    nodes: [{ kind: 'text', text: 'build ok', style: ['bold'] }],
  };
}

/**
 * @returns {Record<string, unknown>}
 */
function sessionOptionsPayload() {
  return {
    pluginId: 'demo',
    instanceEpoch: 1,
    transport: {
      send: () => Promise.resolve({}),
    },
    allowedTools: [],
    egressEntries: [],
    fsScopes: { read: [], write: [] },
  };
}

/**
 * Read a caller-supplied value as session options without hiding a type error.
 *
 * @param {unknown} value
 * @returns {import('../../src/membrane/sdk/session.mjs').GuestSessionOptions}
 */
function asSessionOptions(value) {
  return /** @type {import('../../src/membrane/sdk/session.mjs').GuestSessionOptions} */ (
    /** @type {unknown} */ (value)
  );
}

/** @type {Map<string, ValidatorCase>} */
const VALIDATOR_CASES = new Map([
  [
    'validateAbortEvent',
    { payload: abortPayload, validate: validateAbortEvent, field: 'requestId' },
  ],
  [
    'validateConsoleEntry',
    { payload: consolePayload, validate: validateConsoleEntry, field: 'level' },
  ],
  [
    'validateCapabilityRequest',
    { payload: capabilityPayload, validate: validateCapabilityRequest, field: 'capability' },
  ],
  [
    'validateCapabilityDecision',
    { payload: capabilityDecisionPayload, validate: validateCapabilityDecision, field: 'decision' },
  ],
  ['validateFetchRequest', { payload: fetchPayload, validate: validateFetchRequest, field: 'url' }],
  [
    'validateFetchResponse',
    { payload: fetchResponsePayload, validate: validateFetchResponse, field: 'status' },
  ],
  [
    'validateToolRegistrationBatch',
    {
      payload: toolRegistrationPayload,
      validate: (value) =>
        validateToolRegistrationBatch(value, { allowedNames: MAIN_ALLOWED_TOOLS }),
      field: 'registrations',
    },
  ],
  [
    'validateBootBatch',
    {
      payload: bootPayload,
      validate: (value) => validateBootBatch(value, { allowedNames: MAIN_ALLOWED_TOOLS }),
      field: 'capabilities',
    },
  ],
  ['validateKvOperation', { payload: kvPayload, validate: validateKvOperation, field: 'op' }],
  ['validateVfsOperation', { payload: vfsPayload, validate: validateVfsOperation, field: 'op' }],
  ['validateUiFrame', { payload: uiFramePayload, validate: validateUiFrame, field: 'slot' }],
  [
    'createGuestSession',
    {
      payload: sessionOptionsPayload,
      validate: (value) => createGuestSession(asSessionOptions(value)),
      field: 'pluginId',
    },
  ],
]);

/**
 * Assert a structured SDK schema failure. A bare `assert.throws` is not enough.
 *
 * @param {() => unknown} fn
 * @returns {SchemaError}
 */
function assertSdkSchemaError(fn) {
  try {
    fn();
  } catch (error) {
    assert.ok(error instanceof SchemaError, `expected a SchemaError, got ${String(error)}`);
    assert.equal(error.code, 'E_SCHEMA_INVALID');
    assert.equal(error.stage, 'sdk');
    assert.equal(typeof error.expected, 'string');
    assert.ok(error.expected.length > 0);
    assert.equal(typeof error.actual, 'string');
    assert.ok(error.actual.length > 0);
    return error;
  }

  throw new Error('validator accepted a non-strict payload shape');
}

/**
 * @param {Record<string, unknown>} payload
 * @param {string} field
 * @returns {{ payload: Record<string, unknown>, getterCalls: () => number }}
 */
function withAccessor(payload, field) {
  const value = payload[field];
  let getterCalls = 0;
  Object.defineProperty(payload, field, {
    get() {
      getterCalls += 1;
      return value;
    },
    configurable: true,
    enumerable: true,
  });

  return {
    payload,
    getterCalls: () => getterCalls,
  };
}

test('sdk validators reject caller accessors without invoking the getter', () => {
  for (const [name, entry] of VALIDATOR_CASES) {
    const payload = withAccessor(entry.payload(), entry.field);
    assertSdkSchemaError(() => entry.validate(payload.payload));
    assert.equal(payload.getterCalls(), 0, `${name} must not read the accessor`);
  }
});

test('sdk validators reject hidden and symbol-keyed payload properties', () => {
  for (const [, entry] of VALIDATOR_CASES) {
    /** @type {Record<string | symbol, unknown>} */
    const hidden = /** @type {Record<string | symbol, unknown>} */ (entry.payload());
    Object.defineProperty(hidden, 'hiddenValue', {
      value: 'not json',
      enumerable: false,
      writable: true,
      configurable: true,
    });
    assertSdkSchemaError(() => entry.validate(/** @type {Record<string, unknown>} */ (hidden)));

    /** @type {Record<string | symbol, unknown>} */
    const symbolPayload = /** @type {Record<string | symbol, unknown>} */ (entry.payload());
    Object.defineProperty(symbolPayload, Symbol('sdk-probe'), {
      value: 'not json',
      enumerable: true,
      writable: true,
      configurable: true,
    });
    assertSdkSchemaError(() =>
      entry.validate(/** @type {Record<string, unknown>} */ (symbolPayload)),
    );
  }
});

test('sdk payload ingestion rejects class instances, functions, symbols, and sparse arrays', () => {
  const cases = [
    () =>
      validateToolRegistrationBatch(
        {
          registrations: [
            {
              name: 'demo_tool',
              description: 'demo',
              parameters: { bad: new Date('2026-01-01T00:00:00Z') },
              pluginId: 'demo',
              instanceEpoch: 1,
            },
          ],
        },
        { allowedNames: MAIN_ALLOWED_TOOLS },
      ),
    () =>
      validateKvOperation({ op: 'set', key: 'prefs.theme', value: undefined, instanceEpoch: 1 }),
    () =>
      validateKvOperation({ op: 'set', key: 'prefs.theme', value: [undefined], instanceEpoch: 1 }),
    () =>
      validateKvOperation({
        op: 'set',
        key: 'prefs.theme',
        value: Symbol('bad'),
        instanceEpoch: 1,
      }),
    () =>
      validateKvOperation({ op: 'set', key: 'prefs.theme', value: new Array(2), instanceEpoch: 1 }),
    () => validateAbortEvent({ ...abortPayload(), extra: { nested: () => 1 } }),
    () => validateUiFrame({ ...uiFramePayload(), extra: { nested: new Number(1) } }),
    () =>
      validateFetchRequest({
        ...fetchPayload(),
        headers: { bad: new Date('2026-01-01T00:00:00Z') },
      }),
  ];

  for (const invalid of cases) {
    assertSdkSchemaError(invalid);
  }
});

test('sdk payload ingestion does not mutate or freeze caller payloads', () => {
  const capability = capabilityPayload();
  const capabilitySnapshot = JSON.stringify(capability);

  const validatedCapability = validateCapabilityRequest(capability);

  assert.equal(JSON.stringify(capability), capabilitySnapshot);
  assert.equal(Object.isFrozen(capability), false);
  assert.equal(Object.isFrozen(validatedCapability), true);

  const registrations = toolRegistrationPayload();
  const registrationsSnapshot = JSON.stringify(registrations);

  const validatedRegistrations = validateToolRegistrationBatch(registrations, {
    allowedNames: MAIN_ALLOWED_TOOLS,
  });

  assert.equal(JSON.stringify(registrations), registrationsSnapshot);
  assert.equal(Object.isFrozen(registrations), false);
  assert.equal(Object.isFrozen(validatedRegistrations), true);
  assert.equal(Object.isFrozen(validatedRegistrations[0]), true);
  const registrationsArray = /** @type {Array<Record<string, unknown>>} */ (
    registrations.registrations
  );
  assert.notEqual(validatedRegistrations[0], registrationsArray[0]);
});

test('shared sdk payload ingestion returns an owned, deeply frozen plain clone', () => {
  /** @type {{ b: { list: number[] } }} */
  const source = { b: { list: [1, 2] } };
  const payload = readSdkPayloadObject(source, 'source');

  assert.notEqual(payload, source);
  assert.deepEqual(payload, source);
  assert.equal(Object.getPrototypeOf(payload), Object.prototype);

  const nested = payload.b;
  assert.notEqual(nested, source.b);
  assert.equal(Object.isFrozen(nested), false);

  const isolated = /** @type {number[]} */ (cloneSdkJsonValue(source.b.list, 'list'));
  isolated.push(3);
  assert.deepEqual(source.b.list, [1, 2]);
});

test('createGuestSession rejects malformed transport shapes', () => {
  /** @type {Array<() => void>} */
  const cases = [
    () => {
      const malformed = sessionOptionsPayload();
      malformed.transport = { extra: 1 };
      assertSdkSchemaError(() =>
        createGuestSession(
          /** @type {import('../../src/membrane/sdk/session.mjs').GuestSessionOptions} */ (
            malformed
          ),
        ),
      );
    },
    () => {
      const malformed = sessionOptionsPayload();
      malformed.transport = { send: 'not-a-function' };
      assertSdkSchemaError(() =>
        createGuestSession(
          /** @type {import('../../src/membrane/sdk/session.mjs').GuestSessionOptions} */ (
            malformed
          ),
        ),
      );
    },
    () => {
      const malformed = sessionOptionsPayload();
      malformed.transport = { send: undefined };
      assertSdkSchemaError(() =>
        createGuestSession(
          /** @type {import('../../src/membrane/sdk/session.mjs').GuestSessionOptions} */ (
            malformed
          ),
        ),
      );
    },
  ];

  for (const invalid of cases) {
    invalid();
  }

  const baseOptions = sessionOptionsPayload();
  const transport = /** @type {Record<string, unknown>} */ (baseOptions.transport);
  Object.defineProperty(transport, 'send', {
    get: () => () => Promise.resolve({}),
    enumerable: true,
    configurable: true,
  });

  assertSdkSchemaError(() => createGuestSession(asSessionOptions(baseOptions)));

  const hiddenTransport = sessionOptionsPayload();
  const hiddenValue = /** @type {Record<string, unknown>} */ (hiddenTransport.transport);
  Object.defineProperty(hiddenValue, 'send', {
    value: () => Promise.resolve({}),
    enumerable: false,
    writable: true,
    configurable: true,
  });

  assertSdkSchemaError(() => createGuestSession(asSessionOptions(hiddenTransport)));

  const validSession = createGuestSession(asSessionOptions(sessionOptionsPayload()));
  assert.equal(Object.isFrozen(validSession), true);
  assert.equal(
    Object.prototype.hasOwnProperty.call(validSession, 'transport'),
    false,
    'the transport must never be exposed on the session object',
  );
});

test('shared structural shape guard rejects symbols, accessors, and hidden properties', () => {
  /** @type {Record<string, unknown>} */
  const ordinary = { value: 1 };
  assert.doesNotThrow(() => assertPlainStructuralShape(ordinary, 'ordinary'));

  /** @type {Record<string, unknown>} */
  const symbolPayload = { value: 1 };
  Object.defineProperty(symbolPayload, Symbol('sdk-probe'), {
    value: 'not json',
    enumerable: true,
    writable: true,
    configurable: true,
  });
  assertSdkSchemaError(() => assertPlainStructuralShape(symbolPayload, 'symbol payload'));

  /** @type {Record<string, unknown>} */
  const hidden = { value: 1 };
  Object.defineProperty(hidden, 'hiddenValue', {
    value: 'not json',
    enumerable: false,
    writable: true,
    configurable: true,
  });
  assertSdkSchemaError(() => assertPlainStructuralShape(hidden, 'hidden payload'));

  /** @type {Record<string, unknown>} */
  const accessor = { value: 1 };
  const original = accessor.value;
  Object.defineProperty(accessor, 'value', {
    get: () => original,
    enumerable: true,
    configurable: true,
  });
  assertSdkSchemaError(() => assertPlainStructuralShape(accessor, 'accessor payload'));
});

test('sdk dns helpers remain reusable and source-preserving', () => {
  assert.equal(validateSdkDnsHost('api.example.com', 'host'), 'api.example.com');
  assert.equal(validateSdkEgressTarget('api.example.com:443', 'entry'), 'api.example.com:443');
  assertSdkSchemaError(() => validateSdkEgressTarget('1.2.3.4:443', 'entry'));

  const url = 'https://API.example.com/status'.toLowerCase();
  assert.equal(validateFetchRequest({ url, method: 'GET', timeoutMs: 1000 }).url, url);
  assert.doesNotThrow(() => assertEgressAllowed(url, ['api.example.com:443']));
  assertSdkSchemaError(() =>
    validateFetchRequest({ url: 'https://1.2.3.4/status', method: 'GET', timeoutMs: 1000 }),
  );
});

test('kv budget accounting rejects non-json values before serialization', () => {
  const cases = [
    () => assertKvBudgetAllowed(0, { bad: () => 1 }, 1000),
    () => assertKvBudgetAllowed(0, { bad: Symbol('bad') }, 1000),
    () => assertKvBudgetAllowed(0, { bad: new Date('2026-01-01T00:00:00Z') }, 1000),
    () => {
      const sparse = new Array(2);
      sparse[0] = 1;
      assertKvBudgetAllowed(0, sparse, 1000);
    },
    () => {
      const undefinedSpare = /** @type {unknown[]} */ ([1]);
      undefinedSpare.push(undefined);
      assertKvBudgetAllowed(0, undefinedSpare, 1000);
    },
  ];

  for (const invalid of cases) {
    assertSdkSchemaError(invalid);
  }

  assert.doesNotThrow(() => assertKvBudgetAllowed(0, { ok: 'value' }, 1000));
});

test('sdk structural helper keeps plain objects recognized', () => {
  assert.equal(isPlainObject({ ok: 1 }), true);
  assert.equal(isPlainObject(Object.create(null)), false);
  assert.equal(isPlainObject([1]), false);
  assert.equal(isPlainObject('object'), false);
});
