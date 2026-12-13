/**
 * Phantom Secret Proxy coverage (`docs/host-policy-spec.md` §8, `INV-POL-007`,
 * `MI-POL-008`).
 *
 * The pure proxy returns only symbolic placeholders and symbolic
 * `secretRef`-bearing plan entries. A fake egress boundary performs the only
 * resolution step and is instrumented here; no real secret store, network, or
 * host adapter exists. Guest attempts to read or resolve a placeholder deny
 * durably with `E_CAP_DENIED` at stage `policy`. Schema-layer evidence only: no
 * runtime secret protection or host support is claimed.
 */

import assert from 'node:assert/strict';
import test from 'node:test';

import { createDecisionJournal } from '../../src/membrane/policy/decision-journal.mjs';
import { createPhantomSecretProxy } from '../../src/membrane/policy/phantom-secret-proxy.mjs';
import {
  isSecretPlaceholder,
  parseSecretPlaceholder,
  SECRET_HEADER_NAME_PATTERN,
  SECRET_REF_PATTERN,
  secretPlaceholder,
} from '../../src/membrane/secret-reference.mjs';
import { SchemaError } from '../../src/membrane/schema-error.mjs';
import { SdkWireError } from '../../src/membrane/sdk/errors.mjs';

const PLUGIN_ID = 'working-activity';
const INSTANCE_EPOCH = 1;
const HOST = 'api.example.com';
const CANARY = 'test-secret-material-do-not-log';
const DEFAULT_RULES = [
  { host: HOST, header: 'Authorization', secretRef: 'EXAMPLE_TOKEN' },
  { host: HOST, header: 'X-API-Key', secretRef: 'OTHER_KEY' },
];

/**
 * @param {Record<string, unknown>[]} [proxyHeaders]
 */
function proxy(proxyHeaders = DEFAULT_RULES) {
  return createPhantomSecretProxy({
    pluginId: PLUGIN_ID,
    instanceEpoch: INSTANCE_EPOCH,
    proxyHeaders,
  });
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
 * @param {unknown} error
 * @param {string} stage
 */
function assertSchemaErrorShape(error, stage) {
  assert.ok(error instanceof SchemaError, `expected a SchemaError, got ${String(error)}`);
  assert.equal(error.code, 'E_SCHEMA_INVALID');
  assert.equal(error.stage, stage);
  assert.equal(error.membrane, 'schema-fail');
}

/**
 * @param {unknown} error
 */
function assertDenialShape(error) {
  assert.ok(error instanceof SdkWireError, `expected an SdkWireError, got ${String(error)}`);
  assert.equal(error.code, 'E_CAP_DENIED');
  assert.equal(error.stage, 'policy');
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

test('MI-POL-008: placeholders are guest-visible only and resolution happens exactly once in fake egress', () => {
  const secrets = proxy();
  const journal = createDecisionJournal();
  let resolverCalls = 0;
  let sends = 0;
  /** @type {Record<string, string>[]} */
  const sentHeaders = [];

  const evaluated = secrets.evaluateEgressHeaders(HOST, { Accept: 'application/json' });
  assert.equal(evaluated.decision.decision, 'granted');
  assert.equal(evaluated.decision.scope, `secrets.proxyHeaders ${HOST}`);
  assert.equal(evaluated.denial, null);
  assert.ok(evaluated.plan !== null);
  journal.append(evaluated.decision);
  assertDeepFrozen(evaluated);
  assertDeepFrozen(evaluated.plan);

  assert.deepEqual(evaluated.plan.guestHeaders, { Accept: 'application/json' });
  assert.deepEqual(evaluated.plan.secretHeaders, [
    {
      header: 'Authorization',
      secretRef: 'EXAMPLE_TOKEN',
      placeholder: '$SECRET:EXAMPLE_TOKEN',
    },
    {
      header: 'X-API-Key',
      secretRef: 'OTHER_KEY',
      placeholder: '$SECRET:OTHER_KEY',
    },
  ]);
  assert.deepEqual(evaluated.plan.guestVisibleHeaders, {
    Accept: 'application/json',
    Authorization: '$SECRET:EXAMPLE_TOKEN',
    'X-API-Key': '$SECRET:OTHER_KEY',
  });
  assert.equal(JSON.stringify(evaluated).includes(CANARY), false);

  // Test-only fake egress: the only code allowed to resolve secret material.
  const resolver = (/** @type {string} */ secretRef) => {
    resolverCalls += 1;
    return `${CANARY}:${secretRef}`;
  };
  const sender = (/** @type {Record<string, string>} */ headers) => {
    sends += 1;
    sentHeaders.push(headers);
    return headers;
  };
  const execute = (/** @type {NonNullable<typeof evaluated.plan>} */ plan) => {
    const headers = { ...plan.guestHeaders };
    for (const entry of plan.secretHeaders) {
      headers[entry.header] = resolver(entry.secretRef);
    }
    return sender(headers);
  };

  execute(evaluated.plan);
  assert.equal(resolverCalls, 2);
  assert.equal(sends, 1);
  assert.equal(sentHeaders[0].Authorization, `${CANARY}:EXAMPLE_TOKEN`);
  assert.equal(sentHeaders[0]['X-API-Key'], `${CANARY}:OTHER_KEY`);
  assert.equal(JSON.stringify(evaluated.plan).includes(CANARY), false);
  assert.equal(JSON.stringify(journal.snapshot()).includes(CANARY), false);

  // Two separate egress calls resolve twice: nothing is cached in the pure plan.
  execute(evaluated.plan);
  assert.equal(resolverCalls, 4);
  assert.equal(sends, 2);
});

test('guest-supplied protected headers and placeholder payloads deny without resolving or sending', () => {
  const secrets = proxy();
  const journal = createDecisionJournal();
  let resolverCalls = 0;
  let sends = 0;

  for (const headers of [
    { authorization: 'guest-value' },
    { Authorization: 'guest-value' },
    { 'X-API-Key': 'guest-value' },
    { 'X-Trace': '$SECRET:EXAMPLE_TOKEN' },
    { 'X-Trace': '$SECRET:not_a_reference' },
  ]) {
    const denied = secrets.evaluateEgressHeaders(HOST, headers);
    assert.equal(denied.decision.decision, 'denied');
    assert.equal(denied.plan, null);
    assert.ok(denied.denial !== null);
    assert.equal(denied.denial.code, 'E_CAP_DENIED');
    assert.equal(JSON.stringify(denied).includes(CANARY), false);
    journal.append(denied.decision);
    assert.equal(resolverCalls, 0);
    assert.equal(sends, 0);
  }

  const wire = captureThrow(() =>
    secrets.assertEgressHeaders(HOST, { Authorization: 'guest-value' }),
  );
  assertDenialShape(wire);
  assert.equal(resolverCalls, 0);
  assert.equal(sends, 0);

  // A guest-facing read of a placeholder or bare reference is always denied.
  for (const readValue of ['$SECRET:EXAMPLE_TOKEN', 'EXAMPLE_TOKEN']) {
    const read = secrets.evaluateSecretReferenceRead(readValue);
    assert.equal(read.decision.decision, 'denied');
    assert.equal(read.plan, null);
    assert.equal(read.decision.scope, 'secrets.proxyHeaders $SECRET:EXAMPLE_TOKEN');
    journal.append(read.decision);
  }
  for (const malformed of ['', 'not-a-secret', '$SECRET:', 42, null]) {
    assertSchemaErrorShape(
      captureThrow(() => secrets.evaluateSecretReferenceRead(malformed)),
      'sdk',
    );
  }

  const ids = journal.snapshot().map((record) => record.decisionId);
  assert.equal(new Set(ids).size, ids.length);
});

test('only the exact approved host receives secret injection entries', () => {
  const secrets = proxy();
  for (const host of ['other.example.com', 'api.example.com.evil.com', 'example.com']) {
    const evaluated = secrets.evaluateEgressHeaders(host, { Authorization: 'guest-owned' });
    assert.equal(evaluated.decision.decision, 'granted');
    assert.ok(evaluated.plan !== null);
    assert.deepEqual(evaluated.plan.secretHeaders, []);
    assert.deepEqual(evaluated.plan.guestVisibleHeaders, { Authorization: 'guest-owned' });
  }

  const empty = proxy([]);
  const noRules = empty.evaluateEgressHeaders(HOST, { Accept: 'text/plain' });
  assert.equal(noRules.decision.decision, 'granted');
  assert.ok(noRules.plan !== null);
  assert.deepEqual(noRules.plan.secretHeaders, []);
});

test('guest header payloads stay structured SDK failures and are never mutated', () => {
  const secrets = proxy();
  const frozenInput = Object.freeze({ Accept: 'application/json' });
  assert.equal(secrets.evaluateEgressHeaders(HOST, frozenInput).decision.decision, 'granted');

  for (const headers of [
    [],
    null,
    { 'Bad Header': 'value' },
    { 'X-Foo': '' },
    { 'X-Foo': 'line\nbreak' },
    { 'X-Foo': 42 },
    { 'X-Foo': () => 'value' },
  ]) {
    assertSchemaErrorShape(
      captureThrow(() => secrets.evaluateEgressHeaders(HOST, headers)),
      'sdk',
    );
  }

  const input = { Accept: 'application/json' };
  const before = JSON.stringify(input);
  const evaluated = secrets.evaluateEgressHeaders(HOST, input);
  assert.equal(JSON.stringify(input), before);
  assert.equal(Object.isFrozen(input), false);
  assert.notEqual(evaluated.plan?.guestHeaders, input, 'the plan owns its header copy');
});

test('proxy configuration fails closed on malformed or ambiguous manifest rules', () => {
  for (const proxyHeaders of [
    [{ host: '127.0.0.1', header: 'Authorization', secretRef: 'EXAMPLE_TOKEN' }],
    [{ host: 'API.example.com', header: 'Authorization', secretRef: 'EXAMPLE_TOKEN' }],
    [{ host: 'api.example.com:443', header: 'Authorization', secretRef: 'EXAMPLE_TOKEN' }],
    [{ host: 'api.example.com', header: 'Bad Header', secretRef: 'EXAMPLE_TOKEN' }],
    [{ host: 'api.example.com', header: 'Authorization', secretRef: 'lowercase' }],
    [{ host: 'api.example.com', header: 'Authorization', secretRef: 'EXAMPLE_TOKEN', value: 'x' }],
    [
      { host: 'api.example.com', header: 'Authorization', secretRef: 'EXAMPLE_TOKEN' },
      { host: 'api.example.com', header: 'authorization', secretRef: 'OTHER_KEY' },
    ],
  ]) {
    assertSchemaErrorShape(
      captureThrow(() => proxy(proxyHeaders)),
      'policy',
    );
  }

  assertSchemaErrorShape(
    captureThrow(() =>
      createPhantomSecretProxy({
        pluginId: PLUGIN_ID,
        instanceEpoch: INSTANCE_EPOCH,
        proxyHeaders: DEFAULT_RULES,
        resolveSecret: () => CANARY,
      }),
    ),
    'policy',
  );
  assertSchemaErrorShape(
    captureThrow(() => proxy(/** @type {never} */ ('not-an-array'))),
    'policy',
  );
});

test('the shared secret-reference grammar is closed and carries no material', () => {
  assert.equal(secretPlaceholder('EXAMPLE_TOKEN'), '$SECRET:EXAMPLE_TOKEN');
  assert.equal(parseSecretPlaceholder('$SECRET:EXAMPLE_TOKEN'), 'EXAMPLE_TOKEN');
  assert.equal(parseSecretPlaceholder('EXAMPLE_TOKEN'), null);
  assert.equal(parseSecretPlaceholder('$SECRET:lowercase'), null);
  assert.equal(parseSecretPlaceholder('$SECRET:'), null);
  assert.equal(parseSecretPlaceholder(null), null);
  assert.equal(isSecretPlaceholder('$SECRET:EXAMPLE_TOKEN'), true);
  assert.equal(isSecretPlaceholder('$SECRET:bad-ref'), false);
  assert.equal(SECRET_REF_PATTERN.test('A_0'), true);
  assert.equal(SECRET_REF_PATTERN.test('_A'), false);
  assert.equal(SECRET_HEADER_NAME_PATTERN.test('Authorization'), true);
  assert.equal(SECRET_HEADER_NAME_PATTERN.test('Bad Header'), false);
  assert.throws(() => secretPlaceholder('bad-ref'), TypeError);
});
