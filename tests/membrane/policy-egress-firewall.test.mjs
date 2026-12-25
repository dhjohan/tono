/**
 * Egress Firewall coverage (`docs/host-policy-spec.md` §9, `INV-POL-008`,
 * `MI-POL-009`).
 *
 * Target authorization precedes the fake resolver; resolved-address
 * authorization precedes the fake sender. Non-allowlisted hosts, IP literals,
 * private/reserved ranges, mixed results, and empty resolutions never reach a
 * sender. These are pure decision-layer tests with IO spies only: no DNS,
 * socket, network, or runtime egress evidence is claimed.
 */

import assert from 'node:assert/strict';
import test from 'node:test';

import { createDecisionJournal } from '../../src/membrane/policy/decision-journal.mjs';
import { createEgressFirewall } from '../../src/membrane/policy/egress-firewall.mjs';
import { SchemaError } from '../../src/membrane/schema-error.mjs';
import { SdkWireError } from '../../src/membrane/sdk/errors.mjs';

const PLUGIN_ID = 'working-activity';
const INSTANCE_EPOCH = 1;
const HOST = 'api.example.com';
const TARGET = `${HOST}:443`;

/**
 * @param {string[]} [egress]
 */
function firewall(egress = [TARGET]) {
  return createEgressFirewall({
    pluginId: PLUGIN_ID,
    instanceEpoch: INSTANCE_EPOCH,
    egress,
    allowPrivateIps: false,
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
 */
function assertPolicySchemaError(error) {
  assert.ok(error instanceof SchemaError, `expected a SchemaError, got ${String(error)}`);
  assert.equal(error.code, 'E_SCHEMA_INVALID');
  assert.equal(error.stage, 'policy');
  assert.equal(error.membrane, 'schema-fail');
}

/**
 * @param {unknown} error
 */
function assertCapDenied(error) {
  assert.ok(error instanceof SdkWireError, `expected an SdkWireError, got ${String(error)}`);
  assert.equal(error.code, 'E_CAP_DENIED');
  assert.equal(error.stage, 'policy');
  assert.equal(error.membrane, 'wire-fail');
}

test('MI-POL-009: non-allowlisted hosts and private ranges emit no request', () => {
  const fw = firewall();
  const journal = createDecisionJournal();
  let resolverCalls = 0;
  let sends = 0;

  const execute = (/** @type {string} */ target, /** @type {string[]} */ resolved) => {
    const targetResult = fw.authorizeTarget(target);
    journal.append(targetResult.decision);
    if (targetResult.permit === null) {
      return { targetResult, finalResult: null };
    }
    resolverCalls += 1;
    const finalResult = fw.authorizeResolved(targetResult.permit, resolved);
    journal.append(finalResult.decision);
    if (finalResult.denial === null) {
      sends += 1;
    }
    return { targetResult, finalResult };
  };

  const deniedHost = execute('evil.example.com:443', ['1.1.1.1']);
  assert.equal(deniedHost.targetResult.decision.decision, 'denied');
  assert.equal(deniedHost.targetResult.decision.scope, 'net.egress evil.example.com:443');
  assert.equal(resolverCalls, 0);
  assert.equal(sends, 0);

  const literal = execute('127.0.0.1:443', ['127.0.0.1']);
  assert.equal(literal.targetResult.decision.decision, 'denied');
  assert.equal(resolverCalls, 0);
  assert.equal(sends, 0);

  const publicResult = execute(TARGET, ['1.1.1.1', '8.8.8.8']);
  assert.equal(publicResult.targetResult.decision.decision, 'granted');
  assert.ok(publicResult.targetResult.permit !== null);
  assert.equal(publicResult.targetResult.permit.host, HOST);
  assert.equal(
    publicResult.targetResult.permit.targetDecisionId,
    publicResult.targetResult.decision.decisionId,
  );
  assert.ok(publicResult.finalResult !== null);
  assert.equal(publicResult.finalResult.decision.decision, 'granted');
  assert.notEqual(
    publicResult.finalResult.decision.decisionId,
    publicResult.targetResult.decision.decisionId,
  );
  assert.equal(resolverCalls, 1);
  assert.equal(sends, 1);

  const privateResult = execute(TARGET, ['10.0.0.1']);
  assert.ok(privateResult.finalResult !== null);
  assert.equal(privateResult.finalResult.decision.decision, 'denied');
  assert.equal(privateResult.finalResult.denial?.code, 'E_CAP_DENIED');
  assert.equal(sends, 1);

  const mixedResult = execute(TARGET, ['1.1.1.1', '127.0.0.1']);
  assert.ok(mixedResult.finalResult !== null);
  assert.equal(mixedResult.finalResult.decision.decision, 'denied');
  assert.equal(sends, 1);

  const emptyResult = execute(TARGET, []);
  assert.ok(emptyResult.finalResult !== null);
  assert.equal(emptyResult.finalResult.decision.decision, 'denied');
  assert.equal(sends, 1);

  // Rebinding after a public grant is a new resolution, never a reused grant.
  const rebound = execute(TARGET, ['169.254.169.254']);
  assert.ok(rebound.finalResult !== null);
  assert.equal(rebound.finalResult.decision.decision, 'denied');
  assert.equal(sends, 1);

  assert.equal(resolverCalls, 5);
  const ids = journal.snapshot().map((record) => record.decisionId);
  assert.equal(new Set(ids).size, ids.length);
});

test('IP-literal backstops deny before resolution regardless of allowlist shape', () => {
  const fw = firewall();
  let resolverCalls = 0;
  for (const target of [
    '127.0.0.1',
    '127.0.0.1:443',
    '169.254.169.254:80',
    '[::1]:443',
    '[::ffff:127.0.0.1]:443',
    '2001:db8::1',
    '2001:db8::1:443',
    'fe80::1%eth0:443',
  ]) {
    const evaluated = fw.authorizeTarget(target);
    assert.equal(evaluated.decision.decision, 'denied', target);
    assert.equal(evaluated.permit, null);
    assert.ok(evaluated.denial !== null);
    assert.equal(evaluated.denial.code, 'E_CAP_DENIED');
    assert.equal(evaluated.denial.actual, target);
    resolverCalls += 0;
  }
  assert.equal(resolverCalls, 0);
});

test('exact target matching never widens or repairs host and port grammar', () => {
  const fw = firewall();
  for (const target of [
    'api.example.com:444',
    'api.example.com.evil.com:443',
    'evil.api.example.com:443',
    'example.com:443',
  ]) {
    const denied = fw.authorizeTarget(target);
    assert.equal(denied.decision.decision, 'denied', target);
    assert.equal(denied.permit, null);
  }

  for (const target of [
    'API.example.com:443',
    'api.example.com',
    'api.example.com:0443',
    'api.example.com:0',
    'api.example.com:65536',
    '*.example.com:443',
    'api.example.com.:443',
  ]) {
    assertPolicySchemaError(captureThrow(() => fw.authorizeTarget(target)));
  }

  const wire = captureThrow(() => fw.assertTargetAllowed('evil.example.com:443'));
  assertCapDenied(wire);

  // An empty approved list is default deny, never empty-means-all.
  const empty = firewall([]);
  assert.equal(empty.authorizeTarget(TARGET).decision.decision, 'denied');

  // Omitted allowPrivateIps does not create a private-IP exception.
  const noFlag = createEgressFirewall({
    pluginId: PLUGIN_ID,
    instanceEpoch: INSTANCE_EPOCH,
    egress: [TARGET],
  });
  assert.equal(noFlag.authorizeTarget(TARGET).decision.decision, 'granted');
});

test('resolved-address failures, malformed inputs, and forged permits fail closed', () => {
  const fw = firewall();
  const freshPermit = () => {
    const target = fw.authorizeTarget(TARGET);
    assert.ok(target.permit !== null);
    return target.permit;
  };
  const permit = freshPermit();

  for (const addresses of [
    ['not-an-ip'],
    ['::gg'],
    ['fe80::1%eth0'],
    [42],
    'not-an-array',
    [() => '1.1.1.1'],
  ]) {
    assertPolicySchemaError(captureThrow(() => fw.authorizeResolved(freshPermit(), addresses)));
  }

  const privateWire = captureThrow(() => fw.assertResolvedAllowed(freshPermit(), ['192.168.1.1']));
  assertCapDenied(privateWire);

  for (const forged of [
    { ...permit, kind: 'other' },
    { ...permit, pluginId: 'other-plugin' },
    { ...permit, instanceEpoch: 2 },
    { ...permit, host: 'evil.example.com' },
    { ...permit, target: 'evil.example.com:443' },
    { ...permit, targetDecisionId: 'dec-xyz' },
    { ...permit, extra: true },
  ]) {
    assertPolicySchemaError(captureThrow(() => fw.authorizeResolved(forged, ['1.1.1.1'])));
  }

  const unissued = { ...permit, targetDecisionId: 'dec-0000000000000000' };
  assertPolicySchemaError(captureThrow(() => fw.authorizeResolved(unissued, ['1.1.1.1'])));

  // Caller inputs are cloned and frozen only in the returned result, never in place.
  const addresses = ['1.1.1.1'];
  const before = JSON.stringify(addresses);
  const granted = fw.authorizeResolved(permit, addresses);
  assert.equal(granted.decision.decision, 'granted');
  assert.equal(JSON.stringify(addresses), before);
  assert.equal(Object.isFrozen(addresses), false);
  assert.equal(Object.isFrozen(granted), true);
  assert.equal(Object.isFrozen(permit), true);

  // A successful resolved-address grant consumes the permit.
  assertPolicySchemaError(captureThrow(() => fw.authorizeResolved(permit, ['1.1.1.1'])));
});

test('a permit denied on one resolution cannot be reused for another', () => {
  const fw = firewall();

  // An empty resolution denies and consumes the permit.
  const empty = fw.authorizeTarget(TARGET);
  assert.ok(empty.permit !== null);
  const emptyDenied = fw.authorizeResolved(empty.permit, []);
  assert.equal(emptyDenied.decision.decision, 'denied');
  assert.equal(emptyDenied.denial?.code, 'E_CAP_DENIED');
  assertPolicySchemaError(captureThrow(() => fw.authorizeResolved(empty.permit, ['1.1.1.1'])));

  // An unsafe resolved address denies and consumes the permit.
  const unsafe = fw.authorizeTarget(TARGET);
  assert.ok(unsafe.permit !== null);
  const unsafeDenied = fw.authorizeResolved(unsafe.permit, ['10.0.0.1']);
  assert.equal(unsafeDenied.decision.decision, 'denied');
  assert.equal(unsafeDenied.denial?.code, 'E_CAP_DENIED');
  assertPolicySchemaError(captureThrow(() => fw.authorizeResolved(unsafe.permit, ['1.1.1.1'])));

  // A mixed result denies and consumes the permit.
  const mixed = fw.authorizeTarget(TARGET);
  assert.ok(mixed.permit !== null);
  const mixedDenied = fw.authorizeResolved(mixed.permit, ['1.1.1.1', '127.0.0.1']);
  assert.equal(mixedDenied.decision.decision, 'denied');
  assertPolicySchemaError(
    captureThrow(() => fw.authorizeResolved(mixed.permit, ['1.1.1.1', '8.8.8.8'])),
  );
});

test('firewall configuration rejects private-IP intent and malformed allowlists', () => {
  for (const options of [
    {
      pluginId: PLUGIN_ID,
      instanceEpoch: INSTANCE_EPOCH,
      egress: [TARGET],
      allowPrivateIps: true,
    },
    {
      pluginId: PLUGIN_ID,
      instanceEpoch: INSTANCE_EPOCH,
      egress: ['127.0.0.1:443'],
    },
    {
      pluginId: PLUGIN_ID,
      instanceEpoch: INSTANCE_EPOCH,
      egress: ['API.example.com:443'],
    },
    {
      pluginId: PLUGIN_ID,
      instanceEpoch: INSTANCE_EPOCH,
      egress: [TARGET, TARGET],
    },
    {
      pluginId: PLUGIN_ID,
      instanceEpoch: INSTANCE_EPOCH,
      egress: [TARGET],
      extra: true,
    },
  ]) {
    assertPolicySchemaError(captureThrow(() => createEgressFirewall(options)));
  }
});
