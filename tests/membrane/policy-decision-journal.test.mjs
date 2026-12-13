/**
 * Decision-journal coverage (`docs/bootstrap-verification-contract.md`
 * MI-POL-010, `docs/host-policy-spec.md` §2).
 *
 * A malformed decision record, a bad `decisionId`, an empty `scope`, and a
 * duplicate `decisionId` are all `SchemaError` `E_SCHEMA_INVALID` at stage
 * `policy` (`membrane: 'schema-fail'`) — never a wire denial. A rejected append
 * leaves the journal unchanged. Schema-layer evidence only: no capability
 * enforcement, confinement, isolation, or host support is claimed.
 */

import assert from 'node:assert/strict';
import test from 'node:test';

import { createDecisionJournal } from '../../src/membrane/policy/decision-journal.mjs';
import { evaluateCapabilityRequest } from '../../src/membrane/policy/group-evaluation.mjs';
import { SchemaError } from '../../src/membrane/schema-error.mjs';

const PLUGIN_ID = 'working-activity';
const IDENTITY = { pluginId: PLUGIN_ID, instanceEpoch: 1 };
const MANIFEST = { net: { egress: ['api.example.com:443'] } };
const REQUEST = {
  capability: 'net',
  target: 'api.example.com:443',
  pluginId: PLUGIN_ID,
  instanceEpoch: 1,
};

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

test('MI-POL-010: the decision journal rejects malformed and duplicate records without mutating its state', () => {
  const journal = createDecisionJournal();
  const granted = evaluateCapabilityRequest(REQUEST, MANIFEST, IDENTITY);
  const denied = evaluateCapabilityRequest(
    { ...REQUEST, target: 'evil.example.com:443' },
    MANIFEST,
    IDENTITY,
  );
  assert.equal(granted.decision, 'granted');
  assert.equal(denied.decision, 'denied');

  const appended = journal.append(granted);
  assert.equal(appended.decisionId, granted.decisionId);
  assert.equal(journal.has(granted.decisionId), true);
  assert.equal(journal.has(denied.decisionId), false);

  // Every rejection is a policy-stage schema failure, not a denial.
  const invalidDecisionId = captureThrow(() =>
    journal.append({ ...granted, decisionId: 'dec-xyz' }),
  );
  assertPolicySchemaError(invalidDecisionId);

  const emptyScope = captureThrow(() => journal.append({ ...denied, scope: '' }));
  assertPolicySchemaError(emptyScope);

  const extraField = captureThrow(() => journal.append({ ...granted, extra: 'field' }));
  assertPolicySchemaError(extraField);

  const missingScope = captureThrow(() =>
    journal.append({ decision: 'denied', decisionId: denied.decisionId }),
  );
  assertPolicySchemaError(missingScope);

  const nonJsonValue = captureThrow(() => journal.append({ ...denied, scope: () => 'scope' }));
  assertPolicySchemaError(nonJsonValue);

  // A duplicate decisionId is rejected across the whole recorded namespace.
  const duplicate = captureThrow(() => journal.append(granted));
  assertPolicySchemaError(duplicate);
  assert.equal(journal.has(granted.decisionId), true);

  const nonStringId = captureThrow(() => journal.has(42));
  assertPolicySchemaError(nonStringId);

  // None of the rejected appends changed the journal.
  assert.deepEqual(
    journal.snapshot().map((record) => record.decisionId),
    [granted.decisionId],
  );

  // Valid distinct decisions append in order, and the snapshot is frozen.
  journal.append(denied);
  const snapshot = journal.snapshot();
  assert.deepEqual(
    snapshot.map((record) => record.decisionId),
    [granted.decisionId, denied.decisionId],
  );
  assert.deepEqual(
    snapshot.map((record) => record.decision),
    ['granted', 'denied'],
  );
  assert.equal(Object.isFrozen(snapshot), true);
  assert.equal(Object.isFrozen(snapshot[0]), true);

  // The journal never freezes or mutates the caller's record.
  const plain = {
    decision: 'denied',
    decisionId: 'dec-0123456789abcdef',
    scope: 'net.egress example.com:443',
  };
  const plainBefore = JSON.stringify(plain);
  journal.append(plain);
  assert.equal(Object.isFrozen(plain), false);
  assert.equal(JSON.stringify(plain), plainBefore);
});
