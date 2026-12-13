/**
 * Evaluation-first denial records for the merged policy surfaces
 * (`docs/host-policy-spec.md` §2, §4, §5; `INV-POL-001`).
 *
 * Every policy outcome now pairs with one frozen decision record: granted
 * records for admitted work, denied records for durable denials. The frozen
 * wire codes and stages are unchanged, and every record is accepted by the
 * host-owned decision journal. Schema-layer evidence only: no capability
 * enforcement, confinement, isolation, or host support is claimed.
 */

import assert from 'node:assert/strict';
import test from 'node:test';

import { createDecisionJournal } from '../../src/membrane/policy/decision-journal.mjs';
import { createDisposerArena } from '../../src/membrane/policy/disposer-arena.mjs';
import {
  assertFsScopeApproved,
  evaluateFsScopeApproved,
} from '../../src/membrane/policy/group-evaluation.mjs';
import {
  assertRegistrationBatchAllowed,
  evaluateRegistrationAllowed,
  evaluateRegistrationBatchAllowed,
} from '../../src/membrane/policy/tool-namespace.mjs';
import { SchemaError } from '../../src/membrane/schema-error.mjs';
import { SdkWireError } from '../../src/membrane/sdk/errors.mjs';

const PLUGIN_ID = 'working-activity';
const INSTANCE_EPOCH = 1;
const APPROVAL = {
  pluginId: PLUGIN_ID,
  instanceEpoch: INSTANCE_EPOCH,
  allowedNames: ['allowed_tool'],
};

/**
 * @param {string} name
 * @returns {Record<string, unknown>}
 */
function registration(name) {
  return {
    name,
    description: `${name} tool`,
    parameters: { type: 'object' },
    pluginId: PLUGIN_ID,
    instanceEpoch: INSTANCE_EPOCH,
  };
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
 * @param {string} code
 */
function assertPolicyWireErrorShape(error, code) {
  assert.ok(error instanceof SdkWireError, `expected an SdkWireError, got ${String(error)}`);
  assert.equal(error.code, code);
  assert.equal(error.stage, 'policy');
  assert.equal(error.membrane, 'wire-fail');
}

test('tool registration evaluation pairs each outcome with a durable decision record', () => {
  const journal = createDecisionJournal();

  const granted = evaluateRegistrationAllowed(registration('allowed_tool'), [], APPROVAL);
  assert.equal(granted.decision.decision, 'granted');
  assert.equal(granted.decision.scope, 'tools.register allowed_tool');
  assert.equal(granted.denial, null);
  assert.ok(granted.registration !== null);
  assert.equal(granted.registration.name, 'allowed_tool');
  journal.append(granted.decision);

  const reservedApproval = { ...APPROVAL, allowedNames: ['admin'] };
  const reserved = evaluateRegistrationAllowed(registration('admin'), [], reservedApproval);
  assert.equal(reserved.decision.decision, 'denied');
  assert.equal(reserved.registration, null);
  assert.ok(reserved.denial !== null);
  assert.equal(reserved.denial.code, 'E_RESERVED_TOOL');
  journal.append(reserved.decision);

  // The assertion wrapper preserves the frozen wire code and stage.
  const wire = captureThrow(() =>
    assertRegistrationBatchAllowed([registration('admin')], [], reservedApproval),
  );
  assertPolicyWireErrorShape(wire, 'E_RESERVED_TOOL');

  // A denied batch exposes zero registrations; a granted one is frozen.
  const liveRegistry = [
    { name: 'allowed_tool', pluginId: PLUGIN_ID, instanceEpoch: INSTANCE_EPOCH },
  ];
  const batchDenied = evaluateRegistrationBatchAllowed(
    [registration('allowed_tool')],
    liveRegistry,
    APPROVAL,
  );
  assert.equal(batchDenied.registrations, null);
  assert.ok(batchDenied.denial !== null);
  assert.equal(batchDenied.denial.code, 'E_CAP_DENIED');
  journal.append(batchDenied.decision);

  const batchGranted = evaluateRegistrationBatchAllowed(
    [registration('allowed_tool')],
    [],
    APPROVAL,
  );
  assert.ok(batchGranted.registrations !== null);
  assert.equal(Object.isFrozen(batchGranted.registrations), true);
  journal.append(batchGranted.decision);

  assert.equal(journal.snapshot().length, 4);
});

test('fs scope evaluation keeps read and write grants split in its decision records', () => {
  const journal = createDecisionJournal();
  const manifest = { fs: { read: ['$WORKSPACE'], write: ['$STATE'] } };

  const granted = evaluateFsScopeApproved('$WORKSPACE', 'read', manifest);
  assert.equal(granted.decision.decision, 'granted');
  assert.equal(granted.decision.scope, 'fs $WORKSPACE');
  assert.equal(granted.scope, '$WORKSPACE');
  assert.equal(granted.denial, null);
  journal.append(granted.decision);

  // A write-only token is denied for read, never widened by the union.
  const denied = evaluateFsScopeApproved('$STATE', 'read', manifest);
  assert.equal(denied.decision.decision, 'denied');
  assert.equal(denied.decision.scope, 'fs $STATE');
  assert.equal(denied.scope, null);
  assert.ok(denied.denial !== null);
  assert.equal(denied.denial.code, 'E_CAP_DENIED');
  journal.append(denied.decision);

  const wire = captureThrow(() => assertFsScopeApproved('$STATE', 'read', manifest));
  assertPolicyWireErrorShape(wire, 'E_CAP_DENIED');

  // An unknown mode stays a policy-stage validation failure.
  const malformed = captureThrow(() => evaluateFsScopeApproved('$WORKSPACE', 'execute', manifest));
  assertSchemaErrorShape(malformed, 'policy');
});

test('destroyed-epoch admission has a durable decision record and an unchanged wire denial', () => {
  const journal = createDecisionJournal();
  const arena = createDisposerArena();

  const live = arena.evaluateEpochLive(PLUGIN_ID, INSTANCE_EPOCH);
  assert.equal(live.decision.decision, 'granted');
  assert.equal(live.decision.scope, `epoch ${PLUGIN_ID}#${INSTANCE_EPOCH}`);
  assert.equal(live.denial, null);
  journal.append(live.decision);

  arena.register({
    kind: 'tool',
    key: 'sweep_me',
    pluginId: PLUGIN_ID,
    instanceEpoch: INSTANCE_EPOCH,
  });
  arena.sweepEpoch(PLUGIN_ID, INSTANCE_EPOCH);

  const destroyed = arena.evaluateEpochLive(PLUGIN_ID, INSTANCE_EPOCH);
  assert.equal(destroyed.decision.decision, 'denied');
  assert.ok(destroyed.denial !== null);
  assert.equal(destroyed.denial.code, 'E_TRAP_DESTROYED');
  journal.append(destroyed.decision);

  const wire = captureThrow(() => arena.assertEpochLive(PLUGIN_ID, INSTANCE_EPOCH));
  assertPolicyWireErrorShape(wire, 'E_TRAP_DESTROYED');

  const decisionIds = journal.snapshot().map((record) => record.decisionId);
  assert.equal(new Set(decisionIds).size, decisionIds.length);
});
