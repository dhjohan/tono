/**
 * Circuit-breaker coverage (`docs/host-policy-spec.md` §6, `INV-POL-005`,
 * `MI-POL-006`).
 *
 * The breaker is a per-instance pure state machine: host-supplied failures and
 * cooldown observations only, one outstanding half-open probe, and no timer or
 * IO. Request denials use the frozen `E_GUEST_QUARANTINED` code at stage
 * `policy`; malformed configuration, failure records, and transitions are
 * `SchemaError` `E_SCHEMA_INVALID` at the same stage. Schema-layer evidence
 * only: no runtime quarantine, guest confinement, or host support is claimed.
 */

import assert from 'node:assert/strict';
import test from 'node:test';

import { createCircuitBreaker } from '../../src/membrane/policy/circuit-breaker.mjs';
import { createDecisionJournal } from '../../src/membrane/policy/decision-journal.mjs';
import { SchemaError } from '../../src/membrane/schema-error.mjs';
import { SdkWireError } from '../../src/membrane/sdk/errors.mjs';

const PLUGIN_ID = 'working-activity';
const INSTANCE_EPOCH = 1;
const SCOPE = 'net.egress api.example.com:443';
const FAILURE = { code: 'E_RATE_LIMITED', stage: 'policy' };

/**
 * @param {number} [failureThreshold]
 * @param {string} [pluginId]
 * @param {number} [instanceEpoch]
 */
function breaker(failureThreshold = 3, pluginId = PLUGIN_ID, instanceEpoch = INSTANCE_EPOCH) {
  return createCircuitBreaker({ pluginId, instanceEpoch, failureThreshold });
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
function assertQuarantined(error) {
  assert.ok(error instanceof SdkWireError, `expected an SdkWireError, got ${String(error)}`);
  assert.equal(error.code, 'E_GUEST_QUARANTINED');
  assert.equal(error.stage, 'policy');
  assert.equal(error.membrane, 'wire-fail');
}

test('MI-POL-006: threshold trips fail-closed and exactly one half-open probe resets or reopens', () => {
  const circuit = breaker(3);
  const journal = createDecisionJournal();
  let downstreamEffects = 0;

  // Closed admission is only permission to continue policy evaluation.
  const admitted = circuit.evaluateRequest(SCOPE);
  assert.equal(admitted.decision.decision, 'granted');
  assert.equal(admitted.decision.scope, SCOPE);
  assert.equal(admitted.transition, null);
  journal.append(admitted.decision);
  downstreamEffects += 1;
  assert.equal(downstreamEffects, 1);

  // Threshold minus one leaves the breaker closed; counters do not decay.
  assert.equal(circuit.recordFailure(FAILURE).transition, null);
  assert.equal(circuit.snapshot().failureCount, 1);
  assert.equal(circuit.recordFailure(FAILURE).transition, null);
  assert.equal(circuit.snapshot().state, 'closed');
  assert.equal(circuit.snapshot().failureCount, 2);

  const tripped = circuit.recordFailure(FAILURE);
  assert.equal(tripped.snapshot.state, 'open');
  assert.equal(tripped.snapshot.failureCount, 3);
  assert.ok(tripped.transition !== null);
  assert.equal(tripped.transition.event, 'trip');
  assert.equal(tripped.transition.from, 'closed');
  assert.equal(tripped.transition.to, 'open');
  assert.equal(tripped.transition.code, 'E_GUEST_QUARANTINED');
  assert.equal(tripped.transition.stage, 'policy');
  assert.deepEqual(tripped.transition.trigger, FAILURE);

  // Open denial is durable, exact-scope, and has no downstream effect.
  const denied = circuit.evaluateRequest(SCOPE);
  assert.equal(denied.decision.decision, 'denied');
  assert.equal(denied.decision.scope, SCOPE);
  assert.ok(denied.denial !== null);
  assert.equal(denied.denial.code, 'E_GUEST_QUARANTINED');
  journal.append(denied.decision);
  const deniedId = denied.decision.decisionId;
  assertQuarantined(captureThrow(() => circuit.assertRequestAdmitted(SCOPE)));
  assert.equal(downstreamEffects, 1, 'an open request must never pass through');

  // The counter survives the trip and cooldown; no request causes a transition.
  assert.equal(circuit.snapshot().failureCount, 3);
  const cooldown = circuit.observeCooldownElapsed();
  assert.equal(cooldown.snapshot.state, 'half_open');
  assert.equal(cooldown.snapshot.failureCount, 3);
  assert.ok(cooldown.transition !== null);
  assert.equal(cooldown.transition.event, 'cooldown_elapsed');

  // The first half-open request is the only outstanding probe.
  const failedProbe = circuit.evaluateRequest(SCOPE);
  assert.equal(failedProbe.decision.decision, 'granted');
  assert.ok(failedProbe.transition !== null);
  assert.equal(failedProbe.transition.event, 'probe_admitted');
  assert.equal(failedProbe.transition.linkedDecisionId, failedProbe.decision.decisionId);
  journal.append(failedProbe.decision);

  const concurrent = circuit.evaluateRequest(SCOPE);
  assert.equal(concurrent.decision.decision, 'denied');
  assert.ok(concurrent.denial !== null);
  assert.equal(concurrent.denial.code, 'E_GUEST_QUARANTINED');
  assert.equal(concurrent.transition, null);
  journal.append(concurrent.decision);

  // A failed probe returns to open and links the admitted request decision.
  const reopened = circuit.recordFailure({ code: 'E_TRAP_DESTROYED', stage: 'policy' });
  assert.equal(reopened.snapshot.state, 'open');
  assert.equal(reopened.snapshot.failureCount, 4);
  assert.equal(reopened.snapshot.probeOutstanding, false);
  assert.ok(reopened.transition !== null);
  assert.equal(reopened.transition.event, 'probe_failed');
  assert.equal(reopened.transition.linkedDecisionId, failedProbe.decision.decisionId);

  // A successful probe resets and clears counters; earlier denials stay final.
  circuit.observeCooldownElapsed();
  const successfulProbe = circuit.evaluateRequest(SCOPE);
  journal.append(successfulProbe.decision);
  const reset = circuit.completeProbeSuccessfully();
  assert.equal(reset.snapshot.state, 'closed');
  assert.equal(reset.snapshot.failureCount, 0);
  assert.equal(reset.snapshot.probeOutstanding, false);
  assert.ok(reset.transition !== null);
  assert.equal(reset.transition.event, 'reset');
  assert.equal(reset.transition.linkedDecisionId, successfulProbe.decision.decisionId);

  const earlierDenial = journal.snapshot().find((record) => record.decisionId === deniedId);
  assert.ok(earlierDenial !== undefined);
  assert.equal(earlierDenial.decision, 'denied');
  assert.equal(earlierDenial.scope, SCOPE);

  const afterReset = circuit.evaluateRequest(SCOPE);
  assert.equal(afterReset.decision.decision, 'granted');
  assert.notEqual(afterReset.decision.decisionId, deniedId);
  journal.append(afterReset.decision);

  assert.deepEqual(
    circuit.getTransitions().map((transition) => transition.event),
    [
      'trip',
      'cooldown_elapsed',
      'probe_admitted',
      'probe_failed',
      'cooldown_elapsed',
      'probe_admitted',
      'reset',
    ],
  );
  for (const transition of circuit.getTransitions()) {
    assert.equal(transition.code, 'E_GUEST_QUARANTINED');
    assert.equal(transition.stage, 'policy');
    assert.equal(Object.isFrozen(transition), true);
  }
});

test('one instance breaker never gates another plugin or epoch', () => {
  const tripped = breaker(1);
  const otherPlugin = breaker(1, 'other-plugin', INSTANCE_EPOCH);
  const nextEpoch = breaker(1, PLUGIN_ID, 2);

  tripped.recordFailure(FAILURE);
  assert.equal(tripped.snapshot().state, 'open');
  assert.equal(otherPlugin.evaluateRequest(SCOPE).decision.decision, 'granted');
  assert.equal(nextEpoch.evaluateRequest(SCOPE).decision.decision, 'granted');
  assert.equal(tripped.evaluateRequest(SCOPE).decision.decision, 'denied');
});

test('breaker configuration and failure records fail closed at the policy stage', () => {
  for (const options of [
    { pluginId: PLUGIN_ID, instanceEpoch: INSTANCE_EPOCH, failureThreshold: 0 },
    { pluginId: PLUGIN_ID, instanceEpoch: 0, failureThreshold: 1 },
    { pluginId: 'Invalid_ID', instanceEpoch: INSTANCE_EPOCH, failureThreshold: 1 },
    { pluginId: PLUGIN_ID, instanceEpoch: INSTANCE_EPOCH, failureThreshold: 1, extra: true },
  ]) {
    assertPolicySchemaError(captureThrow(() => createCircuitBreaker(options)));
  }

  const circuit = breaker(1);
  for (const failure of [
    { code: 'E_MADE_UP', stage: 'policy' },
    { code: 'E_RATE_LIMITED', stage: 'wall-clock' },
    { code: 'E_RATE_LIMITED' },
    { code: 'E_RATE_LIMITED', stage: 'policy', extra: true },
    { code: 'E_RATE_LIMITED', stage: 'policy', payload: () => 'raw error' },
  ]) {
    assertPolicySchemaError(captureThrow(() => circuit.recordFailure(failure)));
  }
  assertPolicySchemaError(captureThrow(() => circuit.recordFailure(new Error('raw error'))));

  for (const scope of ['', 'line\nbreak', 'x'.repeat(513), 42]) {
    assertPolicySchemaError(captureThrow(() => circuit.evaluateRequest(scope)));
  }

  // Every frozen schema/RPC/wire failure family can be a host-supplied strike.
  const taxonomy = breaker(3);
  taxonomy.recordFailure({ code: 'E_AUDIT_BLOCKED', stage: 'static-audit' });
  taxonomy.recordFailure({ code: 'E_PROTOCOL_INVALID', stage: 'rpc' });
  taxonomy.recordFailure({ code: 'E_RATE_LIMITED', stage: 'sdk' });
  assert.equal(taxonomy.snapshot().state, 'open');
});

test('invalid transitions are structural failures and never silently succeed', () => {
  const circuit = breaker(1);
  assertPolicySchemaError(captureThrow(() => circuit.observeCooldownElapsed()));
  assertPolicySchemaError(captureThrow(() => circuit.completeProbeSuccessfully()));

  circuit.recordFailure(FAILURE);
  assertPolicySchemaError(captureThrow(() => circuit.recordFailure(FAILURE)));

  circuit.observeCooldownElapsed();
  assertPolicySchemaError(captureThrow(() => circuit.recordFailure(FAILURE)));
  assertPolicySchemaError(captureThrow(() => circuit.completeProbeSuccessfully()));
  assertPolicySchemaError(captureThrow(() => circuit.observeCooldownElapsed()));

  circuit.evaluateRequest(SCOPE);
  circuit.completeProbeSuccessfully();
  assertPolicySchemaError(captureThrow(() => circuit.completeProbeSuccessfully()));
});

test('breaker results are frozen, caller inputs stay untouched, and decisions are journalable', () => {
  const circuit = breaker(1);
  const journal = createDecisionJournal();
  const failure = { code: 'E_RATE_LIMITED', stage: 'policy' };
  const failureBefore = JSON.stringify(failure);

  const admitted = circuit.evaluateRequest(SCOPE);
  journal.append(admitted.decision);
  assert.equal(Object.isFrozen(admitted), true);
  assert.equal(Object.isFrozen(admitted.decision), true);
  assert.equal(Object.isFrozen(circuit.snapshot()), true);

  const tripped = circuit.recordFailure(failure);
  assert.equal(JSON.stringify(failure), failureBefore);
  assert.equal(Object.isFrozen(failure), false);
  assert.equal(Object.isFrozen(tripped), true);
  assert.ok(tripped.transition !== null);
  assert.equal(Object.isFrozen(tripped.transition.trigger), true);

  const denied = circuit.evaluateRequest(SCOPE);
  journal.append(denied.decision);
  assert.equal(Object.isFrozen(denied.denial), true);
  assert.equal(Object.isFrozen(circuit.getTransitions()), true);
  assert.equal(journal.snapshot().length, 2);
});
