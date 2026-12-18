/**
 * Cross-component host-policy composition tests.
 *
 * These are test-only host-controller compositions, not a production adapter.
 * Every decision is journaled before the associated fake effect. The cases
 * prove pure-layer ordering, zero-side-effect denials, epoch isolation, and
 * sanitized records. They do not prove runtime enforcement, real rendering,
 * DNS, sockets, secret storage, guest cleanup, or host support.
 */

import assert from 'node:assert/strict';
import test from 'node:test';

import { createCircuitBreaker } from '../../src/membrane/policy/circuit-breaker.mjs';
import { createDecisionJournal } from '../../src/membrane/policy/decision-journal.mjs';
import { createDisposerArena } from '../../src/membrane/policy/disposer-arena.mjs';
import { createEgressFirewall } from '../../src/membrane/policy/egress-firewall.mjs';
import {
  assertCapabilityRequestApproved,
  evaluateCapabilityRequest,
} from '../../src/membrane/policy/group-evaluation.mjs';
import { createPhantomSecretProxy } from '../../src/membrane/policy/phantom-secret-proxy.mjs';
import { evaluateRegistrationBatchAllowed } from '../../src/membrane/policy/tool-namespace.mjs';
import { createUiFrameGuard } from '../../src/membrane/policy/ui-frame-guard.mjs';
import { SchemaError } from '../../src/membrane/schema-error.mjs';
import { SdkWireError } from '../../src/membrane/sdk/errors.mjs';

const PLUGIN_ID = 'working-activity';
const OTHER_PLUGIN_ID = 'other-plugin';
const INSTANCE_EPOCH = 1;
const IDENTITY = { pluginId: PLUGIN_ID, instanceEpoch: INSTANCE_EPOCH };
const HOST = 'api.example.com';
const TARGET = `${HOST}:443`;
const CANARY = 'composition-secret-canary';
const RAW_FRAME = 'raw-frame-sentinel';
const HOST_PATH = 'C:\\host\\credentials.txt';
const ENV_VALUE = 'HOME=/host/private';

/**
 * @param {number} revision
 * @param {string} [text]
 * @returns {Record<string, unknown>}
 */
function frame(revision, text = 'build ok') {
  return {
    slot: 'statusline',
    revision,
    nodes: [{ kind: 'text', text, style: ['bold'] }],
  };
}

/**
 * Test-only decision-driven effect: granted work increments the spy once;
 * denied work never does.
 *
 * @param {{ decision: 'granted' | 'denied' }} record
 * @returns {number}
 */
function downstreamFor(record) {
  return record.decision === 'granted' ? 1 : 0;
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
 * @param {string} stage
 */
function assertWireErrorShape(error, code, stage) {
  assert.ok(error instanceof SdkWireError, `expected an SdkWireError, got ${String(error)}`);
  assert.equal(error.code, code);
  assert.equal(error.stage, stage);
  assert.equal(error.membrane, 'wire-fail');
}

test('capability denial is journaled before any downstream operation', () => {
  const journal = createDecisionJournal();
  const manifest = { net: { egress: [TARGET] } };
  const request = {
    capability: 'net',
    target: 'evil.example.com:443',
    pluginId: PLUGIN_ID,
    instanceEpoch: INSTANCE_EPOCH,
  };
  let downstreamEffects = 0;

  const denied = evaluateCapabilityRequest(request, manifest, IDENTITY);
  assert.equal(denied.decision, 'denied');
  assert.equal(denied.scope, 'net.egress evil.example.com:443');
  journal.append(denied);
  downstreamEffects += downstreamFor(denied);
  assert.equal(downstreamEffects, 0);

  const wire = captureThrow(() => assertCapabilityRequestApproved(request, manifest, IDENTITY));
  assertWireErrorShape(wire, 'E_CAP_DENIED', 'policy');

  const granted = evaluateCapabilityRequest({ ...request, target: TARGET }, manifest, IDENTITY);
  journal.append(granted);
  downstreamEffects += downstreamFor(granted);
  assert.equal(downstreamEffects, 1);
  assert.equal(journal.snapshot().length, 2);
});

test('tool registration evaluates, journals, then commits atomically', () => {
  const journal = createDecisionJournal();
  const arena = createDisposerArena();
  const approval = {
    pluginId: PLUGIN_ID,
    instanceEpoch: INSTANCE_EPOCH,
    allowedNames: ['alpha_tool', 'run_task'],
  };
  /** @type {{ name: string, pluginId: string, instanceEpoch: number }[]} */
  const registry = [];

  const granted = evaluateRegistrationBatchAllowed(
    [
      {
        name: 'run_task',
        description: 'run',
        parameters: { type: 'object' },
        pluginId: PLUGIN_ID,
        instanceEpoch: INSTANCE_EPOCH,
      },
      {
        name: 'alpha_tool',
        description: 'alpha',
        parameters: { type: 'object' },
        pluginId: PLUGIN_ID,
        instanceEpoch: INSTANCE_EPOCH,
      },
    ],
    registry,
    approval,
  );
  assert.equal(granted.decision.decision, 'granted');
  assert.ok(granted.registrations !== null);
  journal.append(granted.decision);
  for (const entry of granted.registrations) {
    registry.push({
      name: entry.name,
      pluginId: entry.pluginId,
      instanceEpoch: entry.instanceEpoch,
    });
    arena.register({
      kind: 'tool',
      key: entry.name,
      pluginId: entry.pluginId,
      instanceEpoch: entry.instanceEpoch,
    });
  }
  assert.deepEqual(
    registry.map((entry) => entry.name),
    ['alpha_tool', 'run_task'],
  );
  assert.equal(arena.snapshot().length, 2);

  const reserved = evaluateRegistrationBatchAllowed(
    [
      {
        name: 'admin',
        description: 'reserved',
        parameters: { type: 'object' },
        pluginId: PLUGIN_ID,
        instanceEpoch: INSTANCE_EPOCH,
      },
    ],
    registry,
    { ...approval, allowedNames: ['admin'] },
  );
  assert.equal(reserved.registrations, null);
  assert.equal(reserved.denial?.code, 'E_RESERVED_TOOL');
  journal.append(reserved.decision);
  assert.equal(registry.length, 2);
  assert.equal(arena.snapshot().length, 2);

  const duplicate = captureThrow(() =>
    evaluateRegistrationBatchAllowed(
      [
        {
          name: 'other_tool',
          description: 'one',
          parameters: { type: 'object' },
          pluginId: PLUGIN_ID,
          instanceEpoch: INSTANCE_EPOCH,
        },
        {
          name: 'other_tool',
          description: 'two',
          parameters: { type: 'object' },
          pluginId: PLUGIN_ID,
          instanceEpoch: INSTANCE_EPOCH,
        },
      ],
      registry,
      { ...approval, allowedNames: ['other_tool'] },
    ),
  );
  assertSchemaErrorShape(duplicate, 'sdk');
  assert.equal(registry.length, 2);

  const override = evaluateRegistrationBatchAllowed(
    [
      {
        name: 'run_task',
        description: 'override',
        parameters: { type: 'object' },
        pluginId: PLUGIN_ID,
        instanceEpoch: INSTANCE_EPOCH,
      },
    ],
    registry,
    approval,
  );
  assert.equal(override.registrations, null);
  assert.equal(override.denial?.code, 'E_CAP_DENIED');
  journal.append(override.decision);
  assert.equal(registry.length, 2);
  assert.equal(arena.snapshot().length, 2);
});

test('reload and crash teardown finish the outgoing epoch before new work', () => {
  const journal = createDecisionJournal();
  const arena = createDisposerArena();
  /** @type {string[]} */
  const events = [];
  arena.register({ kind: 'tool', key: 'zeta', pluginId: PLUGIN_ID, instanceEpoch: 1 });
  arena.register({ kind: 'hook', key: 'alpha', pluginId: PLUGIN_ID, instanceEpoch: 1 });
  arena.register({ kind: 'tool', key: 'sibling', pluginId: PLUGIN_ID, instanceEpoch: 2 });
  arena.register({ kind: 'tool', key: 'other', pluginId: OTHER_PLUGIN_ID, instanceEpoch: 1 });

  const sweep = arena.reloadInstance(PLUGIN_ID, 1, 3);
  events.push('sweep');
  assert.deepEqual(sweep.released, ['hook:alpha', 'tool:zeta']);
  assert.deepEqual(sweep.retained, []);

  const oldEpoch = arena.evaluateEpochLive(PLUGIN_ID, 1);
  assert.equal(oldEpoch.decision.decision, 'denied');
  journal.append(oldEpoch.decision);
  const oldWire = captureThrow(() => arena.assertEpochLive(PLUGIN_ID, 1));
  assertWireErrorShape(oldWire, 'E_TRAP_DESTROYED', 'policy');

  const newEpoch = arena.evaluateEpochLive(PLUGIN_ID, 3);
  assert.equal(newEpoch.decision.decision, 'granted');
  journal.append(newEpoch.decision);
  arena.register({ kind: 'tool', key: 'new', pluginId: PLUGIN_ID, instanceEpoch: 3 });
  events.push('new-registration');
  assert.deepEqual(events, ['sweep', 'new-registration']);
  assert.equal(arena.list(PLUGIN_ID, 2).length, 1);
  assert.equal(arena.list(OTHER_PLUGIN_ID, 1).length, 1);
  assert.equal(arena.list(PLUGIN_ID, 3).length, 1);

  // Crash disposal records an individual failure without retaining the epoch.
  const crash = createDisposerArena();
  crash.register({ kind: 'kv', key: 'state', pluginId: PLUGIN_ID, instanceEpoch: 1 });
  const crashSweep = crash.sweepEpoch(PLUGIN_ID, 1, [{ kind: 'kv', key: 'state', ok: false }]);
  assert.deepEqual(crashSweep.retained, []);
  assert.deepEqual(crashSweep.failures, [{ kind: 'kv', key: 'state', ok: false }]);
  assert.equal(crash.evaluateEpochLive(PLUGIN_ID, 1).decision.decision, 'denied');
});

test('UI drops become breaker strikes and quarantine only the offending instance', () => {
  const journal = createDecisionJournal();
  const uiGuard = createUiFrameGuard({
    pluginId: PLUGIN_ID,
    instanceEpoch: INSTANCE_EPOCH,
    slots: ['statusline'],
    maxFrameBytes: 16384,
    maxHz: 1,
  });
  const breaker = createCircuitBreaker({
    pluginId: PLUGIN_ID,
    instanceEpoch: INSTANCE_EPOCH,
    failureThreshold: 1,
  });
  const sibling = createCircuitBreaker({
    pluginId: OTHER_PLUGIN_ID,
    instanceEpoch: INSTANCE_EPOCH,
    failureThreshold: 1,
  });
  let renders = 0;

  const committed = uiGuard.evaluateCommit(frame(1), { nowMs: 0 });
  assert.equal(committed.decision.decision, 'committed');
  journal.appendUi(committed.decision);
  committed.apply();
  renders += 1;

  const dropped = uiGuard.evaluateCommit(frame(2, RAW_FRAME), { nowMs: 1 });
  assert.equal(dropped.decision.decision, 'dropped');
  assert.equal(dropped.frame, null);
  assert.ok(dropped.trace !== null);
  assert.equal(dropped.trace.code, 'E_RATE_LIMITED');
  assert.equal(dropped.trace.stage, 'ui');
  assert.equal(dropped.trace.reasonClass, 'maxHz');
  assert.equal(JSON.stringify(dropped.trace).includes(RAW_FRAME), false);
  journal.appendUi(dropped.decision);
  dropped.apply();
  assert.equal(renders, 1);

  const tripped = breaker.recordFailure({
    code: dropped.trace.code,
    stage: dropped.trace.stage,
  });
  assert.equal(tripped.snapshot.state, 'open');
  assert.ok(tripped.transition !== null);
  assert.equal(tripped.transition.code, 'E_GUEST_QUARANTINED');
  assert.equal(tripped.transition.stage, 'policy');

  const quarantined = breaker.evaluateRequest('ui.slots statusline');
  assert.equal(quarantined.decision.decision, 'denied');
  assert.equal(quarantined.denial?.code, 'E_GUEST_QUARANTINED');
  journal.append(quarantined.decision);
  assert.equal(renders, 1);
  assert.equal(sibling.evaluateRequest('ui.slots statusline').decision.decision, 'granted');
  assert.equal(uiGuard.snapshot().slots[0].dropCounts.maxHz, 1);
});

test('egress and secret composition journals every grant before the next effect', () => {
  const journal = createDecisionJournal();
  const firewall = createEgressFirewall({
    pluginId: PLUGIN_ID,
    instanceEpoch: INSTANCE_EPOCH,
    egress: [TARGET],
  });
  const secrets = createPhantomSecretProxy({
    pluginId: PLUGIN_ID,
    instanceEpoch: INSTANCE_EPOCH,
    proxyHeaders: [{ host: HOST, header: 'Authorization', secretRef: 'EXAMPLE_TOKEN' }],
  });

  /**
   * @param {string} target
   * @param {string[]} addresses
   */
  function execute(target, addresses) {
    /** @type {string[]} */
    const events = [];
    let secretResolutions = 0;
    let sends = 0;
    const targetResult = firewall.authorizeTarget(target);
    journal.append(targetResult.decision);
    events.push('journal-target');
    if (targetResult.permit === null) {
      return { events, secretResolutions, sends };
    }

    events.push('dns');
    const addressResult = firewall.authorizeResolved(targetResult.permit, addresses);
    journal.append(addressResult.decision);
    events.push('journal-address');
    if (addressResult.denial !== null) {
      return { events, secretResolutions, sends };
    }

    const secretResult = secrets.evaluateEgressHeaders(HOST, { Accept: 'application/json' });
    journal.append(secretResult.decision);
    events.push('journal-secret-plan');
    assert.ok(secretResult.plan !== null);
    for (const entry of secretResult.plan.secretHeaders) {
      secretResolutions += 1;
      events.push('secret');
      assert.equal(entry.secretRef, 'EXAMPLE_TOKEN');
      assert.equal(JSON.stringify(entry).includes(CANARY), false);
    }
    sends += 1;
    events.push('send');
    return { events, secretResolutions, sends };
  }

  const allowed = execute(TARGET, ['1.1.1.1']);
  assert.deepEqual(allowed.events, [
    'journal-target',
    'dns',
    'journal-address',
    'journal-secret-plan',
    'secret',
    'send',
  ]);
  assert.equal(allowed.secretResolutions, 1);
  assert.equal(allowed.sends, 1);

  const deniedTarget = execute('evil.example.com:443', ['1.1.1.1']);
  assert.deepEqual(deniedTarget.events, ['journal-target']);
  assert.equal(deniedTarget.secretResolutions, 0);
  assert.equal(deniedTarget.sends, 0);

  const deniedAddress = execute(TARGET, ['127.0.0.1']);
  assert.deepEqual(deniedAddress.events, ['journal-target', 'dns', 'journal-address']);
  assert.equal(deniedAddress.secretResolutions, 0);
  assert.equal(deniedAddress.sends, 0);

  const ids = journal.snapshot().map((record) => record.decisionId);
  assert.equal(new Set(ids).size, ids.length);
  assert.equal(JSON.stringify(journal.snapshot()).includes(CANARY), false);
});

test('decision and trace records reject duplicate IDs and contain no sensitive payload material', () => {
  const journal = createDecisionJournal();
  const uiGuard = createUiFrameGuard({
    pluginId: PLUGIN_ID,
    instanceEpoch: INSTANCE_EPOCH,
    slots: ['statusline'],
    maxFrameBytes: 16384,
    maxHz: 4,
  });
  const sensitiveFrame = frame(1, `${RAW_FRAME} ${CANARY} ${HOST_PATH} ${ENV_VALUE}`);
  const firstCommit = uiGuard.evaluateCommit(sensitiveFrame, { nowMs: 0 });
  firstCommit.apply();
  const dropped = uiGuard.evaluateCommit(sensitiveFrame, { nowMs: 1 });
  assert.equal(dropped.decision.decision, 'dropped');
  journal.appendUi(dropped.decision);
  assert.ok(dropped.trace !== null);
  assert.equal(dropped.trace.code, 'E_RATE_LIMITED');
  assert.equal(dropped.trace.stage, 'ui');

  const duplicateUi = captureThrow(() => journal.appendUi(dropped.decision));
  assertSchemaErrorShape(duplicateUi, 'policy');

  const secrets = createPhantomSecretProxy({
    pluginId: PLUGIN_ID,
    instanceEpoch: INSTANCE_EPOCH,
    proxyHeaders: [{ host: HOST, header: 'Authorization', secretRef: 'EXAMPLE_TOKEN' }],
  });
  const secretRead = secrets.evaluateSecretReferenceRead('$SECRET:EXAMPLE_TOKEN');
  journal.append(secretRead.decision);
  assert.equal(secretRead.denial?.code, 'E_CAP_DENIED');

  const firewall = createEgressFirewall({
    pluginId: PLUGIN_ID,
    instanceEpoch: INSTANCE_EPOCH,
    egress: [TARGET],
  });
  const deniedTarget = firewall.authorizeTarget('evil.example.com:443');
  journal.append(deniedTarget.decision);
  assert.equal(deniedTarget.denial?.code, 'E_CAP_DENIED');

  const duplicatePolicy = captureThrow(() => journal.append(secretRead.decision));
  assertSchemaErrorShape(duplicatePolicy, 'policy');

  const ids = journal.snapshot().map((record) => record.decisionId);
  assert.equal(new Set(ids).size, ids.length);
  const evidence = JSON.stringify({
    journal: journal.snapshot(),
    trace: dropped.trace,
  });
  for (const sensitive of [CANARY, RAW_FRAME, HOST_PATH, ENV_VALUE]) {
    assert.equal(evidence.includes(sensitive), false, `evidence must not contain ${sensitive}`);
  }
});
