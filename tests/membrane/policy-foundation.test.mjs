/**
 * Foundation coverage for the merged host policy modules
 * (`docs/bootstrap-verification-contract.md` MI-POL-001..005).
 *
 * These cases exercise the decision core, group evaluation, tool namespace
 * guard, and disposer arena exactly as merged: a durable denial is an
 * `SdkWireError` at stage `policy`, while a structural failure is a
 * `SchemaError` `E_SCHEMA_INVALID` (stage `policy` for host-side inputs, stage
 * `sdk` for guest payloads). The two shapes are never conflated. This is
 * schema-layer evidence only: it proves no capability enforcement, guest
 * confinement, isolation, tier enforcement, or host support.
 */

import assert from 'node:assert/strict';
import test from 'node:test';

import { createDisposerArena } from '../../src/membrane/policy/disposer-arena.mjs';
import {
  assertCapabilityRequestApproved,
  deriveApprovedScopes,
  evaluateCapabilityRequest,
} from '../../src/membrane/policy/group-evaluation.mjs';
import {
  assertRegistrationAllowed,
  assertRegistrationBatchAllowed,
  evaluateRegistrationAllowed,
} from '../../src/membrane/policy/tool-namespace.mjs';
import { SchemaError } from '../../src/membrane/schema-error.mjs';
import { SdkWireError } from '../../src/membrane/sdk/errors.mjs';

const PLUGIN_ID = 'working-activity';
const OTHER_PLUGIN_ID = 'other-plugin';
const INSTANCE_EPOCH = 1;
const IDENTITY = { pluginId: PLUGIN_ID, instanceEpoch: INSTANCE_EPOCH };
const DECISION_ID_PATTERN = /^dec-[0-9a-f]{16}$/;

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
function assertPolicyWireErrorShape(error, code) {
  assert.ok(error instanceof SdkWireError, `expected an SdkWireError, got ${String(error)}`);
  assert.equal(error.code, code);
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

test('MI-POL-001: an out-of-scope capability request is a durable denial record, never a validation error', () => {
  const manifest = { net: { egress: ['api.example.com:443'] } };
  const request = {
    capability: 'net',
    target: 'evil.example.com:443',
    pluginId: PLUGIN_ID,
    instanceEpoch: INSTANCE_EPOCH,
  };

  const denied = evaluateCapabilityRequest(request, manifest, IDENTITY);
  assert.equal(denied.decision, 'denied');
  assert.match(denied.decisionId, DECISION_ID_PATTERN);
  // The denial scope is the requested scope verbatim: never repaired or trimmed.
  assert.equal(denied.scope, 'net.egress evil.example.com:443');
  assertDeepFrozen(denied);

  const wireDenial = captureThrow(() =>
    assertCapabilityRequestApproved(request, manifest, IDENTITY),
  );
  assertPolicyWireErrorShape(wireDenial, 'E_CAP_DENIED');

  // An approved request grants, and the caller's manifest is never mutated.
  const manifestBefore = JSON.stringify(manifest);
  const granted = evaluateCapabilityRequest(
    { ...request, target: 'api.example.com:443' },
    manifest,
    IDENTITY,
  );
  assert.equal(granted.decision, 'granted');
  assert.equal(granted.scope, 'net.egress api.example.com:443');
  assert.equal(JSON.stringify(manifest), manifestBefore);

  // A malformed request stays an SDK-stage validation failure, not a denial.
  const malformed = captureThrow(() =>
    evaluateCapabilityRequest({ ...request, capability: 'unknown' }, manifest, IDENTITY),
  );
  assertSchemaErrorShape(malformed, 'E_SCHEMA_INVALID', 'sdk');
});

test('MI-POL-002: a tool override without signed authorization is denied and commits nothing', () => {
  const approval = {
    pluginId: PLUGIN_ID,
    instanceEpoch: INSTANCE_EPOCH,
    allowedNames: ['run_task'],
  };
  const registry = [{ name: 'run_task', pluginId: PLUGIN_ID, instanceEpoch: INSTANCE_EPOCH }];
  const registryBefore = JSON.stringify(registry);
  /** @type {unknown[]} */
  const committed = [];

  try {
    committed.push(
      ...assertRegistrationBatchAllowed([registration('run_task')], registry, approval),
    );
  } catch (error) {
    assertPolicyWireErrorShape(error, 'E_CAP_DENIED');
  }

  assert.deepEqual(committed, [], 'a denied batch must commit zero registrations');
  assert.equal(JSON.stringify(registry), registryBefore, 'the registry must not be mutated');

  // A live name owned by another instance denies with the ownership code.
  const foreign = captureThrow(() =>
    assertRegistrationAllowed(
      registration('run_task'),
      [{ name: 'run_task', pluginId: OTHER_PLUGIN_ID, instanceEpoch: INSTANCE_EPOCH }],
      approval,
    ),
  );
  assertPolicyWireErrorShape(foreign, 'E_TOOL_OWNERSHIP');
});

test('MI-POL-003: every reserved tool name is denied at the policy stage with zero commits', () => {
  for (const name of ['host', 'membrane', 'system', 'admin']) {
    const approval = {
      pluginId: PLUGIN_ID,
      instanceEpoch: INSTANCE_EPOCH,
      allowedNames: [name],
    };
    const denied = captureThrow(() => assertRegistrationAllowed(registration(name), [], approval));
    assertPolicyWireErrorShape(denied, 'E_RESERVED_TOOL');

    const batched = captureThrow(() =>
      assertRegistrationBatchAllowed([registration(name)], [], approval),
    );
    assertPolicyWireErrorShape(batched, 'E_RESERVED_TOOL');
  }
});

test('a registration naming a foreign pluginId or epoch is denied before the allowlist', () => {
  const approval = {
    pluginId: PLUGIN_ID,
    instanceEpoch: INSTANCE_EPOCH,
    allowedNames: ['run_task', 'activity_status'],
  };
  // A reserved name keeps its higher-priority code even with a foreign identity.
  const reserved = captureThrow(() =>
    assertRegistrationAllowed(
      { ...registration('admin'), pluginId: OTHER_PLUGIN_ID },
      [],
      approval,
    ),
  );
  assertPolicyWireErrorShape(reserved, 'E_RESERVED_TOOL');

  // A foreign pluginId denies with E_CAP_DENIED even for an allowlisted name.
  const foreignPlugin = captureThrow(() =>
    assertRegistrationAllowed(
      { ...registration('run_task'), pluginId: OTHER_PLUGIN_ID },
      [],
      approval,
    ),
  );
  assertPolicyWireErrorShape(foreignPlugin, 'E_CAP_DENIED');

  // A foreign epoch denies likewise.
  const foreignEpoch = captureThrow(() =>
    assertRegistrationAllowed(
      { ...registration('run_task'), instanceEpoch: INSTANCE_EPOCH + 1 },
      [],
      approval,
    ),
  );
  assertPolicyWireErrorShape(foreignEpoch, 'E_CAP_DENIED');

  // The denial metadata names the pluginId field, not the allowlist.
  const evaluated = evaluateRegistrationAllowed(
    { ...registration('run_task'), pluginId: OTHER_PLUGIN_ID },
    [],
    approval,
  );
  assert.equal(evaluated.denial?.field, 'tool register params.registrations[0].pluginId');
  assert.equal(evaluated.denial?.code, 'E_CAP_DENIED');
  assert.equal(evaluated.registration, null);

  // A batch mixing a foreign identity is denied atomically with zero registrations.
  const batch = captureThrow(() =>
    assertRegistrationBatchAllowed(
      [registration('run_task'), { ...registration('activity_status'), instanceEpoch: 2 }],
      [],
      approval,
    ),
  );
  assertPolicyWireErrorShape(batch, 'E_CAP_DENIED');
});

test('the manifest groups reject true for the no-true-exception flags', () => {
  for (const caps of [
    { tools: { allowOverrideBuiltins: true } },
    { hooks: { canMutateToolArgs: true } },
    { net: { egress: ['api.example.com:443'], allowPrivateIps: true } },
  ]) {
    assertSchemaErrorShape(
      captureThrow(() => deriveApprovedScopes(caps, IDENTITY)),
      'E_SCHEMA_INVALID',
      'policy',
    );
  }

  // `canBlockToolCall` is a general boolean: true is accepted.
  const blocking = deriveApprovedScopes({ hooks: { canBlockToolCall: true } }, IDENTITY);
  assert.deepEqual(blocking, {});

  // The explicitly false flags are accepted.
  const ok = deriveApprovedScopes(
    {
      tools: { allowOverrideBuiltins: false },
      hooks: { canMutateToolArgs: false, canBlockToolCall: false },
      net: { egress: ['api.example.com:443'], allowPrivateIps: false },
    },
    IDENTITY,
  );
  assert.deepEqual(ok, { 'net.egress': ['api.example.com:443'] });
});

test('MI-POL-004: a reload or crash sweep is deterministic, zero-retained, and final', () => {
  const arena = createDisposerArena();
  // Registered out of order: release order must depend on content only.
  arena.register({ kind: 'tool', key: 'zeta', pluginId: PLUGIN_ID, instanceEpoch: INSTANCE_EPOCH });
  arena.register({
    kind: 'hook',
    key: 'alpha',
    pluginId: PLUGIN_ID,
    instanceEpoch: INSTANCE_EPOCH,
  });
  arena.register({ kind: 'kv', key: 'mid', pluginId: PLUGIN_ID, instanceEpoch: INSTANCE_EPOCH });

  const sweep = arena.sweepEpoch(PLUGIN_ID, INSTANCE_EPOCH, [
    { kind: 'tool', key: 'zeta', ok: true },
    { kind: 'kv', key: 'mid', ok: false },
  ]);
  assert.deepEqual(sweep.released, ['hook:alpha', 'kv:mid', 'tool:zeta']);
  assert.deepEqual(sweep.retained, []);
  assert.deepEqual(sweep.failures, [{ kind: 'kv', key: 'mid', ok: false }]);
  assertDeepFrozen(sweep);
  assert.deepEqual(arena.list(PLUGIN_ID, INSTANCE_EPOCH), []);

  // A destroyed epoch is final: never swept again, never resumed.
  const reSwept = captureThrow(() => arena.sweepEpoch(PLUGIN_ID, INSTANCE_EPOCH));
  assertSchemaErrorShape(reSwept, 'E_SCHEMA_INVALID', 'policy');
  const reRegistered = captureThrow(() =>
    arena.register({
      kind: 'tool',
      key: 'late',
      pluginId: PLUGIN_ID,
      instanceEpoch: INSTANCE_EPOCH,
    }),
  );
  assertPolicyWireErrorShape(reRegistered, 'E_TRAP_DESTROYED');

  // A reload sweeps the outgoing epoch before the new epoch is live.
  const reloading = createDisposerArena();
  reloading.register({
    kind: 'ui-slot',
    key: 'statusline',
    pluginId: PLUGIN_ID,
    instanceEpoch: INSTANCE_EPOCH,
  });
  const reload = reloading.reloadInstance(PLUGIN_ID, INSTANCE_EPOCH, 2);
  assert.deepEqual(reload.released, ['ui-slot:statusline']);
  assert.deepEqual(reload.retained, []);
  reloading.assertEpochLive(PLUGIN_ID, 2);
  assertPolicyWireErrorShape(
    captureThrow(() => reloading.assertEpochLive(PLUGIN_ID, INSTANCE_EPOCH)),
    'E_TRAP_DESTROYED',
  );
});

test('a reload rejected for a destroyed target leaves the source epoch unchanged', () => {
  const arena = createDisposerArena();
  arena.register({ kind: 'tool', key: 'source-tool', pluginId: PLUGIN_ID, instanceEpoch: 1 });
  arena.sweepEpoch(PLUGIN_ID, 2);

  const failure = captureThrow(() => arena.reloadInstance(PLUGIN_ID, 1, 2));
  assertPolicyWireErrorShape(failure, 'E_TRAP_DESTROYED');
  assert.deepEqual(
    arena.list(PLUGIN_ID, 1).map((entry) => entry.key),
    ['source-tool'],
  );
  arena.assertEpochLive(PLUGIN_ID, 1);
});

test('MI-POL-005: a sweep touches only the swept instance epoch', () => {
  const arena = createDisposerArena();
  arena.register({ kind: 'hook', key: 'a', pluginId: PLUGIN_ID, instanceEpoch: 1 });
  arena.register({ kind: 'hook', key: 'b', pluginId: PLUGIN_ID, instanceEpoch: 2 });
  arena.register({ kind: 'hook', key: 'c', pluginId: OTHER_PLUGIN_ID, instanceEpoch: 1 });

  arena.sweepEpoch(PLUGIN_ID, 1);

  assert.deepEqual(arena.list(PLUGIN_ID, 1), []);
  assert.deepEqual(
    arena.list(PLUGIN_ID, 2).map((entry) => entry.key),
    ['b'],
  );
  assert.deepEqual(
    arena.list(OTHER_PLUGIN_ID, 1).map((entry) => entry.key),
    ['c'],
  );
  assert.deepEqual(arena.getDestroyedEpochs(), [`${PLUGIN_ID}#1`]);
});
