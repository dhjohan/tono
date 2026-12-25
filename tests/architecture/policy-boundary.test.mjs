/**
 * Host policy boundary and invariant guards (`docs/host-policy-spec.md`,
 * Phase D; `INV-POL-001..003` of `docs/capability-schema-invariants.md` §6.7).
 *
 * The policy layer under `src/membrane/policy/` is a pure decision layer: plain
 * JSON in, frozen decision records out, no IO of any kind. It consumes the
 * shared guest-SDK payload grammar and the frozen wire denial from
 * `src/membrane/sdk/` — a deliberate, documented import direction — and it must
 * stay structurally distinct from that layer: schema failures are
 * `SchemaError` `E_SCHEMA_INVALID` at stage `policy` via `policyFail`, and
 * durable denials are `SdkWireError` wire codes at stage `policy` via
 * `wireDenial(..., POLICY_STAGE)`. The two shapes are never convertible.
 *
 * Source guards strip comments first, so documentation can neither satisfy nor
 * violate them. `node:crypto` is allowed in exactly one file, for
 * `decision.mjs`'s CSPRNG-backed `decisionId` generation; nothing else may
 * import it, and no network, disk, or process module is reachable at all.
 *
 * These are boundary and invariant guards, not the `MI-POL-001..010` suite:
 * that case matrix is frozen in `docs/bootstrap-verification-contract.md` and
 * is implemented separately across the dedicated policy test files.
 */

import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

import {
  NAMESPACE_GUARD_CODES,
  assertRegistrationAllowed,
  assertRegistrationBatchAllowed,
} from '../../src/membrane/policy/tool-namespace.mjs';
import { createDisposerArena } from '../../src/membrane/policy/disposer-arena.mjs';
import {
  POLICY_SCOPE_LABELS,
  POLICY_STAGE,
  assertPolicyScopeApproved,
  buildPolicyScope,
  evaluatePolicyScope,
  validatePolicyDecision,
} from '../../src/membrane/policy/decision.mjs';
import {
  assertCapabilityRequestApproved,
  assertFsScopeApproved,
  deriveApprovedScopes,
  evaluateCapabilityRequest,
} from '../../src/membrane/policy/group-evaluation.mjs';
import { SchemaError, policyFail, sdkFail } from '../../src/membrane/schema-error.mjs';
import { SdkWireError, wireDenial } from '../../src/membrane/sdk/errors.mjs';

/** Every file of the host policy layer, listed explicitly so a new file cannot silently escape the guards below. */
const POLICY_SOURCE_FILES = [
  '../../src/membrane/policy/circuit-breaker.mjs',
  '../../src/membrane/policy/decision-journal.mjs',
  '../../src/membrane/policy/decision.mjs',
  '../../src/membrane/policy/disposer-arena.mjs',
  '../../src/membrane/policy/egress-firewall.mjs',
  '../../src/membrane/policy/group-evaluation.mjs',
  '../../src/membrane/policy/phantom-secret-proxy.mjs',
  '../../src/membrane/policy/tool-namespace.mjs',
  '../../src/membrane/policy/ui-decision.mjs',
  '../../src/membrane/policy/ui-frame-guard.mjs',
];

/**
 * The only modules a policy source may import, beside `node:crypto` in
 * `decision.mjs`: the shared manifest canonical freezer, the schema-error
 * module, the shared SDK payload grammar and frozen wire denial, and sibling
 * policy modules. Anything else is a boundary violation.
 */
const ALLOWED_POLICY_IMPORTS = [
  '../dns-host.mjs',
  '../ip-address.mjs',
  '../manifest/canonical-json.mjs',
  '../reserved-http-headers.mjs',
  '../rpc/wire-schema.mjs',
  '../schema-error.mjs',
  '../sdk/capability-request.mjs',
  '../sdk/errors.mjs',
  '../sdk/json-payload.mjs',
  '../sdk/sdk-dns-host.mjs',
  '../sdk/tool-register.mjs',
  '../sdk/ui-frame.mjs',
  '../secret-reference.mjs',
];

/** Forbidden in every policy source after comment stripping. */
const FORBIDDEN_POLICY_TOKENS = [
  'eval(',
  'new Function',
  'require(',
  'import(',
  'node:vm',
  'node:fs',
  'node:http',
  'node:net',
  'node:dns',
  'node:dgram',
  'node:tls',
  'child_process',
  'worker_threads',
  'spawn(',
  'execFile(',
  'process.env',
  'process.argv',
  'globalThis.process',
  'process.hrtime',
  'process.uptime',
  'Date.now',
  'new Date(',
  'performance.now',
];

/** Disk, timer, and socket call forms a pure decision layer must never contain. */
const IO_CALL_FORMS = [
  'writeFileSync',
  'readFileSync',
  'appendFileSync',
  'openSync',
  'mkdirSync',
  'rmSync',
  'unlinkSync',
  'createWriteStream',
  'createReadStream',
  'createServer(',
  'createConnection(',
  'new WebSocket',
  'new XMLHttpRequest',
  'setInterval(',
  'setTimeout(',
  'setImmediate(',
  'queueMicrotask(',
];

/** The single narrow `node:crypto` allowance, in exactly one file. */
const CRYPTO_ALLOWED_IMPORT = "import { randomBytes } from 'node:crypto'";

const PLUGIN_ID = 'working-activity';
const OTHER_PLUGIN_ID = 'other-plugin';
const INSTANCE_EPOCH = 1;
const IDENTITY = { pluginId: PLUGIN_ID, instanceEpoch: INSTANCE_EPOCH };
const CAPABILITY_REQUEST = {
  capability: 'net',
  target: 'api.example.com:443',
  pluginId: PLUGIN_ID,
  instanceEpoch: INSTANCE_EPOCH,
};

/**
 * @param {string} source
 * @returns {string}
 */
function stripComments(source) {
  return source.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:])\/\/[^\n]*/g, '$1');
}

/**
 * @param {string} relativePath
 * @returns {string}
 */
function readSource(relativePath) {
  return readFileSync(fileURLToPath(new URL(relativePath, import.meta.url)), 'utf8');
}

/**
 * The policy layer is a pure synchronous decision layer, so every denial is a
 * synchronous throw; this helper captures it as a value for structured
 * assertion.
 *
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
 * @param {string} stage
 */
function assertWireErrorShape(error, code, stage) {
  assert.ok(error instanceof SdkWireError, `expected an SdkWireError, got ${String(error)}`);
  assert.equal(error.code, code);
  assert.equal(error.stage, stage);
  assert.equal(error.membrane, 'wire-fail');
}

test('the guarded policy file list is exhaustive over src/membrane/policy', () => {
  const policyDir = fileURLToPath(new URL('../../src/membrane/policy/', import.meta.url));
  const onDisk = readdirSync(policyDir)
    .filter((name) => name.endsWith('.mjs'))
    .map((name) => `../../src/membrane/policy/${name}`)
    .sort();
  const listed = POLICY_SOURCE_FILES.map((file) => file.replace(/\\/g, '/')).sort();
  assert.deepEqual(onDisk, listed);
});

test('policy sources contain no evaluation, process, network, disk, or timer capability', () => {
  for (const file of POLICY_SOURCE_FILES) {
    const code = stripComments(readSource(file));
    for (const token of FORBIDDEN_POLICY_TOKENS) {
      assert.equal(code.includes(token), false, `${file} contains ${token}`);
    }
    for (const callForm of IO_CALL_FORMS) {
      assert.equal(code.includes(callForm), false, `${file} contains ${callForm}`);
    }
    const fetchCall = /\bfetch\s*\(/.exec(code);
    assert.equal(fetchCall, null, `${file} contains a real fetch call`);
  }
});

test('the egress firewall matches host:port strings without URL normalization', () => {
  const source = stripComments(readSource('../../src/membrane/policy/egress-firewall.mjs'));
  assert.equal(source.includes('new URL('), false);
  assert.equal(source.includes('.toLowerCase('), false);
  assert.equal(source.includes('.trim('), false);
});

test('node:crypto is allowed only for decision.mjs request identifiers', () => {
  for (const file of POLICY_SOURCE_FILES) {
    const code = stripComments(readSource(file));
    const cryptoImports = code.match(/from 'node:crypto'/g) ?? [];
    if (file.endsWith('/decision.mjs')) {
      assert.equal(code.includes(CRYPTO_ALLOWED_IMPORT), true, `${file} must import randomBytes`);
      assert.equal(cryptoImports.length, 1, `${file} must import node:crypto exactly once`);
    } else {
      assert.equal(cryptoImports.length, 0, `${file} must not import node:crypto`);
    }
  }
});

test('policy imports stay inside the shared grammar and the sibling policy modules', () => {
  const importPattern = /from '(\.[^']+)'/g;
  for (const file of POLICY_SOURCE_FILES) {
    const code = stripComments(readSource(file));
    for (const match of code.matchAll(importPattern)) {
      const target = match[1];
      const isAllowed = ALLOWED_POLICY_IMPORTS.includes(target);
      const isPolicySibling = /^\.\/[a-z-]+\.mjs$/.test(target);
      assert.ok(
        isAllowed || isPolicySibling,
        `${file} imports ${target}, which is outside the policy layer boundary`,
      );
    }
  }
});

test('policy schema failures and wire denials are distinct and non-convertible', () => {
  assertSchemaErrorShape(
    policyFail('policy scope', 'must be a group', 'nope'),
    'E_SCHEMA_INVALID',
    'policy',
  );
  assertSchemaErrorShape(sdkFail('url', 'must be https', 'http://x'), 'E_SCHEMA_INVALID', 'sdk');

  const sdkDenial = wireDenial(
    'E_CAP_DENIED',
    'net.egress',
    'denied by allowlist',
    'evil.example.com:443',
  );
  assertWireErrorShape(sdkDenial, 'E_CAP_DENIED', 'sdk');

  const policyDenial = wireDenial(
    'E_CAP_DENIED',
    'policy',
    'approved manifest path capabilities.net.egress denies the request',
    'net.egress evil.example.com:443',
    POLICY_STAGE,
  );
  assertWireErrorShape(policyDenial, 'E_CAP_DENIED', 'policy');

  // The SchemaError constructor structurally rejects wire codes at every stage.
  const typeError = captureThrow(
    () =>
      new SchemaError(
        /** @type {'E_SCHEMA_INVALID'} */ (/** @type {unknown} */ ('E_CAP_DENIED')),
        'policy',
        'expected',
        'actual',
      ),
  );
  assert.ok(typeError instanceof TypeError, `expected a TypeError, got ${String(typeError)}`);

  const badStage = captureThrow(() => wireDenial('E_CAP_DENIED', 'policy', 'denied', 'x', 'rpc'));
  assert.ok(
    badStage instanceof TypeError,
    `expected a TypeError for a bad stage, got ${String(badStage)}`,
  );
});

test('host-side policy inputs record ingestion failures at stage policy, guest payloads at stage sdk', () => {
  const approval = {
    pluginId: PLUGIN_ID,
    instanceEpoch: INSTANCE_EPOCH,
    allowedNames: ['activity_status'],
  };
  const entry = {
    name: 'activity_status',
    description: 'status',
    parameters: { type: 'object' },
    pluginId: PLUGIN_ID,
    instanceEpoch: INSTANCE_EPOCH,
  };

  // Host-side inputs: a function value inside an approval is a policy failure.
  const approvalFunction = captureThrow(() =>
    assertRegistrationAllowed(entry, [], { ...approval, allowedNames: () => ['activity_status'] }),
  );
  assertSchemaErrorShape(approvalFunction, 'E_SCHEMA_INVALID', 'policy');

  // Guest payloads: a function value inside a registration entry stays at stage sdk.
  const entryFunction = captureThrow(() =>
    assertRegistrationAllowed({ ...entry, parameters: () => ({}) }, [], approval),
  );
  assertSchemaErrorShape(entryFunction, 'E_SCHEMA_INVALID', 'sdk');

  // Disposer-arena inputs are host-side throughout.
  const arenaFunction = captureThrow(() =>
    createDisposerArena().register({
      kind: 'tool',
      key: () => 'x',
      pluginId: PLUGIN_ID,
      instanceEpoch: INSTANCE_EPOCH,
    }),
  );
  assertSchemaErrorShape(arenaFunction, 'E_SCHEMA_INVALID', 'policy');
});

test('decision evaluation returns frozen records and never widens approved scope', () => {
  const approved = { 'net.egress': [CAPABILITY_REQUEST.target] };
  const approvedBefore = JSON.stringify(approved);
  const granted = evaluatePolicyScope(CAPABILITY_REQUEST, approved, IDENTITY);
  assert.equal(granted.decision, 'granted');
  assert.equal(Object.isFrozen(granted), true);
  assert.match(granted.decisionId, /^dec-[0-9a-f]{16}$/);
  validatePolicyDecision(granted);

  const denied = evaluatePolicyScope(
    { ...CAPABILITY_REQUEST, target: 'evil.example.com:443' },
    approved,
    IDENTITY,
  );
  assert.equal(denied.decision, 'denied');
  assert.equal(Object.isFrozen(denied), true);
  assert.equal(JSON.stringify(approved), approvedBefore, 'caller input must not be mutated');

  // Identity mismatch denies durably, never as a validation error.
  const identityError = captureThrow(() =>
    assertPolicyScopeApproved(CAPABILITY_REQUEST, approved, {
      pluginId: OTHER_PLUGIN_ID,
      instanceEpoch: INSTANCE_EPOCH,
    }),
  );
  assertWireErrorShape(identityError, 'E_CAP_DENIED', 'policy');

  // An empty approved array means no capability: never empty-means-all.
  const emptyApproved = captureThrow(() =>
    assertPolicyScopeApproved(CAPABILITY_REQUEST, { 'net.egress': [] }, IDENTITY),
  );
  assertWireErrorShape(emptyApproved, 'E_CAP_DENIED', 'policy');

  // Group `limits` approves on a non-empty approved array only.
  const limitsGranted = evaluatePolicyScope(
    {
      capability: 'limits',
      target: 'kv.maxBytes',
      pluginId: PLUGIN_ID,
      instanceEpoch: INSTANCE_EPOCH,
    },
    { limits: ['kv.maxBytes 1024'] },
    IDENTITY,
  );
  assert.equal(limitsGranted.decision, 'granted');
  assert.equal(limitsGranted.scope, 'limits');

  // The frozen scope label mapping and the deterministic scope string hold.
  assert.equal(buildPolicyScope('net', 'api.example.com:443'), 'net.egress api.example.com:443');
  assert.deepEqual(POLICY_SCOPE_LABELS.net, 'net.egress');
});

test('fs scope grants stay split: a write-only token never authorizes a read', () => {
  const manifest = { fs: { read: ['$WORKSPACE'], write: ['$STATE'] } };
  assert.equal(assertFsScopeApproved('$WORKSPACE', 'read', manifest), '$WORKSPACE');
  const readDenied = captureThrow(() => assertFsScopeApproved('$STATE', 'read', manifest));
  assertWireErrorShape(readDenied, 'E_CAP_DENIED', 'policy');
  const writeDenied = captureThrow(() => assertFsScopeApproved('$WORKSPACE', 'write', manifest));
  assertWireErrorShape(writeDenied, 'E_CAP_DENIED', 'policy');
  const absentDenied = captureThrow(() => assertFsScopeApproved('$WORKSPACE', 'read', {}));
  assertWireErrorShape(absentDenied, 'E_CAP_DENIED', 'policy');

  // Derivation keeps both arrays and never invents an empty default grant.
  const derived = deriveApprovedScopes(manifest, IDENTITY);
  assert.deepEqual(Object.keys(derived).sort(), ['fs']);
  assert.deepEqual(derived.fs, ['$WORKSPACE', '$STATE']);
  const emptyDerived = deriveApprovedScopes({ fs: { read: [], write: [] } }, IDENTITY);
  assert.deepEqual(Object.keys(emptyDerived), []);

  assertSchemaErrorShape(
    captureThrow(() => deriveApprovedScopes({ kv: {} }, IDENTITY)),
    'E_SCHEMA_INVALID',
    'policy',
  );
  assertSchemaErrorShape(
    captureThrow(() => deriveApprovedScopes({ limits: {} }, IDENTITY)),
    'E_SCHEMA_INVALID',
    'policy',
  );
});

test('the tool namespace guard evaluates in the fixed frozen order', () => {
  const approval = {
    pluginId: PLUGIN_ID,
    instanceEpoch: INSTANCE_EPOCH,
    allowedNames: ['activity_status', 'run_task'],
  };
  const registry = [{ name: 'run_task', pluginId: PLUGIN_ID, instanceEpoch: INSTANCE_EPOCH }];
  const entry = {
    name: 'activity_status',
    description: 'status',
    parameters: { type: 'object' },
    pluginId: PLUGIN_ID,
    instanceEpoch: INSTANCE_EPOCH,
  };

  const allowed = assertRegistrationAllowed(entry, [], approval);
  assert.equal(allowed.name, 'activity_status');
  assert.equal(Object.isFrozen(allowed), true);

  // Step 2: reserved names are host-owned and deny before the allowlist check.
  const reserved = captureThrow(() =>
    assertRegistrationAllowed({ ...entry, name: 'admin' }, [], approval),
  );
  assertWireErrorShape(reserved, 'E_RESERVED_TOOL', 'policy');

  // Step 3: a name outside the approved allowlist denies as policy, not as a schema failure.
  const notAllowed = captureThrow(() =>
    assertRegistrationAllowed({ ...entry, name: 'unknown_tool' }, [], approval),
  );
  assertWireErrorShape(notAllowed, 'E_CAP_DENIED', 'policy');

  // Step 4: another instance's live name denies with ownership.
  const ownership = captureThrow(() =>
    assertRegistrationAllowed(
      { ...entry, name: 'run_task' },
      [{ name: 'run_task', pluginId: OTHER_PLUGIN_ID, instanceEpoch: INSTANCE_EPOCH }],
      approval,
    ),
  );
  assertWireErrorShape(ownership, 'E_TOOL_OWNERSHIP', 'policy');

  // Step 5: the instance's own live name denies as an unauthorized override.
  const override = captureThrow(() =>
    assertRegistrationAllowed({ ...entry, name: 'run_task' }, registry, approval),
  );
  assertWireErrorShape(override, 'E_CAP_DENIED', 'policy');

  // Structural failures stay at stage sdk, even for a reserved-and-malformed entry.
  const malformed = captureThrow(() =>
    assertRegistrationAllowed({ ...entry, name: 'admin', description: '' }, [], approval),
  );
  assertSchemaErrorShape(malformed, 'E_SCHEMA_INVALID', 'sdk');

  // Batches are atomic and deterministic: one denial, zero entries, sorted order.
  const batch = assertRegistrationBatchAllowed(
    [{ ...entry, name: 'run_task' }, entry],
    [],
    approval,
  );
  assert.deepEqual(
    batch.map((item) => item.name),
    ['activity_status', 'run_task'],
  );
  assert.equal(Object.isFrozen(batch), true);

  const duplicate = captureThrow(() =>
    assertRegistrationBatchAllowed([entry, entry], [], approval),
  );
  assertSchemaErrorShape(duplicate, 'E_SCHEMA_INVALID', 'sdk');

  const frozenCodes = Object.values(NAMESPACE_GUARD_CODES);
  assert.deepEqual(frozenCodes, [
    'E_RESERVED_TOOL',
    'E_CAP_DENIED',
    'E_TOOL_OWNERSHIP',
    'E_CAP_DENIED',
  ]);
});

test('the registration guard denies entries whose pluginId or instanceEpoch is foreign', () => {
  const approval = {
    pluginId: PLUGIN_ID,
    instanceEpoch: INSTANCE_EPOCH,
    allowedNames: ['activity_status'],
  };
  const entry = {
    name: 'activity_status',
    description: 'status',
    parameters: { type: 'object' },
    pluginId: PLUGIN_ID,
    instanceEpoch: INSTANCE_EPOCH,
  };

  for (const foreign of [
    { ...entry, pluginId: OTHER_PLUGIN_ID },
    { ...entry, instanceEpoch: INSTANCE_EPOCH + 1 },
  ]) {
    const denial = captureThrow(() => assertRegistrationAllowed(foreign, [], approval));
    assertWireErrorShape(denial, 'E_CAP_DENIED', 'policy');
  }

  // A reserved name keeps its higher-priority code even with a foreign identity.
  const reserved = captureThrow(() =>
    assertRegistrationAllowed({ ...entry, name: 'admin', pluginId: OTHER_PLUGIN_ID }, [], approval),
  );
  assertWireErrorShape(reserved, 'E_RESERVED_TOOL', 'policy');
});

test('a capability request evaluates against the manifest-derived approved scopes', () => {
  const manifest = { net: { egress: ['api.example.com:443'] } };
  const decision = evaluateCapabilityRequest(CAPABILITY_REQUEST, manifest, IDENTITY);
  assert.equal(decision.decision, 'granted');
  assert.equal(decision.scope, 'net.egress api.example.com:443');

  const denied = captureThrow(() =>
    assertCapabilityRequestApproved(
      { ...CAPABILITY_REQUEST, target: 'evil.example.com:443' },
      manifest,
      IDENTITY,
    ),
  );
  assertWireErrorShape(denied, 'E_CAP_DENIED', 'policy');

  // A malformed manifest group is a policy-stage validation failure, never a denial.
  const malformedManifest = captureThrow(() =>
    evaluateCapabilityRequest(
      CAPABILITY_REQUEST,
      { net: { egress: 'api.example.com:443' } },
      IDENTITY,
    ),
  );
  assertSchemaErrorShape(malformedManifest, 'E_SCHEMA_INVALID', 'policy');
});
