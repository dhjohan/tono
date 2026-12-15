import assert from 'node:assert/strict';
import test from 'node:test';

import {
  computeCapabilitiesDigest,
  computeManifestDigest,
  MANIFEST_SCHEMA_VERSION,
  validateManifest,
} from '../../src/membrane/manifest/manifest-schema.mjs';
import { canonicalJsonStringify } from '../../src/membrane/manifest/canonical-json.mjs';
import { SchemaError } from '../../src/membrane/schema-error.mjs';

const VALID_DIGEST = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
const OTHER_DIGEST = 'fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210';
const TIER1_GOLDEN_DIGEST = 'c24ee6f78a8f277c9aaa0ed9fb7a07510fd3d6b95848e7582971420794b14077';

/**
 * @param {Record<string, unknown>} value
 * @returns {Record<string, unknown>}
 */
function clone(value) {
  return /** @type {Record<string, unknown>} */ (JSON.parse(JSON.stringify(value)));
}

/**
 * @param {Record<string, unknown>} manifest
 * @param {string} group
 * @returns {Record<string, unknown>}
 */
function capabilityGroup(manifest, group) {
  const capabilities = /** @type {Record<string, unknown>} */ (manifest.capabilities);
  return /** @type {Record<string, unknown>} */ (capabilities[group]);
}

/**
 * @returns {Record<string, unknown>}
 */
function tier0Fixture() {
  return {
    schema: 'membrane.v1',
    pluginId: 'hello-logic',
    version: '0.1.0',
    tier: 0,
    entry: 'dist/bundle.mjs',
    entrySha256: VALID_DIGEST,
    hostContracts: { piExtensionApi: '^1.1.0' },
    capabilities: {},
  };
}

/**
 * Tier 1 fixture with one bounded grant in every capability group. Its canonical manifest
 * digest is pinned as a golden value below so canonicalization regressions fail loudly.
 *
 * @returns {Record<string, unknown>}
 */
function tier1Fixture() {
  return {
    schema: 'membrane.v1',
    pluginId: 'working-activity',
    version: '1.4.0',
    tier: 1,
    entry: 'dist/bundle.mjs',
    entrySha256: OTHER_DIGEST,
    hostContracts: { piExtensionApi: '^1.1.0' },
    capabilities: {
      tools: { register: ['activity_status'], allowOverrideBuiltins: false },
      hooks: {
        subscribe: ['session_start', 'tool_call'],
        canMutateToolArgs: false,
        canBlockToolCall: true,
      },
      ui: { slots: ['statusline'], maxFrameBytes: 16384, maxHz: 4 },
      fs: { read: ['$WORKSPACE'], write: [] },
      net: { egress: ['api.example.com:443'], allowPrivateIps: false },
      secrets: {
        proxyHeaders: [
          { host: 'api.example.com', header: 'Authorization', secretRef: 'EXAMPLE_TOKEN' },
        ],
      },
      kv: { maxBytes: 1048576 },
      limits: {
        memoryBytes: 33554432,
        initTimeoutMs: 500,
        callTimeoutMs: 5000,
        fuelPerCall: 50000000,
        maxInflightHostCalls: 16,
      },
    },
  };
}

/**
 * @returns {Record<string, unknown>}
 */
function tier2Fixture() {
  const fixture = clone(tier1Fixture());
  fixture.pluginId = 'legacy-native';
  fixture.tier = 2;
  return fixture;
}

/**
 * @param {Record<string, unknown>} fixture
 * @param {Record<string, unknown>} capabilityOverrides
 * @returns {Record<string, unknown>}
 */
function withCapabilityOverride(fixture, capabilityOverrides) {
  const overridden = clone(fixture);
  const capabilities = /** @type {Record<string, unknown>} */ (overridden.capabilities ?? {});
  overridden.capabilities = { ...capabilities, ...capabilityOverrides };
  return overridden;
}

/**
 * @param {() => unknown} fn
 * @param {string} code
 * @param {string} stage
 */
function assertSchemaFail(fn, code, stage) {
  assert.throws(fn, (error) => {
    assert.ok(error instanceof SchemaError, `expected a SchemaError, got ${String(error)}`);
    assert.equal(error.code, code);
    assert.equal(error.stage, stage);
    return true;
  });
}

test('declares the membrane.v1 schema constant', () => {
  assert.equal(MANIFEST_SCHEMA_VERSION, 'membrane.v1');
});

test('validates a minimal Tier 0 manifest and freezes it deeply', () => {
  const manifest = validateManifest(tier0Fixture());

  assert.equal(manifest.tier, 0);
  assert.equal(Object.isFrozen(manifest), true);
  assert.equal(Object.isFrozen(manifest.capabilities), true);
});

test('validates Tier 1 and Tier 2 manifests', () => {
  const tier1 = validateManifest(tier1Fixture());
  const tier2 = validateManifest(tier2Fixture());
  const tools = capabilityGroup(/** @type {Record<string, unknown>} */ (tier1), 'tools');
  const hooks = capabilityGroup(/** @type {Record<string, unknown>} */ (tier1), 'hooks');

  assert.equal(/** @type {string[]} */ (tools.register)[0], 'activity_status');
  assert.equal(hooks.canBlockToolCall, true);
  assert.equal(tier2.tier, 2);
  assert.equal(tier2.pluginId, 'legacy-native');
});

test('treats an absent capabilities key and an empty object as the same grant set', () => {
  const withoutCapabilities = clone(tier0Fixture());
  delete withoutCapabilities.capabilities;

  assert.doesNotThrow(() => validateManifest(withoutCapabilities));
  assert.equal(
    computeCapabilitiesDigest(withoutCapabilities.capabilities),
    computeCapabilitiesDigest({}),
  );
});

test('accepts Tier 0 manifests that omit capabilities entirely', () => {
  const withoutCapabilities = clone(tier0Fixture());
  delete withoutCapabilities.capabilities;

  const manifest = validateManifest(withoutCapabilities);
  assert.deepEqual(manifest.capabilities, {});
});

test('canonical JSON is deterministic across key insertion order', () => {
  const first = { b: 1, a: { d: 4, c: 3 } };
  const second = { a: { c: 3, d: 4 }, b: 1 };

  assert.equal(
    canonicalJsonStringify(first, 'manifest'),
    canonicalJsonStringify(second, 'manifest'),
  );
  assert.equal(canonicalJsonStringify({ b: 1, a: 2 }, 'manifest'), '{"a":2,"b":1}');
});

test('manifest digest is stable across key order and pinned to a golden value', () => {
  const reordered = clone(tier1Fixture());
  const committedDigest = computeManifestDigest(tier1Fixture());
  const shuffled = {
    entry: reordered.entry,
    entrySha256: reordered.entrySha256,
    hostContracts: reordered.hostContracts,
    version: reordered.version,
    schema: reordered.schema,
    tier: reordered.tier,
    pluginId: reordered.pluginId,
    capabilities: reordered.capabilities,
  };

  assert.equal(computeManifestDigest(shuffled), committedDigest);
  assert.equal(committedDigest, TIER1_GOLDEN_DIGEST);
});

test('capabilities digest changes when any capability value changes', () => {
  const committed = computeCapabilitiesDigest(tier1Fixture().capabilities);
  const blocked = withCapabilityOverride(tier1Fixture(), {
    hooks: { subscribe: ['tool_call'], canMutateToolArgs: false, canBlockToolCall: false },
  });
  const expanded = withCapabilityOverride(tier1Fixture(), {
    kv: { maxBytes: 1048577 },
  });

  assert.notEqual(computeCapabilitiesDigest(blocked.capabilities), committed);
  assert.notEqual(computeCapabilitiesDigest(expanded.capabilities), committed);
});

test('rejects unknown top-level manifest fields', () => {
  assertSchemaFail(
    () => validateManifest({ ...tier0Fixture(), description: 'extra' }),
    'E_SCHEMA_INVALID',
    'manifest',
  );
});

test('rejects a missing entrySha256', () => {
  const fixture = clone(tier0Fixture());
  delete fixture.entrySha256;

  assertSchemaFail(() => validateManifest(fixture), 'E_SCHEMA_INVALID', 'manifest');
});

test('rejects malformed entry digests', () => {
  for (const entrySha256 of ['abc', VALID_DIGEST.slice(0, 63), 'A'.repeat(64)]) {
    assertSchemaFail(
      () => validateManifest({ ...tier0Fixture(), entrySha256 }),
      'E_SCHEMA_INVALID',
      'manifest',
    );
  }
});

test('rejects an incorrect schema marker', () => {
  for (const schema of ['membrane.v2', 'membrane.v1.0', 'v1', 1]) {
    assertSchemaFail(
      () => validateManifest({ ...tier0Fixture(), schema }),
      'E_SCHEMA_INVALID',
      'manifest',
    );
  }
});

test('rejects malformed plugin identifiers', () => {
  for (const pluginId of [
    'Working-Activity',
    'working_activity',
    '1activity',
    '-activity',
    'working activity-',
  ]) {
    assertSchemaFail(
      () => validateManifest({ ...tier0Fixture(), pluginId }),
      'E_SCHEMA_INVALID',
      'manifest',
    );
  }
});

test('rejects non-strict manifest versions', () => {
  for (const version of ['1.2', 'v1.2.3', '^1.2.3', '1.2.3-', '1.02.3', '1.2.3 || 2.0.0']) {
    assertSchemaFail(
      () => validateManifest({ ...tier0Fixture(), version }),
      'E_SCHEMA_INVALID',
      'manifest',
    );
  }
});

test('rejects invalid tier values', () => {
  for (const tier of [3, -1, 1.5, '1', null, true]) {
    assertSchemaFail(
      () => validateManifest({ ...tier0Fixture(), tier }),
      'E_SCHEMA_INVALID',
      'manifest',
    );
  }
});

test('rejects absolute, traversing, and malformed entry paths', () => {
  for (const entry of [
    '/dist/bundle.mjs',
    'C:\\dist\\bundle.mjs',
    '\\\\server\\share\\bundle.mjs',
    'dist/../../bundle.mjs',
    '../bundle.mjs',
    './dist/bundle.mjs',
    'dist//bundle.mjs',
    'dist/',
    'dist\\bundle.mjs',
    'dist/bundle.txt',
    'dist/bundle',
  ]) {
    assertSchemaFail(
      () => validateManifest({ ...tier0Fixture(), entry }),
      'E_SCHEMA_INVALID',
      'manifest',
    );
  }
});

test('rejects an empty or unknown hostContracts set', () => {
  for (const hostContracts of [
    {},
    { piApi: '^1.0.0' },
    { piExtensionApi: '^1' },
    { piExtensionApi: '1.x' },
  ]) {
    assertSchemaFail(
      () => validateManifest({ ...tier0Fixture(), hostContracts }),
      'E_SCHEMA_INVALID',
      'manifest',
    );
  }
});

test('rejects missing hostContracts', () => {
  const fixture = clone(tier0Fixture());
  delete fixture.hostContracts;

  assertSchemaFail(() => validateManifest(fixture), 'E_SCHEMA_INVALID', 'manifest');
});

test('rejects an operator combined with a prerelease range', () => {
  assertSchemaFail(
    () =>
      validateManifest({ ...tier0Fixture(), hostContracts: { piExtensionApi: '>=1.2.3-beta.1' } }),
    'E_SCHEMA_INVALID',
    'manifest',
  );
});

test('accepts exact prerelease pins and other supported ranges', () => {
  for (const piExtensionApi of ['1.1.0', '1.1.0-beta.1', '^1.1.0', '~1.1.0', '>=1.1.0']) {
    assert.doesNotThrow(() =>
      validateManifest({ ...tier0Fixture(), hostContracts: { piExtensionApi } }),
    );
  }
});

test('rejects unknown capability groups', () => {
  assertSchemaFail(
    () => validateManifest({ ...tier0Fixture(), capabilities: { network: {} } }),
    'E_SCHEMA_INVALID',
    'manifest',
  );
});

test('rejects a manifest that requests overriding host built-ins', () => {
  assertSchemaFail(
    () =>
      validateManifest(
        withCapabilityOverride(tier0Fixture(), {
          tools: { register: ['ok_tool'], allowOverrideBuiltins: true },
        }),
      ),
    'E_SCHEMA_INVALID',
    'manifest',
  );
});

test('rejects a manifest that requests mutating tool arguments', () => {
  assertSchemaFail(
    () =>
      validateManifest(
        withCapabilityOverride(tier0Fixture(), {
          hooks: { subscribe: ['tool_call'], canMutateToolArgs: true },
        }),
      ),
    'E_SCHEMA_INVALID',
    'manifest',
  );
});

test('rejects unknown and duplicate hook subscriptions', () => {
  for (const subscribe of [
    ['unknown_hook'],
    ['session_start', 'session_start'],
    ['Session_Start'],
  ]) {
    assertSchemaFail(
      () => validateManifest(withCapabilityOverride(tier0Fixture(), { hooks: { subscribe } })),
      'E_SCHEMA_INVALID',
      'manifest',
    );
  }
});

test('accepts declaring canBlockToolCall as a request', () => {
  const manifest = validateManifest(
    withCapabilityOverride(tier0Fixture(), {
      hooks: { subscribe: ['tool_call'], canBlockToolCall: true },
    }),
  );
  const hooks = capabilityGroup(/** @type {Record<string, unknown>} */ (manifest), 'hooks');

  assert.equal(hooks.canBlockToolCall, true);
});

test('rejects malformed, duplicate, and reserved tool names', () => {
  for (const register of [
    ['Activity'],
    ['activity-status'],
    ['activity!status'],
    ['host'],
    ['activity_status', 'activity_status'],
  ]) {
    assertSchemaFail(
      () => validateManifest(withCapabilityOverride(tier0Fixture(), { tools: { register } })),
      'E_SCHEMA_INVALID',
      'manifest',
    );
  }
});

test('rejects unbounded or missing UI frame limits', () => {
  for (const ui of [
    { slots: ['statusline'], maxHz: 4 },
    { slots: ['statusline'], maxFrameBytes: 0, maxHz: 4 },
    { slots: ['statusline'], maxFrameBytes: 65537, maxHz: 4 },
    { slots: ['statusline'], maxFrameBytes: 16384, maxHz: 11 },
    { slots: ['unknown_slot'], maxFrameBytes: 16384, maxHz: 4 },
  ]) {
    assertSchemaFail(
      () => validateManifest(withCapabilityOverride(tier0Fixture(), { ui })),
      'E_SCHEMA_INVALID',
      'manifest',
    );
  }
});

test('rejects raw filesystem paths and accepts scope tokens', () => {
  for (const read of [['/etc'], ['~'], ['../etc'], ['WORKSPACE'], ['./dist']]) {
    assertSchemaFail(
      () => validateManifest(withCapabilityOverride(tier0Fixture(), { fs: { read } })),
      'E_SCHEMA_INVALID',
      'manifest',
    );
  }
  assert.doesNotThrow(() =>
    validateManifest(
      withCapabilityOverride(tier0Fixture(), { fs: { read: ['$STATE'], write: [] } }),
    ),
  );
});

test('rejects malformed egress destinations', () => {
  for (const egress of [
    ['api.example.com'],
    ['api.example.com:'],
    ['api.example.com:0443'],
    ['api.example.com:00'],
    ['api.example.com:0'],
    ['api.example.com:65536'],
    ['api.example.com:99999'],
    ['http://api.example.com:443'],
    ['localhost:3000'],
    ['api.example.com:443:8443'],
    ['api.example.com:443', 'api.example.com:443'],
  ]) {
    assertSchemaFail(
      () => validateManifest(withCapabilityOverride(tier0Fixture(), { net: { egress } })),
      'E_SCHEMA_INVALID',
      'manifest',
    );
  }
});

test('preserves accepted egress text exactly without normalization', () => {
  const manifest = validateManifest(
    withCapabilityOverride(tier0Fixture(), {
      net: { egress: ['api.example.com:443', 'a-b.example.com:8443'] },
    }),
  );
  const net = capabilityGroup(/** @type {Record<string, unknown>} */ (manifest), 'net');

  assert.deepEqual(/** @type {string[]} */ (net.egress), [
    'api.example.com:443',
    'a-b.example.com:8443',
  ]);
});

test('rejects IP literals and all-numeric hosts as egress DNS hosts', () => {
  for (const egress of [
    ['1.2.3.4:443'],
    ['10.0.0.1:443'],
    ['127.0.0.1:443'],
    ['169.254.169.254:443'],
    ['999.999.999.999:443'],
    ['1.2.3.4.5.6:443'],
    ['256.1.1.1:443'],
    ['[::1]:443'],
    ['[2001:db8::1]:443'],
  ]) {
    assertSchemaFail(
      () => validateManifest(withCapabilityOverride(tier0Fixture(), { net: { egress } })),
      'E_SCHEMA_INVALID',
      'manifest',
    );
  }
});

test('rejects IP literals and all-numeric hosts as proxy header hosts', () => {
  for (const host of [
    '1.2.3.4',
    '10.0.0.1',
    '127.0.0.1',
    '169.254.169.254',
    '999.999.999.999',
    '1.2.3.4.5.6',
    '256.1.1.1',
    '::1',
    '2001:db8::1',
    '[::1]',
  ]) {
    assertSchemaFail(
      () =>
        validateManifest(
          withCapabilityOverride(tier0Fixture(), {
            secrets: {
              proxyHeaders: [{ host, header: 'Authorization', secretRef: 'EXAMPLE_TOKEN' }],
            },
          }),
        ),
      'E_SCHEMA_INVALID',
      'manifest',
    );
  }
});

test('rejects a manifest requesting private-IP egress', () => {
  assertSchemaFail(
    () =>
      validateManifest(
        withCapabilityOverride(tier0Fixture(), {
          net: { egress: ['api.example.com:443'], allowPrivateIps: true },
        }),
      ),
    'E_SCHEMA_INVALID',
    'manifest',
  );
});

test('rejects literal secrets and malformed proxy header entries', () => {
  for (const proxyHeaders of [
    [{ host: 'api.example.com', header: 'Authorization', value: 'sk-live' }],
    [{ host: 'api.example.com', header: 'X:X', secretRef: 'EXAMPLE_TOKEN' }],
    [{ host: 'api.example.com', header: 'Authorization', secretRef: 'example_token' }],
    [{ host: 'api.example.com', header: 'Authorization' }],
    [
      { host: 'api.example.com', header: 'Authorization', secretRef: 'A' },
      { host: 'api.example.com', header: 'Authorization', secretRef: 'B' },
    ],
    [
      { host: 'api.example.com', header: 'Authorization', secretRef: 'A' },
      { host: 'api.example.com', header: 'authorization', secretRef: 'B' },
    ],
  ]) {
    assertSchemaFail(
      () => validateManifest(withCapabilityOverride(tier0Fixture(), { secrets: { proxyHeaders } })),
      'E_SCHEMA_INVALID',
      'manifest',
    );
  }
});

test('accepts symbolic proxy header references', () => {
  const manifest = validateManifest(
    withCapabilityOverride(tier0Fixture(), {
      secrets: {
        proxyHeaders: [
          { host: 'api.example.com', header: 'Authorization', secretRef: 'EXAMPLE_TOKEN' },
        ],
      },
    }),
  );
  const secrets = capabilityGroup(/** @type {Record<string, unknown>} */ (manifest), 'secrets');
  const proxyHeaders = /** @type {{ secretRef: string }[]} */ (secrets.proxyHeaders);

  assert.equal(proxyHeaders[0].secretRef, 'EXAMPLE_TOKEN');
});

test('rejects out-of-range kv quota values', () => {
  for (const maxBytes of [0, 16777217, -1, '1048576']) {
    assertSchemaFail(
      () => validateManifest(withCapabilityOverride(tier0Fixture(), { kv: { maxBytes } })),
      'E_SCHEMA_INVALID',
      'manifest',
    );
  }
});

test('rejects out-of-range, missing, and non-integer limits', () => {
  const capabilities = /** @type {Record<string, unknown>} */ (tier1Fixture().capabilities);
  const validLimits = /** @type {Record<string, unknown>} */ (capabilities.limits);

  for (const memoryBytes of [0, 536870913, -1, NaN, Infinity]) {
    assertSchemaFail(
      () =>
        validateManifest(
          withCapabilityOverride(tier0Fixture(), { limits: { ...validLimits, memoryBytes } }),
        ),
      'E_SCHEMA_INVALID',
      'manifest',
    );
  }

  const missingField = clone(validLimits);
  delete missingField.fuelPerCall;
  assertSchemaFail(
    () => validateManifest(withCapabilityOverride(tier0Fixture(), { limits: missingField })),
    'E_SCHEMA_INVALID',
    'manifest',
  );

  const stringLimit = { ...validLimits, memoryBytes: '33554432' };
  assertSchemaFail(
    () => validateManifest(withCapabilityOverride(tier0Fixture(), { limits: stringLimit })),
    'E_SCHEMA_INVALID',
    'manifest',
  );
});

test('rejects non-finite and non-canonical numeric values', () => {
  assertSchemaFail(
    () =>
      validateManifest(
        withCapabilityOverride(tier0Fixture(), {
          ui: { slots: [], maxFrameBytes: NaN, maxHz: 4 },
        }),
      ),
    'E_SCHEMA_INVALID',
    'manifest',
  );
});

test('rejects non-object manifests', () => {
  for (const value of [[], 'manifest', null, 1, undefined]) {
    assertSchemaFail(() => validateManifest(value), 'E_SCHEMA_INVALID', 'manifest');
  }
});

test('direct manifest validation rejects inherited, class-backed, accessor, and undefined-valued input', () => {
  const fixture = tier0Fixture();
  assertSchemaFail(() => validateManifest(Object.create(fixture)), 'E_SCHEMA_INVALID', 'manifest');

  class ManifestShape {
    schema = fixture.schema;
    pluginId = fixture.pluginId;
    version = fixture.version;
    tier = fixture.tier;
    entry = fixture.entry;
    entrySha256 = fixture.entrySha256;
    hostContracts = fixture.hostContracts;
    capabilities = fixture.capabilities;
  }
  assertSchemaFail(() => validateManifest(new ManifestShape()), 'E_SCHEMA_INVALID', 'manifest');

  let getterCalls = 0;
  const withGetter = { ...fixture };
  Object.defineProperty(withGetter, 'pluginId', {
    enumerable: true,
    get() {
      getterCalls += 1;
      return fixture.pluginId;
    },
  });
  assertSchemaFail(() => validateManifest(withGetter), 'E_SCHEMA_INVALID', 'manifest');
  assert.equal(getterCalls, 0);

  assertSchemaFail(
    () =>
      validateManifest({
        ...fixture,
        hostContracts: { piExtensionApi: undefined },
      }),
    'E_SCHEMA_INVALID',
    'manifest',
  );
});
