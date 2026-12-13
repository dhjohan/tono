import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';

/**
 * @typedef {Object} ScenarioExpectation
 * @property {'complete' | 'trap'} outcome
 * @property {boolean} exitObserved
 * @property {number} retainedResources
 * @property {string[]} [decisions]
 * @property {string[]} [finalRegistrations]
 * @property {string[]} [committedBeforeTrap]
 * @property {string} [trapClass]
 * @typedef {Object} Scenario
 * @property {string} id
 * @property {string} backend
 * @property {string} artifact
 * @property {string} artifactSha256
 * @property {string} caseId
 * @property {string} [variant]
 * @property {string} [parityKey]
 * @property {number} instanceEpoch
 * @property {Record<string, number>} [limits]
 * @property {ScenarioExpectation} expected
 * @property {string} baseline
 * @typedef {Object} ScenarioCatalog
 * @property {string} schema
 * @property {string} pluginId
 * @property {number} tier
 * @property {Record<string, unknown>} capabilities
 * @property {Scenario[]} scenarios
 */

const root = new URL('../../fixtures/kernel/', import.meta.url);
const catalog = /** @type {ScenarioCatalog} */ (
  JSON.parse(readFileSync(new URL('scenarios.json', root), 'utf8'))
);

const TOP_LEVEL_KEYS = new Set(['schema', 'pluginId', 'tier', 'capabilities', 'scenarios']);
const SCENARIO_KEYS = new Set([
  'id',
  'backend',
  'artifact',
  'artifactSha256',
  'caseId',
  'variant',
  'parityKey',
  'instanceEpoch',
  'limits',
  'expected',
  'baseline',
]);
const EXPECTED_KEYS = new Set([
  'outcome',
  'exitObserved',
  'retainedResources',
  'decisions',
  'finalRegistrations',
  'committedBeforeTrap',
  'trapClass',
]);
const TRAP_CLASSES = new Set(['fuel', 'memory', 'guest', 'deadline', 'protocol', 'backend']);
const BACKENDS = new Set(['quickjs', 'wasmtime']);
const REQUIRED_CASES = new Set(['MI-CPU-001', 'MI-MEM-001', 'MI-CRASH-001']);

/**
 * @param {string} relativePath
 * @returns {string}
 */
function artifactDigest(relativePath) {
  return createHash('sha256')
    .update(readFileSync(new URL(relativePath, root)))
    .digest('hex');
}

test('the kernel scenario catalog has a closed, versioned shape', () => {
  assert.equal(catalog.schema, 'membrane.kernel.scenarios.v1');
  assert.equal(catalog.pluginId, 'kernel-fixture');
  assert.equal(catalog.tier, 1);
  assert.deepEqual(Object.keys(catalog).sort(), [...TOP_LEVEL_KEYS].sort());
  assert.equal(Array.isArray(catalog.scenarios), true);
  assert.ok(catalog.scenarios.length > 0);
});

test('every kernel artifact is present and matches its committed digest', () => {
  for (const scenario of catalog.scenarios) {
    assert.match(
      scenario.artifactSha256,
      /^[0-9a-f]{64}$/,
      `${scenario.id} must carry a SHA-256 digest`,
    );
    assert.equal(
      artifactDigest(scenario.artifact),
      scenario.artifactSha256,
      `${scenario.id} artifact digest drifted; review the fixture change deliberately`,
    );
  }
});

test('every kernel scenario is uniquely identified and has a complete expectation', () => {
  const ids = new Set();
  for (const scenario of catalog.scenarios) {
    for (const key of Object.keys(scenario)) {
      assert.equal(SCENARIO_KEYS.has(key), true, `${scenario.id} has unknown field ${key}`);
    }
    assert.match(scenario.id, /^[a-z0-9-]+$/);
    assert.equal(ids.has(scenario.id), false, `duplicate scenario id ${scenario.id}`);
    ids.add(scenario.id);
    assert.equal(BACKENDS.has(scenario.backend), true);
    assert.equal(Number.isSafeInteger(scenario.instanceEpoch), true);
    assert.ok(scenario.instanceEpoch >= 1);
    assert.equal(typeof scenario.baseline, 'string');
    assert.ok(scenario.baseline.length > 0);
    assert.match(scenario.caseId, /^[A-Z0-9-]+$/);
    assert.equal(typeof scenario.expected, 'object');
    assert.equal(typeof scenario.expected.outcome, 'string');
    assert.equal(typeof scenario.expected.exitObserved, 'boolean');
    assert.equal(scenario.expected.retainedResources, 0);
    for (const key of Object.keys(scenario.expected)) {
      assert.equal(EXPECTED_KEYS.has(key), true, `${scenario.id} has unknown expectation ${key}`);
    }
    if (scenario.expected.outcome === 'trap') {
      assert.equal(typeof scenario.expected.trapClass, 'string');
      assert.equal(TRAP_CLASSES.has(String(scenario.expected.trapClass)), true);
    } else {
      assert.equal(scenario.expected.outcome, 'complete');
      assert.equal('trapClass' in scenario.expected, false);
    }
  }
});

test('both kernels declare the frozen Phase E resource cases', () => {
  for (const backend of BACKENDS) {
    for (const caseId of REQUIRED_CASES) {
      assert.ok(
        catalog.scenarios.some(
          (scenario) => scenario.backend === backend && scenario.caseId === caseId,
        ),
        `${backend} is missing ${caseId}`,
      );
    }
  }
});

test('the parity corpus contains one scenario per backend for every parity key', () => {
  /** @type {Map<string, Set<string>>} */
  const byKey = new Map();
  for (const scenario of catalog.scenarios) {
    if (scenario.parityKey === undefined) {
      continue;
    }
    const backends = byKey.get(scenario.parityKey) ?? new Set();
    backends.add(scenario.backend);
    byKey.set(scenario.parityKey, backends);
  }
  assert.ok(byKey.size >= 10);
  for (const [key, backends] of byKey) {
    assert.deepEqual([...backends].sort(), ['quickjs', 'wasmtime'], `parity key ${key}`);
  }
});

test('scenario limit overrides stay inside the frozen manifest bounds', () => {
  /** @type {Record<string, readonly [number, number]>} */
  const bounds = {
    memoryBytes: [1, 536870912],
    initTimeoutMs: [1, 10000],
    callTimeoutMs: [1, 60000],
    fuelPerCall: [1, 1000000000],
    maxInflightHostCalls: [1, 64],
  };
  for (const scenario of catalog.scenarios) {
    for (const [key, value] of Object.entries(scenario.limits ?? {})) {
      assert.ok(key in bounds, `${scenario.id} overrides unknown limit ${key}`);
      const [minimum, maximum] = bounds[key];
      assert.equal(Number.isSafeInteger(value), true, `${scenario.id}.${key} must be an integer`);
      assert.ok(value >= minimum && value <= maximum, `${scenario.id}.${key} is out of range`);
    }
  }
});

test('the frozen kernel contract and package manifest record the exact runtime pins', () => {
  const adr = readFileSync(
    new URL('../../docs/adr/0004-kernel-runtime-and-supply-chain.md', import.meta.url),
    'utf8',
  );
  const spec = readFileSync(new URL('../../docs/kernel-runtime-spec.md', import.meta.url), 'utf8');
  const packageJson = JSON.parse(
    readFileSync(new URL('../../package.json', import.meta.url), 'utf8'),
  );
  assert.equal(packageJson.dependencies['quickjs-emscripten-core'], '0.32.0');
  assert.equal(packageJson.dependencies['@jitl/quickjs-wasmfile-release-sync'], '0.32.0');
  assert.equal(packageJson.dependencies['quickjs-wasi'], '3.7.1');
  assert.equal(packageJson.dependencies.wasmtime, undefined);
  assert.match(adr, /quickjs-emscripten-core\s+0\.32\.0/);
  assert.match(adr, /@jitl\/quickjs-wasmfile-release-sync\s+0\.32\.0/);
  assert.match(adr, /wasmtime\s+51\.0\.1/);
  assert.match(adr, /105c3bed22d457e43e3d1c3c1c6959fda62a8fe06f0fc8a985303c3a2be72232/);
  assert.match(adr, /GHSA-pv4f-cfmc-gph7/);
  assert.match(spec, /INV-KRN-001/);
  assert.match(spec, /Compatibility with arbitrary JavaScript plugins/);
});
