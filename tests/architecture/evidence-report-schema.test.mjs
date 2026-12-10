import assert from 'node:assert/strict';
import test from 'node:test';

import {
  createEvidenceReport,
  EVIDENCE_LAUNCH_MODES,
  EVIDENCE_REPORT_SCHEMA_VERSION,
  EVIDENCE_STATUSES,
} from '../../src/bootstrap/evidence-report.mjs';
import { MembraneBootstrapError } from '../../src/bootstrap/membrane-pi.mjs';

const VALID_DIGEST = '0123456789abcdef'.repeat(4);

const ALL_FIELDS = [
  'schemaVersion',
  'generatedAtUtc',
  'component',
  'hostPackage',
  'hostVersion',
  'nodeVersion',
  'os',
  'architecture',
  'caseId',
  'launchMode',
  'status',
  'expectedResult',
  'actualResult',
  'traceReference',
  'pluginTier',
  'manifestDigest',
  'lockDigest',
  'pluginDigest',
  'configurationDigest',
  'adapterDigest',
  'trapReason',
  'quarantineReason',
  'failureDiagnostic',
  'notRunReason',
  'capabilityDecisionIds',
];

const REQUIRED_INPUT_FIELDS = [
  'schemaVersion',
  'component',
  'hostPackage',
  'hostVersion',
  'caseId',
  'launchMode',
  'status',
  'expectedResult',
  'actualResult',
  'traceReference',
];

const DIGEST_FIELDS = [
  'manifestDigest',
  'lockDigest',
  'pluginDigest',
  'configurationDigest',
  'adapterDigest',
];

/**
 * @param {Record<string, unknown>} [overrides]
 * @returns {Record<string, unknown>}
 */
function validInput(overrides = {}) {
  return {
    schemaVersion: EVIDENCE_REPORT_SCHEMA_VERSION,
    component: 'bootstrap-direct',
    hostPackage: '@earendil-works/pi-coding-agent',
    hostVersion: '1.8.0',
    caseId: 'PI-DIRECT-CLI',
    launchMode: 'direct',
    status: 'pass',
    expectedResult: 'direct canary executes (host_spawn + canary_import + canary_factory)',
    actualResult: 'exitCode=0 hostSpawn=true canaryImport=true canaryFactory=true',
    traceReference: 'reports/bootstrap/raw/pi-direct-cli-example.jsonl',
    ...overrides,
  };
}

/**
 * Assert that building a report from `input` fails closed with a structured
 * `MembraneBootstrapError` at the `evidence-report` stage.
 *
 * @param {unknown} input
 */
function assertEvidenceFailure(input) {
  assert.throws(
    () => createEvidenceReport(input),
    (error) => {
      assert.ok(
        error instanceof MembraneBootstrapError,
        `expected a MembraneBootstrapError, got ${String(error)}`,
      );
      assert.equal(error.diagnostic.membrane, 'bootstrap-fail');
      assert.equal(error.diagnostic.stage, 'evidence-report');
      assert.ok(error.diagnostic.expected.length > 0, 'diagnostic expected must be non-empty');
      assert.ok(error.diagnostic.actual.length > 0, 'diagnostic actual must be non-empty');
      return true;
    },
  );
}

test('frozen enumerations match the contract', () => {
  assert.equal(EVIDENCE_REPORT_SCHEMA_VERSION, 1);
  assert.deepEqual([...EVIDENCE_STATUSES], ['pass', 'fail', 'not-run', 'unsupported']);
  assert.deepEqual([...EVIDENCE_LAUNCH_MODES], ['direct', 'managed']);
  assert.ok(Object.isFrozen(EVIDENCE_STATUSES));
  assert.ok(Object.isFrozen(EVIDENCE_LAUNCH_MODES));
});

test('a fully valid input returns a frozen report containing every documented field', () => {
  const report = createEvidenceReport(validInput());

  assert.deepEqual(Object.keys(report).sort(), [...ALL_FIELDS].sort());
  assert.equal(report.schemaVersion, EVIDENCE_REPORT_SCHEMA_VERSION);
  assert.equal(report.component, 'bootstrap-direct');
  assert.equal(report.hostPackage, '@earendil-works/pi-coding-agent');
  assert.equal(report.hostVersion, '1.8.0');
  assert.equal(report.caseId, 'PI-DIRECT-CLI');
  assert.equal(report.launchMode, 'direct');
  assert.equal(report.status, 'pass');
  assert.equal(report.expectedResult.length > 0, true);
  assert.equal(report.actualResult.length > 0, true);
  assert.equal(report.traceReference, 'reports/bootstrap/raw/pi-direct-cli-example.jsonl');
  assert.equal(report.pluginTier, null);
  assert.equal(report.adapterDigest, null);
  assert.equal(report.failureDiagnostic, null);
  assert.equal(report.notRunReason, null);
  assert.deepEqual(report.capabilityDecisionIds, []);
  assert.ok(Object.isFrozen(report));
});

test('explicit-null-allowed fields accept null or correctly typed values', () => {
  const report = createEvidenceReport(
    validInput({
      status: 'fail',
      pluginTier: 2,
      manifestDigest: VALID_DIGEST,
      lockDigest: VALID_DIGEST,
      pluginDigest: VALID_DIGEST,
      configurationDigest: VALID_DIGEST,
      adapterDigest: VALID_DIGEST,
      trapReason: 'fuel exhausted',
      quarantineReason: 'rate limit strikes',
      failureDiagnostic: {
        membrane: 'bootstrap-fail',
        stage: 'adapter-digest',
        expected: 'trusted digest',
        actual: 'tampered digest',
      },
      capabilityDecisionIds: ['decision-1', 'decision-2'],
    }),
  );

  assert.equal(report.status, 'fail');
  assert.equal(report.pluginTier, 2);
  assert.equal(report.manifestDigest, VALID_DIGEST);
  assert.equal(report.adapterDigest, VALID_DIGEST);
  assert.equal(report.trapReason, 'fuel exhausted');
  assert.equal(report.quarantineReason, 'rate limit strikes');
  assert.deepEqual(report.capabilityDecisionIds, ['decision-1', 'decision-2']);
  assert.ok(report.failureDiagnostic !== null);
  assert.equal(report.failureDiagnostic.membrane, 'bootstrap-fail');
});

test('status not-run with a non-null notRunReason passes', () => {
  const report = createEvidenceReport(
    validInput({ status: 'not-run', notRunReason: 'implementation gate not passed' }),
  );

  assert.equal(report.status, 'not-run');
  assert.equal(report.notRunReason, 'implementation gate not passed');
});

test('status not-run with a null notRunReason fails', () => {
  assertEvidenceFailure(validInput({ status: 'not-run', notRunReason: null }));
  assertEvidenceFailure(validInput({ status: 'not-run' }));
});

test('any other status with a non-null notRunReason fails', () => {
  for (const status of ['pass', 'fail', 'unsupported']) {
    assertEvidenceFailure(validInput({ status, notRunReason: 'must be null here' }));
  }
});

test('unknown status and unknown launchMode fail', () => {
  assertEvidenceFailure(validInput({ status: 'skipped' }));
  assertEvidenceFailure(validInput({ status: '' }));
  assertEvidenceFailure(validInput({ launchMode: 'wrapper' }));
});

test('missing or empty required fields fail closed', () => {
  for (const field of REQUIRED_INPUT_FIELDS) {
    const missing = validInput();
    delete missing[field];
    assertEvidenceFailure(missing);

    assertEvidenceFailure(validInput({ [field]: '' }));
  }
});

test('non-object input fails closed', () => {
  assertEvidenceFailure(null);
  assertEvidenceFailure(undefined);
  assertEvidenceFailure('report');
  assertEvidenceFailure(42);
  assertEvidenceFailure([]);
});

test('a wrong schemaVersion fails', () => {
  assertEvidenceFailure(validInput({ schemaVersion: 2 }));
  assertEvidenceFailure(validInput({ schemaVersion: '1' }));
});

test('an invalid generatedAtUtc fails', () => {
  assertEvidenceFailure(validInput({ generatedAtUtc: 'not-a-date' }));
  assertEvidenceFailure(validInput({ generatedAtUtc: '' }));
});

test('capabilityDecisionIds must be an array of strings', () => {
  assertEvidenceFailure(validInput({ capabilityDecisionIds: 'decision-1' }));
  assertEvidenceFailure(validInput({ capabilityDecisionIds: { 0: 'decision-1' } }));
  assertEvidenceFailure(validInput({ capabilityDecisionIds: ['ok', 42] }));
  assertEvidenceFailure(validInput({ capabilityDecisionIds: [null] }));
  assertEvidenceFailure(validInput({ capabilityDecisionIds: [''] }));

  const report = createEvidenceReport(validInput({ capabilityDecisionIds: ['only'] }));
  assert.deepEqual(report.capabilityDecisionIds, ['only']);
});

test('malformed digests fail while null passes', () => {
  for (const field of DIGEST_FIELDS) {
    assertEvidenceFailure(validInput({ [field]: VALID_DIGEST.toUpperCase() }));
    assertEvidenceFailure(validInput({ [field]: 'a'.repeat(63) }));
    assertEvidenceFailure(validInput({ [field]: 'z'.repeat(64) }));
    assertEvidenceFailure(validInput({ [field]: 64 }));

    const report = createEvidenceReport(validInput({ [field]: null }));
    const fields = /** @type {Record<string, unknown>} */ (report);
    assert.equal(fields[field], null);
  }

  const report = createEvidenceReport(validInput({ adapterDigest: VALID_DIGEST }));
  assert.equal(report.adapterDigest, VALID_DIGEST);
});

test('pluginTier must be a non-negative integer or null', () => {
  assertEvidenceFailure(validInput({ pluginTier: 1.5 }));
  assertEvidenceFailure(validInput({ pluginTier: -1 }));
  assertEvidenceFailure(validInput({ pluginTier: '2' }));

  assert.equal(createEvidenceReport(validInput({ pluginTier: 0 })).pluginTier, 0);
  assert.equal(createEvidenceReport(validInput({ pluginTier: null })).pluginTier, null);
});

test('failureDiagnostic must be a plain object with membrane bootstrap-fail', () => {
  assertEvidenceFailure(validInput({ failureDiagnostic: {} }));
  assertEvidenceFailure(validInput({ failureDiagnostic: { membrane: 'other' } }));
  assertEvidenceFailure(validInput({ failureDiagnostic: ['bootstrap-fail'] }));
  assertEvidenceFailure(validInput({ failureDiagnostic: 'bootstrap-fail' }));
  assert.equal(
    createEvidenceReport(validInput({ failureDiagnostic: null })).failureDiagnostic,
    null,
  );
});

test('trapReason and quarantineReason must be non-empty strings or null', () => {
  assertEvidenceFailure(validInput({ trapReason: '' }));
  assertEvidenceFailure(validInput({ quarantineReason: 7 }));
  assert.equal(createEvidenceReport(validInput({ trapReason: null })).trapReason, null);
  assert.equal(
    createEvidenceReport(validInput({ quarantineReason: 'flood' })).quarantineReason,
    'flood',
  );
});

test('os, architecture, nodeVersion, and generatedAtUtc default from process and Date', () => {
  const before = Date.now();
  const report = createEvidenceReport(validInput());
  const after = Date.now();

  assert.equal(report.os, process.platform);
  assert.equal(report.architecture, process.arch);
  assert.equal(report.nodeVersion, process.versions.node);

  const parsed = Date.parse(report.generatedAtUtc);
  assert.ok(!Number.isNaN(parsed), 'generatedAtUtc must be a parseable date-time');
  assert.ok(parsed >= before && parsed <= after, 'generatedAtUtc must come from Date.now');

  const custom = createEvidenceReport(
    validInput({
      os: 'linux',
      architecture: 'arm64',
      nodeVersion: '22.19.0',
      generatedAtUtc: '2026-01-01T00:00:00.000Z',
    }),
  );
  assert.equal(custom.os, 'linux');
  assert.equal(custom.architecture, 'arm64');
  assert.equal(custom.nodeVersion, '22.19.0');
  assert.equal(custom.generatedAtUtc, '2026-01-01T00:00:00.000Z');
});

test('the returned report is deeply frozen', () => {
  const report = createEvidenceReport(
    validInput({
      status: 'fail',
      failureDiagnostic: {
        membrane: 'bootstrap-fail',
        stage: 'adapter-digest',
        expected: 'e',
        actual: 'a',
      },
      capabilityDecisionIds: ['decision-1'],
    }),
  );

  assert.ok(Object.isFrozen(report), 'top-level report must be frozen');
  assert.ok(Object.isFrozen(report.capabilityDecisionIds), 'capabilityDecisionIds must be frozen');
  assert.ok(report.failureDiagnostic !== null);
  assert.ok(Object.isFrozen(report.failureDiagnostic), 'failureDiagnostic must be frozen');

  assert.throws(() => {
    report.status = 'pass';
  }, TypeError);
  assert.throws(() => {
    report.capabilityDecisionIds.push('decision-2');
  }, TypeError);
});
