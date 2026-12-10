import assert from 'node:assert/strict';
import test from 'node:test';

import {
  REJECTION_CASES,
  evaluateRejectionEvidence,
} from '../../scripts/bootstrap/protected-run.mjs';

/** @typedef {import('../../scripts/bootstrap/protected-run.mjs').RejectionCase} RejectionCase */
/** @typedef {import('../../scripts/bootstrap/protected-run.mjs').RejectionEvidenceInput} RejectionEvidenceInput */

/**
 * Build the evidence input for a clean, expected rejection of one case.
 *
 * @param {RejectionCase} caseDefinition
 * @param {Partial<RejectionEvidenceInput>} [overrides]
 * @returns {RejectionEvidenceInput}
 */
function cleanRejectionInput(caseDefinition, overrides = {}) {
  return {
    case: caseDefinition,
    wrapperResult: { status: 2, error: null },
    diagnostic: {
      membrane: 'bootstrap-fail',
      stage: caseDefinition.expectedStage,
      expected: 'trusted wrapper-owned value',
      actual: 'caller-controlled value',
    },
    traceRecords: [],
    ...overrides,
  };
}

/**
 * @param {string} eventType
 * @returns {{ eventType: string, identity: string }}
 */
function traceRecord(eventType) {
  return { eventType, identity: 'membrane-pi' };
}

test('every rejection case declares a non-empty expected stage', () => {
  assert.equal(REJECTION_CASES.length, 9);
  for (const caseDefinition of REJECTION_CASES) {
    assert.equal(
      typeof caseDefinition.expectedStage,
      'string',
      `${caseDefinition.id} expectedStage must be a string`,
    );
    assert.ok(
      caseDefinition.expectedStage.length > 0,
      `${caseDefinition.id} expectedStage must be non-empty`,
    );
  }
});

test('rejection case IDs are unique', () => {
  const ids = REJECTION_CASES.map((caseDefinition) => caseDefinition.id);
  assert.equal(new Set(ids).size, ids.length, `duplicate case IDs: ${ids.join(', ')}`);
});

test('rejection cases map to their exact expected stages', () => {
  const expectedStages = {
    'PI-REJECT-PACKAGE-COMMAND': 'wrapper-arguments',
    'PI-REJECT-EXTENSION-ARGUMENT': 'wrapper-arguments',
    'PI-REJECT-AGENT-DIR': 'wrapper-arguments',
    'PI-REJECT-UNKNOWN-FLAG': 'wrapper-arguments',
    'PI-REJECT-WRONG-HOST-VERSION': 'host-version',
    'PI-REJECT-ADAPTER-TAMPER': 'adapter-digest',
    'PI-REJECT-ENVIRONMENT-OVERRIDE': 'environment-forbidden',
    'PI-REJECT-INVALID-METADATA': 'adapter-protocol',
    'PI-REJECT-MISSING-CONFIG': 'wrapper-arguments',
  };

  assert.deepEqual(
    Object.fromEntries(
      REJECTION_CASES.map((caseDefinition) => [caseDefinition.id, caseDefinition.expectedStage]),
    ),
    expectedStages,
  );
});

test('evaluation passes for a clean expected rejection with zero trace events', () => {
  for (const caseDefinition of REJECTION_CASES) {
    const result = evaluateRejectionEvidence(cleanRejectionInput(caseDefinition));
    assert.equal(
      result.status,
      'pass',
      `${caseDefinition.id} should pass: ${result.failureReason}`,
    );
  }
});

test('evaluation fails when the diagnostic stage does not equal the expected stage', () => {
  const caseDefinition = REJECTION_CASES.find((entry) => entry.expectedStage === 'host-version');
  assert.ok(caseDefinition);
  const input = cleanRejectionInput(caseDefinition, {
    diagnostic: {
      membrane: 'bootstrap-fail',
      stage: 'wrapper-arguments',
      expected: 'trusted wrapper-owned value',
      actual: 'caller-controlled value',
    },
  });

  const result = evaluateRejectionEvidence(input);

  assert.equal(result.status, 'fail');
  assert.match(result.failureReason, /stage/);
  assert.match(result.failureReason, /host-version/);
});

test('evaluation fails when the wrapper exit code is zero', () => {
  const caseDefinition = REJECTION_CASES[0];
  const result = evaluateRejectionEvidence(
    cleanRejectionInput(caseDefinition, { wrapperResult: { status: 0, error: null } }),
  );

  assert.equal(result.status, 'fail');
  assert.match(result.failureReason, /non-zero exit/);
});

test('evaluation fails when the wrapper reports a spawn or timeout error', () => {
  const caseDefinition = REJECTION_CASES[0];
  const result = evaluateRejectionEvidence(
    cleanRejectionInput(caseDefinition, {
      wrapperResult: { status: 1, error: { code: 'ETIMEDOUT' } },
    }),
  );

  assert.equal(result.status, 'fail');
  assert.match(result.failureReason, /ETIMEDOUT/);
});

test('evaluation fails when a host_spawn trace event exists', () => {
  const caseDefinition = REJECTION_CASES[0];
  const result = evaluateRejectionEvidence(
    cleanRejectionInput(caseDefinition, { traceRecords: [traceRecord('host_spawn')] }),
  );

  assert.equal(result.status, 'fail');
  assert.match(result.failureReason, /host_spawn/);
});

test('evaluation fails when an adapter_import trace event exists', () => {
  const caseDefinition = REJECTION_CASES[0];
  const result = evaluateRejectionEvidence(
    cleanRejectionInput(caseDefinition, { traceRecords: [traceRecord('adapter_import')] }),
  );

  assert.equal(result.status, 'fail');
  assert.match(result.failureReason, /adapter_import/);
});

test('evaluation fails when canary or plugin trace events exist', () => {
  const caseDefinition = REJECTION_CASES[0];
  for (const eventType of ['canary_import', 'canary_factory', 'plugin_mount']) {
    const result = evaluateRejectionEvidence(
      cleanRejectionInput(caseDefinition, { traceRecords: [traceRecord(eventType)] }),
    );

    assert.equal(result.status, 'fail', `${eventType} must fail the evaluation`);
    assert.match(result.failureReason, new RegExp(eventType));
  }
});

test('evaluation fails when the diagnostic is missing required fields', () => {
  const caseDefinition = REJECTION_CASES[0];
  const brokenDiagnostics = [
    null,
    undefined,
    'bootstrap-fail',
    { stage: caseDefinition.expectedStage, expected: 'a', actual: 'b' },
    { membrane: 'bootstrap-fail', expected: 'a', actual: 'b' },
    { membrane: 'bootstrap-fail', stage: caseDefinition.expectedStage, actual: 'b' },
    { membrane: 'bootstrap-fail', stage: caseDefinition.expectedStage, expected: 'a' },
    { membrane: 'bootstrap-fail', stage: caseDefinition.expectedStage, expected: 1, actual: 'b' },
    {
      membrane: 'bootstrap-fail',
      stage: caseDefinition.expectedStage,
      expected: 'a',
      actual: null,
    },
  ];

  for (const diagnostic of brokenDiagnostics) {
    const result = evaluateRejectionEvidence(cleanRejectionInput(caseDefinition, { diagnostic }));
    assert.equal(result.status, 'fail', `diagnostic ${JSON.stringify(diagnostic)} must fail`);
    assert.ok(result.failureReason.length > 0);
  }
});

test('failureReason is a non-empty string for every failing evaluation', () => {
  const caseDefinition = REJECTION_CASES[0];
  const failingInputs = [
    cleanRejectionInput(caseDefinition, { wrapperResult: { status: 0, error: null } }),
    cleanRejectionInput(caseDefinition, {
      wrapperResult: { status: 1, error: { code: 'ETIMEDOUT' } },
    }),
    cleanRejectionInput(caseDefinition, {
      wrapperResult: { status: null, error: { code: 'ENOENT' } },
    }),
    cleanRejectionInput(caseDefinition, { diagnostic: null }),
    cleanRejectionInput(caseDefinition, {
      diagnostic: {
        membrane: 'bootstrap-fail',
        stage: 'adapter-digest',
        expected: 'a',
        actual: 'b',
      },
    }),
    cleanRejectionInput(caseDefinition, { traceRecords: [traceRecord('host_spawn')] }),
    cleanRejectionInput(caseDefinition, { traceRecords: [traceRecord('adapter_import')] }),
    cleanRejectionInput(caseDefinition, { traceRecords: [traceRecord('canary_import')] }),
    cleanRejectionInput(caseDefinition, { traceRecords: [traceRecord('canary_factory')] }),
    cleanRejectionInput(caseDefinition, { traceRecords: [traceRecord('plugin_mount')] }),
  ];

  for (const input of failingInputs) {
    const result = evaluateRejectionEvidence(input);
    assert.equal(result.status, 'fail');
    assert.equal(typeof result.failureReason, 'string');
    assert.ok(result.failureReason.length > 0, 'failureReason must be non-empty on failure');
  }
});
