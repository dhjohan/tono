/**
 * Structural completeness guard for the frozen host-policy case matrix.
 *
 * This guard compares the case IDs in `docs/bootstrap-verification-contract.md`
 * with executable `test('MI-POL-xxx: ...')` declarations. It proves only that
 * the frozen case IDs are present exactly once and are not skipped or todo; the
 * behavioral evidence lives in the referenced tests themselves.
 */

import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

const CONTRACT_PATH = '../../docs/bootstrap-verification-contract.md';
const POLICY_TEST_DIRECTORY = '../../tests/membrane/';
const EXPECTED_CASE_FILES = new Map([
  ['MI-POL-001', 'policy-foundation.test.mjs'],
  ['MI-POL-002', 'policy-foundation.test.mjs'],
  ['MI-POL-003', 'policy-foundation.test.mjs'],
  ['MI-POL-004', 'policy-foundation.test.mjs'],
  ['MI-POL-005', 'policy-foundation.test.mjs'],
  ['MI-POL-006', 'policy-circuit-breaker.test.mjs'],
  ['MI-POL-007', 'policy-ui-frame.test.mjs'],
  ['MI-POL-008', 'policy-secret-proxy.test.mjs'],
  ['MI-POL-009', 'policy-egress-firewall.test.mjs'],
  ['MI-POL-010', 'policy-decision-journal.test.mjs'],
]);

/**
 * @param {string} relativePath
 * @returns {string}
 */
function read(relativePath) {
  return readFileSync(fileURLToPath(new URL(relativePath, import.meta.url)), 'utf8');
}

/**
 * @param {string} source
 * @returns {string[]}
 */
function executableCaseIds(source) {
  return [...source.matchAll(/\btest\(\s*['"](MI-POL-\d{3})\s*:/g)].map((match) => match[1]);
}

test('every frozen MI-POL case ID has exactly one executable test declaration', () => {
  const contract = read(CONTRACT_PATH);
  const hostPolicySection = contract.slice(contract.indexOf('## Host policy cases'));
  const frozenIds = [...new Set(hostPolicySection.match(/MI-POL-\d{3}/g) ?? [])].sort();
  assert.deepEqual(
    frozenIds,
    Array.from({ length: 10 }, (_, index) => `MI-POL-${String(index + 1).padStart(3, '0')}`),
  );

  const policyDir = fileURLToPath(new URL(POLICY_TEST_DIRECTORY, import.meta.url));
  const files = readdirSync(policyDir)
    .filter((name) => name.startsWith('policy-') && name.endsWith('.test.mjs'))
    .sort();
  /** @type {Map<string, string[]>} */
  const declarations = new Map();

  for (const file of files) {
    const source = read(`${POLICY_TEST_DIRECTORY}${file}`);
    assert.equal(
      /\btest\.(?:skip|todo)\s*\(/.test(source),
      false,
      `${file} must not skip or defer a host-policy case`,
    );
    for (const caseId of executableCaseIds(source)) {
      const declarationsForCase = declarations.get(caseId) ?? [];
      declarationsForCase.push(file);
      declarations.set(caseId, declarationsForCase);
    }
  }

  assert.deepEqual([...declarations.keys()].sort(), frozenIds);
  for (const caseId of frozenIds) {
    const filesForCase = declarations.get(caseId) ?? [];
    assert.deepEqual(
      filesForCase,
      [EXPECTED_CASE_FILES.get(caseId)],
      `${caseId} must have exactly one declaration in its assigned test file`,
    );
  }
});

test('the case-matrix map covers every frozen case and every declaration is in a policy test file', () => {
  assert.equal(EXPECTED_CASE_FILES.size, 10);
  for (const [caseId, file] of EXPECTED_CASE_FILES) {
    const source = read(`${POLICY_TEST_DIRECTORY}${file}`);
    assert.ok(
      executableCaseIds(source).includes(caseId),
      `${file} must declare ${caseId} in an executable test`,
    );
  }
});
