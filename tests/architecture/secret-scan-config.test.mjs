/**
 * Guard the narrow secret-scan configuration.
 *
 * `.env.example` exists so local fixtures have a documented placeholder. The
 * Gitleaks allowlist in `.gitleaks.toml` permits exactly that tracked dummy
 * value and nothing else. These tests fail if the exception is widened, if a
 * second path is added, or if the pre-commit/CI scanners drift off pinned
 * references, so the exception cannot silently cover a real credential.
 */

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

const gitleaksToml = readFileSync(
  fileURLToPath(new URL('../../.gitleaks.toml', import.meta.url)),
  'utf8',
);
const envExample = readFileSync(
  fileURLToPath(new URL('../../.env.example', import.meta.url)),
  'utf8',
);
const preCommitConfig = readFileSync(
  fileURLToPath(new URL('../../.pre-commit-config.yaml', import.meta.url)),
  'utf8',
);
const secretScanWorkflow = readFileSync(
  fileURLToPath(new URL('../../.github/workflows/secret-scan.yml', import.meta.url)),
  'utf8',
);

/**
 * Extract the single TOML literal-string entry from `key = ['''...''']`.
 *
 * @param {string} text
 * @param {string} key
 * @returns {string | null}
 */
function extractTomlStringEntry(text, key) {
  const match = new RegExp(`${key}\\s*=\\s*\\[\\s*'''([^']+)'''\\s*\\]`).exec(text);
  return match === null ? null : match[1];
}

test('the gitleaks allowlist contains exactly one path and one regex', () => {
  assert.equal((gitleaksToml.match(/paths\s*=/g) ?? []).length, 1);
  assert.equal((gitleaksToml.match(/regexes\s*=/g) ?? []).length, 1);
  assert.equal(extractTomlStringEntry(gitleaksToml, 'paths'), '^\\.env\\.example$');
  assert.equal(
    extractTomlStringEntry(gitleaksToml, 'regexes'),
    'MEMBRANE_TEST_CREDENTIAL=replace-with-local-dummy-value',
  );
});

test('the allowlisted path regex matches only .env.example', () => {
  const entry = extractTomlStringEntry(gitleaksToml, 'paths');
  assert.ok(entry !== null, 'the allowlist must declare exactly one path pattern');
  const pattern = new RegExp(entry);
  assert.equal(pattern.test('.env.example'), true);
  for (const candidate of [
    '.env',
    '.env.local',
    'config/.env.example',
    '.env.example.bak',
    'sub/.env.example',
  ]) {
    assert.equal(pattern.test(candidate), false, `allowlist must not match ${candidate}`);
  }
});

test('.env.example carries only the tracked dummy placeholder', () => {
  const contentLines = envExample
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => line.length > 0 && !line.startsWith('#'));
  assert.deepEqual(contentLines, ['MEMBRANE_TEST_CREDENTIAL=replace-with-local-dummy-value']);
});

test('the allowlist regex matches the tracked placeholder and nothing richer', () => {
  const entry = extractTomlStringEntry(gitleaksToml, 'regexes');
  assert.ok(entry !== null, 'the allowlist must declare exactly one regex');
  const pattern = new RegExp(entry);
  assert.equal(pattern.test('MEMBRANE_TEST_CREDENTIAL=replace-with-local-dummy-value'), true);
  for (const candidate of [
    'MEMBRANE_TEST_CREDENTIAL=sk-live-0123456789abcdef',
    'MEMBRANE_TEST_CREDENTIAL=hunter2',
    'OTHER_SECRET=replace-with-local-dummy-value',
  ]) {
    assert.equal(pattern.test(candidate), false, `allowlist must not match ${candidate}`);
  }
});

test('pre-commit pins gitleaks to a full commit SHA and the CI workflow pins the same', () => {
  // A floating tag or branch here would let the scanner change without review.
  assert.match(preCommitConfig, /rev: [0-9a-f]{40}(?:\s*#.*)?\n/);
  assert.doesNotMatch(preCommitConfig, /rev:\s*v?\d+\.\d+(\.\d+)?\s*$/m);
  assert.match(secretScanWorkflow, /gitleaks\/gitleaks-action@[0-9a-f]{40}/);
  assert.doesNotMatch(secretScanWorkflow, /gitleaks\/gitleaks-action@(v|master|main|latest)/);
  assert.match(secretScanWorkflow, /GITLEAKS_CONFIG:\s*\.gitleaks\.toml/);
});
