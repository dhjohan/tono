/**
 * Shared secret-reference leaf guard.
 *
 * The placeholder/header/secret-ref grammar is consumed by the manifest schema,
 * the guest SDK, and the host policy proxy. It must stay a dependency leaf with
 * no IO, no stage knowledge, and no resolution behavior.
 */

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

import {
  isSecretPlaceholder,
  parseSecretPlaceholder,
  SECRET_HEADER_NAME_PATTERN,
  SECRET_PLACEHOLDER_PREFIX,
  SECRET_REF_PATTERN,
  secretPlaceholder,
} from '../../src/membrane/secret-reference.mjs';

const CANARY_VALUE = 'material-that-must-never-be-a-reference';

/**
 * @param {string} relativePath
 * @returns {string}
 */
function read(relativePath) {
  return readFileSync(fileURLToPath(new URL(relativePath, import.meta.url)), 'utf8');
}

/**
 * @param {string} source
 * @returns {string}
 */
function stripComments(source) {
  return source.replace(/\/\*[\s\S]*?\*\//g, ' ').replace(/(^|[^:])\/\/[^\n]*/g, '$1');
}

test('the secret-reference module is a dependency leaf with no IO or stage knowledge', () => {
  const source = stripComments(read('../../src/membrane/secret-reference.mjs'));
  for (const forbidden of [
    'import ',
    'require(',
    'eval(',
    'new Function',
    'fetch(',
    'process.',
    'node:',
    'Date.now',
    'setTimeout(',
  ]) {
    assert.equal(source.includes(forbidden), false, `must not contain ${forbidden}`);
  }
});

test('the placeholder and reference grammars are closed and non-resolving', () => {
  assert.equal(SECRET_PLACEHOLDER_PREFIX, '$SECRET:');
  assert.equal(secretPlaceholder('EXAMPLE_TOKEN'), '$SECRET:EXAMPLE_TOKEN');
  assert.equal(parseSecretPlaceholder('$SECRET:EXAMPLE_TOKEN'), 'EXAMPLE_TOKEN');
  assert.equal(parseSecretPlaceholder('$SECRET:lowercase'), null);
  assert.equal(parseSecretPlaceholder('$SECRET:BAD-REF'), null);
  assert.equal(parseSecretPlaceholder('$SECRET:'), null);
  assert.equal(parseSecretPlaceholder('EXAMPLE_TOKEN'), null);
  assert.equal(isSecretPlaceholder('$SECRET:A_0'), true);
  assert.equal(isSecretPlaceholder('EXAMPLE_TOKEN'), false);
  assert.equal(SECRET_REF_PATTERN.test('A'), true);
  assert.equal(SECRET_REF_PATTERN.test('_A'), false);
  assert.equal(SECRET_REF_PATTERN.test('A-REF'), false);
  assert.equal(SECRET_HEADER_NAME_PATTERN.test('Authorization'), true);
  assert.equal(SECRET_HEADER_NAME_PATTERN.test('x-api-key'), true);
  assert.equal(SECRET_HEADER_NAME_PATTERN.test('Bad Header'), false);
  assert.equal(SECRET_HEADER_NAME_PATTERN.test('Header:Value'), false);
  assert.throws(() => secretPlaceholder('lowercase'), TypeError);
  assert.throws(() => secretPlaceholder(CANARY_VALUE), TypeError);
});
