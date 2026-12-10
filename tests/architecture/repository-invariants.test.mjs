import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

const membraneSourceDir = fileURLToPath(new URL('../../src/membrane/', import.meta.url));

/**
 * Recursively collect `.mjs` files under a directory.
 *
 * @param {string} directory
 * @returns {string[]}
 */
function collectModuleFiles(directory) {
  /** @type {string[]} */
  const files = [];
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    const path = `${directory}${entry.name}${entry.isDirectory() ? '/' : ''}`;
    if (entry.isDirectory()) {
      files.push(...collectModuleFiles(path));
    } else if (entry.name.endsWith('.mjs')) {
      files.push(path);
    }
  }
  return files;
}

/**
 * Remove comments so source scans evaluate code, not prose about code.
 *
 * @param {string} source
 * @returns {string}
 */
function stripComments(source) {
  return source.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:])\/\/[^\n]*/g, '$1');
}

test('membrane schema modules do not use suppressions', () => {
  for (const file of collectModuleFiles(membraneSourceDir)) {
    const source = stripComments(readFileSync(file, 'utf8'));
    assert.equal(
      source.includes('eslint-disable'),
      false,
      `${file} contains an eslint suppression`,
    );
    assert.equal(source.includes('@ts-ignore'), false, `${file} contains @ts-ignore`);
    assert.equal(source.includes('@ts-expect-error'), false, `${file} contains @ts-expect-error`);
  }
});

test('membrane schema modules do not use raw JSON parsing', () => {
  for (const file of collectModuleFiles(membraneSourceDir)) {
    const source = stripComments(readFileSync(file, 'utf8'));
    assert.equal(/\bJSON\s*\.\s*parse\s*\(/.test(source), false, `${file} uses raw JSON.parse`);
  }
});

test('membrane schema modules do not use in-process isolation primitives', () => {
  const forbiddenImports = [
    'node:vm',
    'node:worker_threads',
    'node:child_process',
    'node:module',
    'node:process',
  ];
  for (const file of collectModuleFiles(membraneSourceDir)) {
    const source = stripComments(readFileSync(file, 'utf8'));
    for (const forbiddenImport of forbiddenImports) {
      assert.equal(source.includes(forbiddenImport), false, `${file} imports ${forbiddenImport}`);
    }
    assert.equal(/\beval\s*\(/.test(source), false, `${file} uses eval`);
    assert.equal(/\bnew\s+Function\s*\(/.test(source), false, `${file} uses new Function`);
    assert.equal(/\brequire\s*\(/.test(source), false, `${file} uses require`);
  }
});
