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

/**
 * Recursively collect every first-party `.mjs` source file that may carry a
 * suppression directive. Fixtures, dependencies, ignored local state, and raw
 * generated evidence are outside the trust boundary this guard enforces.
 *
 * @returns {string[]}
 */
function collectFirstPartyModuleFiles() {
  const firstPartyDirectories = [
    fileURLToPath(new URL('../../src/', import.meta.url)),
    fileURLToPath(new URL('../../scripts/', import.meta.url)),
    fileURLToPath(new URL('../../tests/', import.meta.url)),
  ];

  return firstPartyDirectories
    .flatMap((directory) => collectModuleFiles(directory))
    .map((file) => file.replace(/\\/g, '/'))
    .sort();
}

/**
 * Suppression directives are comments, so this guard deliberately inspects raw
 * source text. The tokens are assembled at runtime so this test cannot trip its
 * own scanner.
 */
const SUPPRESSION_TOKENS = new Set([
  ['eslint', '-disable'].join(''),
  ['@ts', '-ignore'].join(''),
  ['@ts', '-expect', '-error'].join(''),
  ['@ts', '-nocheck'].join(''),
]);

/**
 * @param {string} source
 * @returns {boolean}
 */
function hasSuppressionDirective(source) {
  for (const token of SUPPRESSION_TOKENS) {
    if (source.includes(token)) {
      return true;
    }
  }
  return false;
}

test('first-party sources do not use raw suppression directives', () => {
  for (const file of collectFirstPartyModuleFiles()) {
    const source = readFileSync(file, 'utf8');

    assert.equal(
      hasSuppressionDirective(source),
      false,
      `${file} contains a forbidden suppression directive`,
    );
  }
});

test('the suppression detector recognizes comment-only directives', () => {
  const eslintDisable = ['eslint', '-disable'].join('');
  const tsIgnore = ['@ts', '-ignore'].join('');
  const tsExpectError = ['@ts', '-expect', '-error'].join('');
  const tsNoCheck = ['@ts', '-nocheck'].join('');

  assert.equal(hasSuppressionDirective(`// ${eslintDisable}`), true);
  assert.equal(hasSuppressionDirective(`/* ${tsIgnore} */`), true);
  assert.equal(hasSuppressionDirective(`// ${tsExpectError}`), true);
  assert.equal(hasSuppressionDirective(`/* ${tsNoCheck} */`), true);
  assert.equal(hasSuppressionDirective('export const safe = 1;'), false);
});

test('membrane schema modules do not use raw JSON parsing', () => {
  for (const file of collectModuleFiles(membraneSourceDir)) {
    const source = stripComments(readFileSync(file, 'utf8'));
    assert.equal(/\bJSON\s*\.\s*parse\s*\(/.test(source), false, `${file} uses raw JSON.parse`);
  }
});

test('membrane modules use isolation primitives only at reviewed kernel boundaries', () => {
  // `node:worker_threads` is permitted only in the QuickJS kernel boundary. The worker
  // is not claimed as hardware isolation; the exact file allowlist prevents a generic
  // relaxation from letting worker use spread through the schema or policy layers.
  const workerThreadAllowlist = new Set([
    'src/membrane/kernel/quickjs/backend.mjs',
    'src/membrane/kernel/quickjs/worker.mjs',
  ]);
  const childProcessAllowlist = new Set([
    'src/membrane/kernel/wasmtime/backend.mjs',
    // Platform-specific Tier 2 launch boundaries (ADR 0005); every spawn
    // consumes an admitted one-use launch authorization.
    'src/membrane/tier2/linux-bwrap.mjs',
    'src/membrane/tier2/windows-appcontainer.mjs',
  ]);
  const forbiddenImports = [
    'node:vm',
    'node:worker_threads',
    'node:child_process',
    'node:module',
    'node:process',
  ];
  for (const file of collectModuleFiles(membraneSourceDir)) {
    const normalized = file.replaceAll('\\', '/');
    const relative = normalized.slice(normalized.indexOf('src/'));
    const source = stripComments(readFileSync(file, 'utf8'));
    for (const forbiddenImport of forbiddenImports) {
      if (forbiddenImport === 'node:worker_threads' && workerThreadAllowlist.has(relative)) {
        continue;
      }
      if (forbiddenImport === 'node:child_process' && childProcessAllowlist.has(relative)) {
        continue;
      }
      assert.equal(source.includes(forbiddenImport), false, `${file} imports ${forbiddenImport}`);
    }
    assert.equal(/\beval\s*\(/.test(source), false, `${file} uses eval`);
    assert.equal(/\bnew\s+Function\s*\(/.test(source), false, `${file} uses new Function`);
    assert.equal(/\brequire\s*\(/.test(source), false, `${file} uses require`);
  }
});
