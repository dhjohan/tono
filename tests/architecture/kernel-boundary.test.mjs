import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

const KERNEL_SOURCE_FILES = [
  '../../src/membrane/kernel/diagnostics.mjs',
  '../../src/membrane/kernel/envelope.mjs',
  '../../src/membrane/kernel/evidence.mjs',
  '../../src/membrane/kernel/supervisor.mjs',
];

const ALLOWED_IMPORT_PREFIXES = [
  'node:buffer',
  'node:crypto',
  '../json/strict-json.mjs',
  '../manifest/canonical-json.mjs',
  '../policy/',
  '../schema-error.mjs',
  '../sdk/json-payload.mjs',
  './',
];

const FORBIDDEN_SOURCE_TOKENS = [
  'node:vm',
  'node:child_process',
  'node:module',
  'process.env',
  'eval(',
  'new Function(',
  'import(',
];

/**
 * @param {string} relativePath
 * @returns {string}
 */
function readSource(relativePath) {
  return readFileSync(new URL(relativePath, import.meta.url), 'utf8');
}

/**
 * @param {string} source
 * @returns {string}
 */
function stripComments(source) {
  return source.replace(/\/\*[\s\S]*?\*\//g, ' ').replace(/(^|[^:])\/\/[^\n]*/g, '$1');
}

/**
 * @param {string} source
 * @returns {string[]}
 */
function importedSpecifiers(source) {
  return [...source.matchAll(/\bfrom\s+['"]([^'"]+)['"]/g)].map((match) => match[1]);
}

test('the guarded kernel file list is exhaustive over src/membrane/kernel', () => {
  const directory = fileURLToPath(new URL('../../src/membrane/kernel/', import.meta.url));
  const onDisk = readdirSync(directory)
    .filter((name) => name.endsWith('.mjs'))
    .map((name) => `../../src/membrane/kernel/${name}`)
    .sort();
  assert.deepEqual(onDisk, [...KERNEL_SOURCE_FILES].sort());
});

test('kernel imports stay inside the documented runtime boundary', () => {
  for (const file of KERNEL_SOURCE_FILES) {
    const source = stripComments(readSource(file));
    for (const specifier of importedSpecifiers(source)) {
      assert.equal(
        ALLOWED_IMPORT_PREFIXES.some((prefix) => specifier.startsWith(prefix)),
        true,
        `${file} imports outside the kernel boundary: ${specifier}`,
      );
    }
  }
});

test('kernel sources do not evaluate guest code, parse raw JSON, or touch host process state', () => {
  for (const file of KERNEL_SOURCE_FILES) {
    const source = stripComments(readSource(file));
    for (const token of FORBIDDEN_SOURCE_TOKENS) {
      assert.equal(
        source.includes(token),
        false,
        `${file} contains forbidden kernel token: ${token}`,
      );
    }
    assert.equal(/\bJSON\s*\.\s*parse\s*\(/.test(source), false, `${file} uses raw JSON.parse`);
  }
});

test('the forbidden-token guard has a synthetic positive control', () => {
  const synthetic = 'const value = eval("1 + 1");';
  assert.equal(
    FORBIDDEN_SOURCE_TOKENS.some((token) => synthetic.includes(token)),
    true,
  );
  assert.equal(
    FORBIDDEN_SOURCE_TOKENS.some((token) => 'export const safe = 1;'.includes(token)),
    false,
  );
});

test('the kernel diagnostic stage is explicit and separate from policy, sdk, and ui', () => {
  const source = readSource('../../src/membrane/schema-error.mjs');
  assert.match(source, /'kernel'/);
  const kernelSpec = readSource('../../docs/kernel-runtime-spec.md');
  assert.match(kernelSpec, /stage\s+`kernel`/);
  assert.match(kernelSpec, /stage\s+`policy`/);
  assert.match(kernelSpec, /stage\s+`ui`/);
});
