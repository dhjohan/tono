import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

const KERNEL_SOURCE_FILES = [
  '../../src/membrane/kernel/diagnostics.mjs',
  '../../src/membrane/kernel/envelope.mjs',
  '../../src/membrane/kernel/evidence.mjs',
  '../../src/membrane/kernel/quickjs/backend.mjs',
  '../../src/membrane/kernel/quickjs/bridge.mjs',
  '../../src/membrane/kernel/quickjs/worker.mjs',
  '../../src/membrane/kernel/supervisor.mjs',
  '../../src/membrane/kernel/wasmtime/backend.mjs',
];

const WORKER_IMPORT_ALLOWLIST = new Set([
  '../../src/membrane/kernel/quickjs/backend.mjs',
  '../../src/membrane/kernel/quickjs/worker.mjs',
]);

const CHILD_PROCESS_IMPORT_ALLOWLIST = new Set(['../../src/membrane/kernel/wasmtime/backend.mjs']);

const ALLOWED_IMPORT_PREFIXES = [
  'node:buffer',
  'node:child_process',
  'node:crypto',
  'node:fs',
  'node:os',
  'node:path',
  // The supervisor feeds the UI frame guard a monotonic observation clock, the
  // same host-clock source the Tier 2 UI mediator uses (tier2-ui-mediation.mjs).
  'node:perf_hooks',
  'node:readline',
  'node:url',
  'node:util',
  'node:worker_threads',
  '@jitl/quickjs-wasmfile-release-sync',
  'quickjs-emscripten-core',
  'quickjs-wasi',
  '../diagnostics.mjs',
  '../../json/strict-json.mjs',
  '../envelope.mjs',
  '../json/strict-json.mjs',
  '../manifest/canonical-json.mjs',
  '../policy/',
  '../../schema-error.mjs',
  '../schema-error.mjs',
  // The shared header-name grammar used by the response sanitiser; the frozen
  // vocabulary every fetch layer must agree on.
  '../secret-reference.mjs',
  '../sdk/fetch-proxy.mjs',
  '../sdk/json-payload.mjs',
  '../sdk/tool-register.mjs',
  // The frozen closed UI slot vocabulary shared with the SDK schema layer; the
  // policy UI frame guard already imports it from the same module.
  '../sdk/ui-frame.mjs',
  // The harness envelope reuses the frozen `membrane.v1` error taxonomy instead of
  // duplicating code strings at the host/guest boundary.
  '../rpc/wire-schema.mjs',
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

/**
 * @param {string} directory
 * @param {string} relative
 * @returns {string[]}
 */
function collectKernelFiles(directory, relative) {
  /** @type {string[]} */
  const files = [];
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      files.push(...collectKernelFiles(`${directory}/${entry.name}`, `${relative}/${entry.name}`));
    } else if (entry.name.endsWith('.mjs')) {
      files.push(`${relative}/${entry.name}`);
    }
  }
  return files;
}

test('the guarded kernel file list is exhaustive over src/membrane/kernel', () => {
  const directory = fileURLToPath(new URL('../../src/membrane/kernel/', import.meta.url));
  const onDisk = collectKernelFiles(directory, '../../src/membrane/kernel').sort();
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
      if (token === 'node:child_process' && CHILD_PROCESS_IMPORT_ALLOWLIST.has(file)) {
        continue;
      }
      assert.equal(
        source.includes(token),
        false,
        `${file} contains forbidden kernel token: ${token}`,
      );
    }
    assert.equal(/\bJSON\s*\.\s*parse\s*\(/.test(source), false, `${file} uses raw JSON.parse`);
  }
});

test('worker_threads is imported only by the exact QuickJS backend boundary', () => {
  for (const file of KERNEL_SOURCE_FILES) {
    const source = stripComments(readSource(file));
    if (WORKER_IMPORT_ALLOWLIST.has(file)) {
      assert.equal(
        source.includes('node:worker_threads'),
        true,
        `${file} is missing its reviewed worker import`,
      );
    } else {
      assert.equal(
        source.includes('node:worker_threads'),
        false,
        `${file} imports worker_threads outside the exact kernel boundary`,
      );
    }
    assert.equal(source.includes('node:vm'), false, `${file} imports node:vm`);
  }
});

test('child_process is imported only by the exact Wasmtime daemon boundary', () => {
  for (const file of KERNEL_SOURCE_FILES) {
    const source = stripComments(readSource(file));
    if (CHILD_PROCESS_IMPORT_ALLOWLIST.has(file)) {
      assert.equal(
        source.includes('node:child_process'),
        true,
        `${file} is missing its reviewed child-process import`,
      );
    } else {
      assert.equal(
        source.includes('node:child_process'),
        false,
        `${file} imports child_process outside the exact kernel boundary`,
      );
    }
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
