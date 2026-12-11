/**
 * Bootstrap dependency-direction guards.
 *
 * `src/bootstrap/bootstrap-error.mjs` is a dependency leaf. Every bootstrap
 * consumer must import the shared failure primitives from it instead of forming
 * an import cycle back through the launch planner. This test also fails closed on
 * unresolved relative imports and any bootstrap source-graph cycle.
 */

import assert from 'node:assert/strict';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { dirname, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

const BOOTSTRAP_SOURCE_DIRECTORIES = [
  fileURLToPath(new URL('../../src/bootstrap/', import.meta.url)),
  fileURLToPath(new URL('../../scripts/bootstrap/', import.meta.url)),
];

const PROJECT_ROOT = fileURLToPath(new URL('../../', import.meta.url));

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
      files.push(path.replace(/\\/g, '/'));
    }
  }
  return files;
}

/**
 * Remove comments so documentation cannot satisfy or violate the graph guard.
 *
 * @param {string} source
 * @returns {string}
 */
function stripComments(source) {
  return source.replace(/\/\*[\s\S]*?\*\//g, ' ').replace(/^\s*\/\/.*$/gm, ' ');
}

/**
 * Parse relative import and re-export specifiers. Unresolved specifiers fail
 * closed in `buildBootstrapImportGraph`.
 *
 * @param {string} source
 * @returns {string[]}
 */
function relativeSpecifiers(source) {
  const stripped = stripComments(source);
  const patterns = [
    /(?:^|;)\s*import(?:\s+[^'"();]*?from\s*)?\s*['"](\.[^'"]+)['"]/gm,
    /(?:^|;)\s*export\s+[^'"();]*?from\s*['"](\.[^'"]+)['"]/gm,
    /import\s*\(\s*['"](\.[^'"]+)['"]\s*\)/g,
  ];

  /** @type {string[]} */
  const specifiers = [];
  for (const pattern of patterns) {
    let match;
    while ((match = pattern.exec(stripped)) !== null) {
      specifiers.push(match[1]);
    }
  }
  return specifiers;
}

/**
 * Build the bootstrap directory import graph using project-root-relative names.
 *
 * @returns {Map<string, Set<string>>}
 */
function buildBootstrapImportGraph() {
  /** @type {Map<string, Set<string>>} */
  const graph = new Map();

  for (const directory of BOOTSTRAP_SOURCE_DIRECTORIES) {
    for (const file of collectModuleFiles(directory)) {
      const from = relative(PROJECT_ROOT, file).replace(/\\/g, '/');
      /** @type {Set<string>} */
      const dependencies = new Set();

      for (const specifier of relativeSpecifiers(readFileSync(file, 'utf8'))) {
        const target = resolve(dirname(file), specifier);
        if (!target.endsWith('.mjs') || !existsSync(target)) {
          throw new Error(`${from} imports unresolved relative module: ${specifier}`);
        }

        const to = relative(PROJECT_ROOT, target).replace(/\\/g, '/');
        dependencies.add(to);
      }

      graph.set(from, dependencies);
    }
  }

  return graph;
}

/**
 * Find one dependency cycle deterministically.
 *
 * @param {Map<string, Set<string>>} graph
 * @returns {string[] | null}
 */
function findCycle(graph) {
  /** @type {Set<string>} */
  const visited = new Set();
  /** @type {Set<string>} */
  const active = new Set();
  /** @type {string[]} */
  const stack = [];

  /**
   * @param {string} node
   * @returns {string[] | null}
   */
  function visit(node) {
    if (active.has(node)) {
      const start = stack.indexOf(node);
      return [...stack.slice(start), node];
    }
    if (visited.has(node)) {
      return null;
    }

    active.add(node);
    stack.push(node);

    const dependencies = graph.get(node) ?? new Set();
    for (const dependency of [...dependencies].sort()) {
      const cycle = visit(dependency);
      if (cycle !== null) {
        return cycle;
      }
    }

    stack.pop();
    active.delete(node);
    visited.add(node);
    return null;
  }

  for (const node of [...graph.keys()].sort()) {
    const cycle = visit(node);
    if (cycle !== null) {
      return cycle;
    }
  }
  return null;
}

test('the cycle detector finds a synthetic dependency cycle', () => {
  const cyclicGraph = new Map([
    ['a.mjs', new Set(['b.mjs'])],
    ['b.mjs', new Set(['a.mjs'])],
  ]);

  assert.deepEqual(findCycle(cyclicGraph), ['a.mjs', 'b.mjs', 'a.mjs']);
});

test('the bootstrap source graph is acyclic and resolves every relative import', () => {
  const graph = buildBootstrapImportGraph();

  assert.equal(findCycle(graph), null);
  assert.ok(graph.size > 0);
});

test('bootstrap-error.mjs remains a dependency leaf', () => {
  const graph = buildBootstrapImportGraph();

  assert.deepEqual(
    [...(graph.get('src/bootstrap/bootstrap-error.mjs') ?? new Set(['unexpected']))],
    [],
    'bootstrap-error.mjs must not import another bootstrap module',
  );
});

test('lower-level bootstrap modules do not import the launch planner', () => {
  const graph = buildBootstrapImportGraph();
  const lowerLevelModules = [
    'src/bootstrap/adapter-digest.mjs',
    'src/bootstrap/bootstrap-error.mjs',
    'src/bootstrap/environment.mjs',
    'src/bootstrap/evidence-report.mjs',
    'src/bootstrap/trace.mjs',
  ];
  const planner = 'src/bootstrap/membrane-pi.mjs';

  for (const modulePath of lowerLevelModules) {
    assert.ok(graph.has(modulePath), `${modulePath} must be part of the bootstrap graph`);
    assert.equal(
      graph.get(modulePath)?.has(planner),
      false,
      `${modulePath} must not import ${planner}`,
    );
  }
});

test('bootstrap failure primitives resolve by identity', async () => {
  const leaf = await import('../../src/bootstrap/bootstrap-error.mjs');
  const membranePi = await import('../../src/bootstrap/membrane-pi.mjs');

  assert.equal(membranePi.fail, leaf.fail);
  assert.equal(membranePi.createBootstrapFailure, leaf.createBootstrapFailure);
  assert.equal(membranePi.MembraneBootstrapError, leaf.MembraneBootstrapError);
});
