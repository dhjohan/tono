import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

const traceCoreSource = readFileSync(
  new URL('../../src/membrane/cli/trace.mjs', import.meta.url),
  'utf8',
);
const cliEntrySource = readFileSync(
  new URL('../../scripts/cli/membrane.mjs', import.meta.url),
  'utf8',
);

/**
 * Remove comments so prose about forbidden operations cannot trip or satisfy
 * the source guard.
 *
 * @param {string} source
 * @returns {string}
 */
function stripComments(source) {
  return source.replace(/\/\*[\s\S]*?\*\//g, ' ').replace(/^\s*\/\/.*$/gm, ' ');
}

test('the membrane trace core is pure text validation with no IO, spawn, or network primitives', () => {
  const source = stripComments(traceCoreSource);
  for (const forbidden of [
    'node:fs',
    'node:child_process',
    'node:net',
    'node:http',
    'node:https',
    'node:dns',
    'node:process',
    'node:vm',
    'node:worker_threads',
    'writeFile',
    'appendFile',
    'spawn(',
    'exec(',
    'fetch(',
    'process.env',
  ]) {
    assert.equal(source.includes(forbidden), false, `trace core must not use ${forbidden}`);
  }
  assert.match(source, /export function summarizeTrace/);
  assert.match(source, /parseStrictJson/);
  assert.match(source, /validateTraceEvent/);
  assert.match(source, /validateHostEvidenceRecord/);
});

test('the membrane CLI entry reaches no spawn, socket, or network primitive', () => {
  const source = stripComments(cliEntrySource);
  for (const forbidden of [
    'node:child_process',
    'node:net',
    'node:http',
    'node:https',
    'node:dns',
    'node:vm',
    'node:worker_threads',
    'spawn(',
    'execFile(',
    'fork(',
    'fetch(',
    'connect(',
  ]) {
    assert.equal(source.includes(forbidden), false, `membrane CLI entry must not use ${forbidden}`);
  }
  assert.match(source, /membrane trace --schema <bootstrap-trace\|host-evidence> --file <path>/);
});
