import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

const repoRoot = resolve(fileURLToPath(new URL('../..', import.meta.url)));
const membranePiScript = join(repoRoot, 'scripts', 'bootstrap', 'membrane-pi.mjs');

test('the wrapper rejects repeated flags before any launch', () => {
  const runRoot = mkdtempSync(join(tmpdir(), 'tono-cli-dup-'));
  const traceFile = join(runRoot, 'trace.jsonl');
  try {
    const result = spawnSync(
      process.execPath,
      [
        membranePiScript,
        '--adapter',
        join(repoRoot, 'fixtures', 'bootstrap', 'no-op-adapter-pi.mjs'),
        '--adapter',
        join(repoRoot, 'fixtures', 'bootstrap', 'canary-pi.mjs'),
        '--run-id',
        'v1:123e4567-e89b-42d3-a456-426655440000',
        '--trace-file',
        traceFile,
      ],
      { encoding: 'utf8', cwd: repoRoot },
    );
    assert.equal(result.status, 2);
    const diagnostic = JSON.parse(result.stderr.trim());
    assert.equal(diagnostic.membrane, 'bootstrap-fail');
    assert.equal(diagnostic.stage, 'wrapper-arguments');
    assert.match(diagnostic.expected, /single occurrence/);
    assert.equal(existsSync(traceFile), false, 'no trace may be written for a rejected launch');
  } finally {
    rmSync(runRoot, { recursive: true, force: true });
  }
});
