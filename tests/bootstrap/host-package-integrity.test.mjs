import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

import { computeHostPackageDigest } from '../../src/bootstrap/membrane-pi.mjs';

test('the host package aggregate digest detects modification, addition, and removal', () => {
  const root = mkdtempSync(join(tmpdir(), 'tono-host-package-'));
  try {
    mkdirSync(join(root, 'dist'), { recursive: true });
    const cliPath = join(root, 'dist', 'cli.js');
    const runtimePath = join(root, 'dist', 'runtime.js');
    writeFileSync(cliPath, 'cli\n', 'utf8');
    writeFileSync(runtimePath, 'runtime\n', 'utf8');

    const expected = computeHostPackageDigest(root);

    writeFileSync(runtimePath, 'tampered\n', 'utf8');
    assert.notEqual(computeHostPackageDigest(root), expected);

    writeFileSync(runtimePath, 'runtime\n', 'utf8');
    assert.equal(computeHostPackageDigest(root), expected);

    const extraPath = join(root, 'dist', 'extra.js');
    writeFileSync(extraPath, 'extra\n', 'utf8');
    assert.notEqual(computeHostPackageDigest(root), expected);

    unlinkSync(extraPath);
    unlinkSync(runtimePath);
    assert.notEqual(computeHostPackageDigest(root), expected);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
