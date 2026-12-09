import assert from 'node:assert/strict';
import test from 'node:test';

import { forbiddenEnvironmentDiagnostic } from '../../src/bootstrap/environment.mjs';

test('reports no diagnostic for a safe environment', () => {
  assert.equal(forbiddenEnvironmentDiagnostic({ PATH: '/usr/bin' }), null);
});

test('detects forbidden host-state overrides', () => {
  const diagnostic = forbiddenEnvironmentDiagnostic({ PI_CODING_AGENT_DIR: '/tmp/agent' });

  assert.deepEqual(diagnostic, {
    stage: 'environment-forbidden',
    expected: 'no PI_CODING_AGENT_DIR override',
    actual: 'PI_CODING_AGENT_DIR',
  });
});

test('detects forbidden caller-supplied wrapper overrides', () => {
  const diagnostic = forbiddenEnvironmentDiagnostic({
    MEMBRANE_CALLER_EXTENSION: '/tmp/caller.mjs',
  });

  assert.equal(diagnostic?.stage, 'environment-forbidden');
  assert.equal(diagnostic?.expected, 'no MEMBRANE_CALLER_* override');
  assert.equal(diagnostic?.actual, 'MEMBRANE_CALLER_EXTENSION');
});
