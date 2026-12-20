import assert from 'node:assert/strict';
import test from 'node:test';

import {
  cpuBudgetFromManifest,
  evaluateCpuBudget,
  formatExitCode,
} from '../../scripts/tier2/windows-cpu-budget.mjs';

test('CPU budget comes from the manifest using the authorization derivation', () => {
  assert.deepEqual(
    cpuBudgetFromManifest(JSON.stringify({ capabilities: { limits: { initTimeoutMs: 2000 } } })),
    { cpuSeconds: 2, budget100ns: 20_000_000 },
  );
  assert.deepEqual(
    cpuBudgetFromManifest(JSON.stringify({ capabilities: { limits: { initTimeoutMs: 10000 } } })),
    { cpuSeconds: 10, budget100ns: 100_000_000 },
  );
  for (const manifest of [
    JSON.stringify({ capabilities: { limits: {} } }),
    JSON.stringify({ capabilities: { limits: { initTimeoutMs: 0 } } }),
    JSON.stringify({ capabilities: { limits: { initTimeoutMs: '2000' } } }),
    '{}',
    'not json',
  ]) {
    assert.throws(() => cpuBudgetFromManifest(manifest));
  }
});

test('CPU evidence passes the observed flake sample and fails below budget', () => {
  // The 2026-12-18 flake: 2.515625 s charged against the approved 2 s budget
  // with the job quota termination status. This must pass now.
  const flakeSample = {
    status: 'exited',
    exitCode: 3221225540,
    observedExit: true,
    totalUserTime100ns: 25_156_250,
    cpuSeconds: 2,
  };
  assert.equal(evaluateCpuBudget(flakeSample).ok, true);

  // A green run with heavy enforcement overshoot (24.9 s against 2 s).
  assert.equal(evaluateCpuBudget({ ...flakeSample, totalUserTime100ns: 249_062_500 }).ok, true);
  // Charged CPU below the budget floor (10 % accounting tolerance) fails.
  assert.equal(evaluateCpuBudget({ ...flakeSample, totalUserTime100ns: 17_999_999 }).ok, false);
  // Exactly the floor passes.
  assert.equal(evaluateCpuBudget({ ...flakeSample, totalUserTime100ns: 18_000_000 }).ok, true);
  // The wall timeout, a clean exit, an unobserved exit, or missing accounting
  // all fail: the CPU budget must be the terminator.
  assert.equal(evaluateCpuBudget({ ...flakeSample, status: 'timeout' }).ok, false);
  assert.equal(evaluateCpuBudget({ ...flakeSample, exitCode: 0 }).ok, false);
  assert.equal(evaluateCpuBudget({ ...flakeSample, exitCode: null }).ok, false);
  assert.equal(evaluateCpuBudget({ ...flakeSample, observedExit: false }).ok, false);
  assert.equal(evaluateCpuBudget({ ...flakeSample, totalUserTime100ns: undefined }).ok, false);
});

test('exit codes format with full width and handle missing values', () => {
  assert.equal(formatExitCode(3221225540), '0xC0000044');
  assert.equal(formatExitCode(124), '0x0000007C');
  assert.equal(formatExitCode(null), 'missing');
  assert.equal(formatExitCode(undefined), 'missing');
});
