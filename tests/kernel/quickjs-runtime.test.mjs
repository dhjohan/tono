import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';

import { createKernelSupervisor } from '../../src/membrane/kernel/supervisor.mjs';
import {
  createQuickJSBackend,
  QUICKJS_RUNTIME_DIGEST,
} from '../../src/membrane/kernel/quickjs/backend.mjs';
import { KERNEL_CAPABILITIES, KERNEL_IDENTITY, KERNEL_LIMITS } from './kernel-test-helpers.mjs';

/**
 * @param {string} name
 * @param {Partial<import('../../src/membrane/kernel/supervisor.mjs').KernelLimits>} [limitOverrides]
 * @param {{ pluginId?: string, instanceEpoch?: number }} [identityOverrides]
 */
function quickjsSupervisor(name, limitOverrides = {}, identityOverrides = {}) {
  const artifactBytes = new Uint8Array(
    readFileSync(new URL(`../../fixtures/kernel/${name}`, import.meta.url)),
  );
  const artifactDigest = createHash('sha256').update(artifactBytes).digest('hex');
  return createKernelSupervisor({
    identity: { ...KERNEL_IDENTITY, ...identityOverrides },
    tier: 1,
    manifestCapabilities: KERNEL_CAPABILITIES,
    limits: { ...KERNEL_LIMITS, fuelPerCall: 1_000_000, ...limitOverrides },
    artifactBytes,
    artifactDigest,
    backend: createQuickJSBackend(),
    failureThreshold: 3,
  });
}

test('QuickJS creates a fresh runtime and completes a host-mediated benign scenario', async () => {
  assert.equal(QUICKJS_RUNTIME_DIGEST.length, 64);
  const supervisor = quickjsSupervisor('quickjs/benign.mjs');
  await supervisor.start();
  const result = await supervisor.run();
  assert.equal(result.outcome, 'complete');
  assert.equal(result.trapClass, null);
  assert.equal(result.exitObserved, true);
  assert.deepEqual(result.committedBeforeTrap, ['kernel_echo']);
  assert.deepEqual(result.finalRegistrations, []);
  assert.equal(result.capabilityDecisionIds.length, 2);
});

test('QuickJS guest cannot see Node process, require, or leaked host objects', async () => {
  const supervisor = quickjsSupervisor('quickjs/no-host-globals.mjs');
  await supervisor.start();
  const result = await supervisor.run();
  assert.equal(result.outcome, 'complete');
  assert.equal(result.trapClass, null);
});

test('QuickJS returns policy denials without committing a requested effect', async () => {
  const supervisor = quickjsSupervisor('quickjs/denied-capability.mjs');
  await supervisor.start();
  const result = await supervisor.run();
  assert.equal(result.outcome, 'complete');
  assert.deepEqual(result.committedBeforeTrap, []);
  assert.equal(result.capabilityDecisionIds.length, 1);
});

test('QuickJS malformed guest frames terminate as protocol failure', async () => {
  const supervisor = quickjsSupervisor('quickjs/malformed-request.mjs');
  await supervisor.start();
  const result = await supervisor.run();
  assert.equal(result.outcome, 'trap');
  assert.equal(result.trapClass, 'protocol');
  assert.equal(result.exitObserved, true);
});

test('MI-CPU-001: QuickJS fuel interrupt destroys the worker and keeps the host responsive', async () => {
  const supervisor = quickjsSupervisor('quickjs/cpu-loop.mjs', {
    fuelPerCall: 20_000,
    callTimeoutMs: 5000,
  });
  await supervisor.start();
  const timer = new Promise((resolve) => {
    setTimeout(() => resolve('host-responsive'), 5);
  });
  const result = await supervisor.run();
  assert.equal(await timer, 'host-responsive');
  assert.equal(result.outcome, 'trap');
  assert.equal(result.trapClass, 'fuel');
  assert.equal(result.exitObserved, true);
  assert.equal(result.finalRegistrations.length, 0);
});

test('MI-CPU-001: QuickJS external deadline outlives an ineffective internal budget', async () => {
  const supervisor = quickjsSupervisor('quickjs/cpu-loop.mjs', {
    fuelPerCall: 1_000_000_000,
    callTimeoutMs: 100,
  });
  await supervisor.start();
  const result = await supervisor.run();
  assert.equal(result.outcome, 'trap');
  assert.equal(result.trapClass, 'deadline');
  assert.equal(result.exitObserved, true);
});

test('MI-MEM-001: QuickJS heap ceiling traps a memory bomb and leaves a sibling healthy', async () => {
  const memoryBomb = quickjsSupervisor('quickjs/memory-bomb.mjs', {
    memoryBytes: 8 * 1024 * 1024,
    fuelPerCall: 1_000_000_000,
    callTimeoutMs: 10_000,
  });
  const healthySibling = quickjsSupervisor('quickjs/sibling.mjs', {}, { instanceEpoch: 2 });
  await memoryBomb.start();
  await healthySibling.start();
  const [hostileResult, siblingResult] = await Promise.all([
    memoryBomb.run(),
    healthySibling.run(),
  ]);
  assert.equal(hostileResult.outcome, 'trap');
  assert.equal(hostileResult.trapClass, 'memory');
  assert.equal(hostileResult.exitObserved, true);
  assert.equal(siblingResult.outcome, 'complete');
  assert.equal(siblingResult.exitObserved, true);
});

test('QuickJS identity mismatch and reserved tool names are durable denials with zero effects', async () => {
  for (const fixture of ['quickjs/identity-mismatch.mjs', 'quickjs/reserved-tool.mjs']) {
    const supervisor = quickjsSupervisor(fixture);
    await supervisor.start();
    const result = await supervisor.run();
    assert.equal(result.outcome, 'complete');
    assert.equal(result.capabilityDecisionIds.length, 1);
    assert.deepEqual(result.committedBeforeTrap, []);
    assert.equal(result.traces.filter((entry) => entry.event === 'capability_denied').length, 1);
  }
});

test('MI-CPU-001: QuickJS external deadline stops a catastrophic regex engine call', async () => {
  const supervisor = quickjsSupervisor('quickjs/cpu-regex.mjs', {
    fuelPerCall: 50_000,
    callTimeoutMs: 250,
  });
  await supervisor.start();
  const timer = new Promise((resolve) => {
    setTimeout(() => resolve('host-responsive'), 5);
  });
  const result = await supervisor.run();
  assert.equal(await timer, 'host-responsive');
  assert.equal(result.outcome, 'trap');
  assert.equal(result.trapClass, 'deadline');
  assert.equal(result.exitObserved, true);
});

test('MI-CRASH-001: QuickJS crash after a committed registration leaves zero retained', async () => {
  const supervisor = quickjsSupervisor('quickjs/crash-with-registrations.mjs');
  await supervisor.start();
  const result = await supervisor.run();
  assert.equal(result.outcome, 'trap');
  assert.equal(result.trapClass, 'guest');
  assert.deepEqual(result.committedBeforeTrap, ['kernel_echo']);
  assert.deepEqual(result.finalRegistrations, []);
  assert.equal(result.retainedResources, 0);
  assert.equal(result.exitObserved, true);
  assert.equal(supervisor.snapshot().breaker.failureCount, 1);
});
