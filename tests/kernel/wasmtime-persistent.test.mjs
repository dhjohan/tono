/**
 * Wasmtime persistent-invocation regression coverage.
 *
 * These cases run only when the pinned daemon binary has been built locally
 * (`npm run kernel:wasmtime` or CI). They prove the daemon classifies a
 * fuel-exhausted persistent invocation as `fuel` instead of the generic
 * `backend` bucket, and that the instance is terminal afterwards.
 */

import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync } from 'node:fs';
import { TextEncoder } from 'node:util';
import test from 'node:test';

import { createWasmtimeBackend } from '../../src/membrane/kernel/wasmtime/backend.mjs';
import { createKernelSupervisor } from '../../src/membrane/kernel/supervisor.mjs';
import { wasmtimeDaemonPath } from '../../scripts/kernel/build-wasmtime.mjs';
import { KERNEL_CAPABILITIES, KERNEL_IDENTITY } from './kernel-test-helpers.mjs';

const WASMTIME_DAEMON_PATH = wasmtimeDaemonPath();
const testWithWasmtimeDaemon = existsSync(WASMTIME_DAEMON_PATH) ? test : test.skip;

const FUEL_SOURCE = new TextEncoder().encode(`
  membraneRequest('{"frame":"membrane.kernel.v1","method":"capability.request","params":{"capability":"tools","target":"kernel_echo","pluginId":"kernel-fixture","instanceEpoch":1}}');
  membraneRequest('{"frame":"membrane.kernel.v1","method":"tool.register","params":{"registrations":[{"name":"kernel_echo","description":"fixture echo tool","parameters":{"type":"object"},"pluginId":"kernel-fixture","instanceEpoch":1}]}}');
  globalThis.membraneHandle = function (method, params) {
    while (true) {
      // Infinite loop; the fuel budget must interrupt it.
    }
  };
`);
const FUEL_DIGEST = createHash('sha256').update(FUEL_SOURCE).digest('hex');

testWithWasmtimeDaemon(
  'a fuel-exhausting persistent invocation traps as fuel and disposes cleanly',
  async () => {
    const supervisor = createKernelSupervisor({
      identity: KERNEL_IDENTITY,
      tier: 1,
      manifestCapabilities: KERNEL_CAPABILITIES,
      limits: {
        memoryBytes: 8 * 1024 * 1024,
        initTimeoutMs: 10000,
        callTimeoutMs: 10000,
        fuelPerCall: 50_000_000,
        maxInflightHostCalls: 4,
      },
      artifactBytes: FUEL_SOURCE,
      artifactDigest: FUEL_DIGEST,
      backend: createWasmtimeBackend({ daemonPath: WASMTIME_DAEMON_PATH, persistent: true }),
      instanceId: 'wasmtime-persistent-fuel-fixture',
      failureThreshold: 3,
      keepAliveOnComplete: true,
    });

    await supervisor.start();
    await supervisor.run();
    const result = await supervisor.invoke('tool.call', {
      name: 'kernel_echo',
      arguments: {},
    });
    assert.equal(result.ok, false);
    assert.equal(result.code, 'E_TRAP_DESTROYED');
    assert.equal(supervisor.snapshot().state, 'disposed');
    const trap = supervisor.snapshot().traces.find((entry) => entry.event === 'guest_trap');
    assert.equal(trap?.trapClass, 'fuel');
    const afterTrap = await supervisor.invoke('tool.call', {
      name: 'kernel_echo',
      arguments: {},
    });
    assert.equal(afterTrap.code, 'E_TRAP_DESTROYED');
    const disposal = await supervisor.dispose();
    assert.equal(disposal.disposed, true);
    assert.equal(disposal.exitObserved, true);
    assert.equal(disposal.retainedResources, 0);
  },
);
