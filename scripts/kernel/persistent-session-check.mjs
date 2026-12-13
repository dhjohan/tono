/**
 * Shared persistent-session evidence check for both kernel harnesses.
 *
 * This proves that one booted guest can serve a host-to-guest `tool.call` and that
 * disposal still sweeps the epoch. It is kernel-harness evidence, not a host adapter,
 * pi integration, or capability-enforcement claim.
 */

import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';

import { createKernelSupervisor } from '../../src/membrane/kernel/supervisor.mjs';

const PLUGIN_ID = 'kernel-fixture';
const INSTANCE_EPOCH = 1;
const LIMITS = Object.freeze({
  memoryBytes: 8 * 1024 * 1024,
  initTimeoutMs: 10_000,
  callTimeoutMs: 10_000,
  fuelPerCall: 50_000_000,
  maxInflightHostCalls: 4,
});
const CAPABILITIES = Object.freeze({
  tools: Object.freeze({
    register: Object.freeze(['kernel_echo', 'kernel_sibling']),
    allowOverrideBuiltins: false,
  }),
  limits: LIMITS,
});

/**
 * @typedef {Object} PersistentSessionCheckOptions
 * @property {import('../../src/membrane/kernel/supervisor.mjs').KernelBackend} backend
 * @property {string} artifactPath
 * @typedef {Object} PersistentSessionCheckResult
 * @property {string[]} errors
 * @property {import('../../src/membrane/kernel/supervisor.mjs').KernelRunResult | null} result
 * @property {string} artifactDigest
 * @property {string[]} capabilityDecisionIds
 */

/**
 * @param {PersistentSessionCheckOptions} options
 * @returns {Promise<PersistentSessionCheckResult>}
 */
export async function runPersistentSessionCheck(options) {
  const artifactBytes = new Uint8Array(readFileSync(options.artifactPath));
  const artifactDigest = createHash('sha256').update(artifactBytes).digest('hex');
  /** @type {string[]} */
  const errors = [];
  /** @type {import('../../src/membrane/kernel/supervisor.mjs').KernelRunResult | null} */
  let result = null;
  /** @type {string[]} */
  let capabilityDecisionIds = [];
  try {
    const supervisor = createKernelSupervisor({
      identity: { pluginId: PLUGIN_ID, instanceEpoch: INSTANCE_EPOCH },
      tier: 1,
      manifestCapabilities: CAPABILITIES,
      limits: LIMITS,
      artifactBytes,
      artifactDigest,
      backend: options.backend,
      instanceId: 'persistent-session-evidence',
      failureThreshold: 3,
      keepAliveOnComplete: true,
    });
    await supervisor.start();
    const boot = await supervisor.run();
    if (boot.outcome !== 'complete' || boot.live !== true || boot.disposed) {
      errors.push(`boot=outcome:${boot.outcome},live:${String(boot.live)}`);
    }
    if (!boot.finalRegistrations.includes('kernel_echo')) {
      errors.push('kernel_echo was not registered before the host call');
    }

    const invoked = await supervisor.invoke('tool.call', {
      name: 'kernel_echo',
      arguments: { value: 'persistent' },
    });
    if (invoked.ok !== true) {
      errors.push(`invoke=${invoked.code ?? 'unknown'}`);
    } else {
      const guestResult = /** @type {{ value?: unknown } | null} */ (invoked.result ?? null);
      if (guestResult?.value !== 'persistent') {
        errors.push('guest handler result did not round-trip');
      }
    }

    result = await supervisor.dispose();
    capabilityDecisionIds = [...result.capabilityDecisionIds];
    if (!result.disposed || !result.exitObserved) {
      errors.push(`disposed:${String(result.disposed)},exit:${String(result.exitObserved)}`);
    }
    if (result.retainedResources !== 0) {
      errors.push(`retainedResources=${result.retainedResources}`);
    }
    if (result.finalRegistrations.length !== 0) {
      errors.push(`finalRegistrations=${result.finalRegistrations.join(',')}`);
    }
  } catch (error) {
    errors.push(
      error instanceof Error ? `${error.name}:${error.message.split('\n')[0]}` : 'unknown failure',
    );
  }
  return { errors, result, artifactDigest, capabilityDecisionIds };
}
