/** Tier 2 lifecycle event construction and publication. Events contain only
 * approved identity metadata, never guest output, paths, or secrets. */

import { deepFreeze } from '../manifest/canonical-json.mjs';
import { policyFail } from '../schema-error.mjs';

/**
 * @typedef {Object} Tier2LifecycleOptions
 * @property {(event: Record<string, unknown>) => void} publish
 * @property {number} instanceEpoch
 * @typedef {Object} Tier2Lifecycle
 * @property {(authorization: import('./tier2-policy-pack.mjs').Tier2LaunchAuthorization) => void} consentGranted
 * @property {(authorization: import('./tier2-policy-pack.mjs').Tier2LaunchAuthorization) => void} processStarted
 * @property {(authorization: import('./tier2-policy-pack.mjs').Tier2LaunchAuthorization, status: string) => void} processStopped
 */

/**
 * @param {unknown} value
 * @returns {Tier2Lifecycle | undefined}
 */
export function createTier2Lifecycle(value) {
  if (value === undefined) {
    return undefined;
  }
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw policyFail('tier2 lifecycle', 'must be an event publisher record', value);
  }
  const publishCandidate = /** @type {Record<string, unknown>} */ (value).publish;
  const instanceEpoch = /** @type {Record<string, unknown>} */ (value).instanceEpoch;
  if (typeof publishCandidate !== 'function') {
    throw policyFail('tier2 lifecycle.publish', 'must be a function', publishCandidate);
  }
  const publish = /** @type {(event: Record<string, unknown>) => void} */ (publishCandidate);
  if (
    typeof instanceEpoch !== 'number' ||
    !Number.isSafeInteger(instanceEpoch) ||
    instanceEpoch < 1
  ) {
    throw policyFail(
      'tier2 lifecycle.instanceEpoch',
      'must be a positive safe integer',
      instanceEpoch,
    );
  }

  /**
   * @param {'tier2_consent_granted' | 'tier2_process_started' | 'tier2_process_stopped'} event
   * @param {import('./tier2-policy-pack.mjs').Tier2LaunchAuthorization} authorization
   * @param {string | null} status
   */
  function emit(event, authorization, status) {
    publish(
      /** @type {Record<string, unknown>} */ (
        deepFreeze({
          event,
          pluginId: authorization.pluginId,
          instanceEpoch,
          approvalId: authorization.approvalId,
          sandboxProfileId: authorization.sandboxProfile.profileId,
          sandboxProfileDigest: authorization.sandboxProfile.profileDigest,
          status,
        })
      ),
    );
  }
  return Object.freeze({
    consentGranted: (authorization) => emit('tier2_consent_granted', authorization, null),
    processStarted: (authorization) => emit('tier2_process_started', authorization, null),
    processStopped: (authorization, status) => emit('tier2_process_stopped', authorization, status),
  });
}
