/**
 * Tier 2 launch admission gate for the durable quarantine store
 * (`docs/trace-quarantine-cli-spec.md` §3.4, ADR 0007).
 *
 * The gate runs after `createTier2PolicyPack` has revalidated the manifest,
 * lock entry, artifact closure, audit, tier, and sandbox profile, and before
 * `authorizeTier2Launch`/any guest process creation. It consults the
 * wrapper-owned quarantine store with the exact content-identity rules of
 * `quarantine-store.mjs` and refuses with the frozen
 * `E_GUEST_QUARANTINED` / stage `policy` wire denial using the host-policy
 * decision-record discipline. No new code, stage, or wire frame is introduced.
 *
 * This module performs the store read (IO) but no spawn, guest evaluation, or
 * network access; the decision itself is pure.
 */

import { createPolicyDecisionRecord, POLICY_STAGE } from '../policy/decision.mjs';
import { wireDenial } from '../sdk/errors.mjs';
import {
  findQuarantineEntry,
  parseQuarantineStoreText,
  readQuarantineIdentity,
} from '../quarantine/quarantine-store.mjs';
import { readQuarantineStoreTextOrNull } from '../quarantine/quarantine-io.mjs';

/**
 * @typedef {import('../host/tier2-policy-pack.mjs').Tier2PolicyPack} Tier2PolicyPack
 */

/**
 * @typedef {Object} QuarantineAdmissionResult
 * @property {'granted' | 'denied'} decision
 * @property {import('../policy/decision.mjs').PolicyDecisionRecord} decisionRecord
 * @property {import('../quarantine/quarantine-store.mjs').QuarantineEntry | null} entry
 */

/**
 * @param {Tier2PolicyPack} pack
 * @returns {import('../quarantine/quarantine-store.mjs').QuarantineIdentity}
 */
export function quarantineIdentityFromPack(pack) {
  return readQuarantineIdentity(
    {
      pluginId: pack.pluginId,
      version: pack.version,
      tier: pack.tier,
      entrySha256: pack.entrySha256,
      manifestSha256: pack.manifestSha256,
      capabilitiesSha256: pack.capabilitiesSha256,
      hostContracts: pack.lockEntry.hostContracts,
    },
    'tier2 policy pack',
  );
}

/**
 * Evaluate one admitted pack against a quarantine store text. `null` store text
 * is the absent-store empty set and grants. A malformed store text throws
 * `E_SCHEMA_INVALID` at stage `lockfile` before any spawn.
 *
 * @param {Tier2PolicyPack} pack
 * @param {string | null} quarantineText
 * @returns {QuarantineAdmissionResult}
 */
export function evaluateQuarantineAdmission(pack, quarantineText) {
  if (quarantineText === null) {
    const granted = createPolicyDecisionRecord(
      'granted',
      `quarantine ${pack.pluginId}@${pack.version}`,
    );
    return { decision: 'granted', decisionRecord: granted, entry: null };
  }
  const store = parseQuarantineStoreText(quarantineText);
  const entry = findQuarantineEntry(store, quarantineIdentityFromPack(pack));
  const decisionRecord = createPolicyDecisionRecord(
    entry === null ? 'granted' : 'denied',
    `quarantine ${pack.pluginId}@${pack.version}`,
  );
  return {
    decision: entry === null ? 'granted' : 'denied',
    decisionRecord,
    entry,
  };
}

/**
 * Return the frozen wire denial when the pack is quarantined, otherwise `null`.
 * A malformed store throws rather than failing open. The denial carries a
 * `dec-*` decision id and a scope naming the quarantined plugin/version; the
 * launcher surfaces it as the frozen code at stage `policy`.
 *
 * @param {Tier2PolicyPack} pack
 * @param {string | null} quarantineText
 * @returns {Error | null}
 */
export function quarantineAdmissionDenial(pack, quarantineText) {
  const result = evaluateQuarantineAdmission(pack, quarantineText);
  if (result.decision === 'granted') {
    return null;
  }
  return wireDenial(
    'E_GUEST_QUARANTINED',
    POLICY_STAGE,
    `approved content identity is quarantined (decision ${result.decisionRecord.decisionId})`,
    result.decisionRecord.scope,
    POLICY_STAGE,
  );
}

/**
 * Read the store and evaluate one pack. Convenience wrapper for the launcher:
 * a missing store is the empty set, and a malformed store throws before any
 * spawn.
 *
 * @param {Tier2PolicyPack} pack
 * @param {string} quarantinePath
 * @returns {Error | null}
 */
export function quarantineAdmissionDenialForPath(pack, quarantinePath) {
  return quarantineAdmissionDenial(pack, readQuarantineStoreTextOrNull(quarantinePath));
}

/**
 * Read the store for the launch gate. Absent store in an existing parent is the
 * empty set (`null`); malformed, unreadable, symlinked, or non-regular stores
 * throw before any spawn.
 *
 * @param {string} quarantinePath
 * @returns {string | null}
 */
export function readQuarantineStoreForLaunch(quarantinePath) {
  return readQuarantineStoreTextOrNull(quarantinePath);
}
