/**
 * Tier classification for the guest static audit.
 *
 * Classification verifies the declared tier against observed evidence. It never
 * promotes a guest: native-addon evidence requires Tier 2, and a declared tier
 * weaker than the evidence fails with `E_TIER_MISMATCH` and an explainable
 * reasons list. Tier is identity; identity changes are new approvals
 * (`docs/capability-lock-format.md` §4), not audit output.
 */

import { tierMismatchFail } from '../schema-error.mjs';

/** @typedef {import('./forbidden-signals.mjs').AuditFinding} AuditFinding */

/**
 * @typedef {Object} TierClassification
 * @property {number} declaredTier
 * @property {number} requiredTier
 * @property {boolean} matches
 * @property {string[]} reasons explainable, non-empty when `matches` is false
 */

const NATIVE_EVIDENCE_ID = 'SA-NATIVE-ADDON';

/**
 * Classify declared tier against audit findings. Pure: no IO, no execution.
 *
 * @param {{ tier: number, findings: AuditFinding[] }} input
 * @returns {TierClassification}
 */
export function classifyTier(input) {
  const declaredTier = input.tier;
  const hasNativeEvidence = input.findings.some((finding) => finding.id === NATIVE_EVIDENCE_ID);
  const requiredTier = hasNativeEvidence ? 2 : declaredTier;
  const matches = declaredTier === requiredTier;
  /** @type {string[]} */
  const reasons = [];
  if (!matches) {
    reasons.push(
      `native addon evidence requires tier 2, but the manifest declares tier ${declaredTier}`,
    );
  }
  return { declaredTier, requiredTier, matches, reasons };
}

/**
 * Fail closed when the declared tier is weaker than the evidence demands.
 *
 * @param {TierClassification} classification
 * @returns {void}
 */
export function assertTierMatches(classification) {
  if (!classification.matches) {
    throw tierMismatchFail(
      'declared tier',
      'at least as strong a tier as the observed evidence requires',
      `declared tier ${classification.declaredTier}, required tier ${classification.requiredTier}`,
    );
  }
}
