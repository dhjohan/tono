/**
 * Host-owned append-only decision journal (`docs/host-policy-spec.md` §2,
 * `INV-POL-001`).
 *
 * Every host policy decision is durable and recorded with its `decisionId`.
 * This journal is that recording boundary: it validates each record through the
 * frozen decision-record contract, stores only deeply frozen values, and
 * rejects a duplicate `decisionId` across the whole recorded namespace. A
 * rejected append never mutates the journal.
 *
 * Pure decision layer: no IO, no timers, no callbacks. The journal is an
 * in-memory record of decisions for one host process; persistence and trace
 * emission belong to the host adapter, which must append successfully before
 * acting on a decision.
 */

import { deepFreeze } from '../manifest/canonical-json.mjs';
import { policyFail } from '../schema-error.mjs';
import { validatePolicyDecision } from './decision.mjs';

/**
 * @typedef {import('./decision.mjs').PolicyDecisionRecord} PolicyDecisionRecord
 * @typedef {Object} DecisionJournal
 * @property {(record: unknown) => PolicyDecisionRecord} append validates, records, and returns the frozen record; rejects a duplicate decisionId
 * @property {() => PolicyDecisionRecord[]} snapshot the frozen records in append order
 * @property {(decisionId: unknown) => boolean} has whether a decisionId is already recorded
 */

/**
 * Create one frozen append-only decision journal. All mutable state lives in
 * this closure; the returned object exposes only the methods above.
 *
 * @returns {DecisionJournal}
 */
export function createDecisionJournal() {
  /** @type {PolicyDecisionRecord[]} */
  const entries = [];
  /** @type {Set<string>} */
  const decisionIds = new Set();

  /**
   * @param {unknown} record
   * @returns {PolicyDecisionRecord}
   */
  function append(record) {
    const validated = validatePolicyDecision(record);
    if (decisionIds.has(validated.decisionId)) {
      throw policyFail(
        'decision journal.decisionId',
        'must be unique across recorded decisions',
        validated.decisionId,
      );
    }
    decisionIds.add(validated.decisionId);
    entries.push(validated);
    return validated;
  }

  /**
   * @returns {PolicyDecisionRecord[]}
   */
  function snapshot() {
    return /** @type {PolicyDecisionRecord[]} */ (deepFreeze([...entries]));
  }

  /**
   * @param {unknown} decisionId
   * @returns {boolean}
   */
  function has(decisionId) {
    if (typeof decisionId !== 'string') {
      throw policyFail('decision journal.decisionId', 'must be a string', decisionId);
    }
    return decisionIds.has(decisionId);
  }

  return Object.freeze({ append, snapshot, has });
}
