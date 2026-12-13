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
import { validateUiFrameDecision } from './ui-decision.mjs';

/**
 * @typedef {import('./decision.mjs').PolicyDecisionRecord} PolicyDecisionRecord
 * @typedef {import('./ui-decision.mjs').UiFrameDecisionRecord} UiFrameDecisionRecord
 * @typedef {PolicyDecisionRecord | UiFrameDecisionRecord} JournalDecisionRecord
 * @typedef {Object} DecisionJournal
 * @property {(record: unknown) => PolicyDecisionRecord} append validates, records, and returns a frozen policy decision; rejects a duplicate decisionId
 * @property {(record: unknown) => UiFrameDecisionRecord} appendUi validates, records, and returns a frozen UI decision; rejects a duplicate decisionId
 * @property {() => JournalDecisionRecord[]} snapshot the frozen records in append order
 * @property {(decisionId: unknown) => boolean} has whether a decisionId is already recorded
 */

/**
 * Create one frozen append-only decision journal. All mutable state lives in
 * this closure; the returned object exposes only the methods above.
 *
 * @returns {DecisionJournal}
 */
export function createDecisionJournal() {
  /** @type {JournalDecisionRecord[]} */
  const entries = [];
  /** @type {Set<string>} */
  const decisionIds = new Set();

  /**
   * @param {string} decisionId
   */
  function assertUnique(decisionId) {
    if (decisionIds.has(decisionId)) {
      throw policyFail(
        'decision journal.decisionId',
        'must be unique across recorded decisions',
        decisionId,
      );
    }
  }

  /**
   * @param {unknown} record
   * @returns {PolicyDecisionRecord}
   */
  function append(record) {
    const validated = validatePolicyDecision(record);
    assertUnique(validated.decisionId);
    decisionIds.add(validated.decisionId);
    entries.push(validated);
    return validated;
  }

  /**
   * @param {unknown} record
   * @returns {UiFrameDecisionRecord}
   */
  function appendUi(record) {
    const validated = validateUiFrameDecision(record);
    assertUnique(validated.decisionId);
    decisionIds.add(validated.decisionId);
    entries.push(validated);
    return validated;
  }

  /**
   * @returns {JournalDecisionRecord[]}
   */
  function snapshot() {
    return /** @type {JournalDecisionRecord[]} */ (deepFreeze([...entries]));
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

  return Object.freeze({ append, appendUi, snapshot, has });
}
