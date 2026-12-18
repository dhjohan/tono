/**
 * Tier 2 host UI mediation (`docs/tier2-os-sandbox-spec.md` §8,
 * `docs/host-policy-spec.md` §7).
 *
 * Consumes the Phase D UI frame guard host-side: UI frames from a sandboxed
 * Tier 2 guest never reach a renderer directly. Each submitted frame is
 * structurally validated, slot-checked against the pack's approved
 * `ui.slots`, and quota-checked (frame bytes, strictly increasing revision,
 * commits per rate window) by `createUiFrameGuard`; this mediator supplies
 * the host clock observation and shapes the outcome for the host adapter:
 *
 * - committed: the validated frame is returned for the host shadow
 *   framebuffer/renderer. Raw guest bytes never pass through — only the
 *   guard's validated, deeply frozen frame.
 * - dropped: quota violation (oversized, stale revision, rate). No
 *   renderable frame is returned; the frozen drop trace records the reason.
 * - denied: unapproved slot throws the durable `E_CAP_DENIED` wire denial
 *   at stage `policy`; structurally invalid frames throw the stage-`ui`
 *   schema failure. Neither changes quota state beyond the guard's
 *   monotonic observation watermark.
 *
 * Every decision is journaled before its effect: the mediator journals the
 * guard's decision (granted, dropped, or denied) and only then applies the
 * pending quota-state transition, so a failed journal append leaves quota
 * state untouched and no decision exists without its journal record.
 *
 * The clock is injected (default monotonic `performance.now()`); the pure guard never reads
 * time itself. No renderer lives here: committing a frame to a real host
 * surface remains a later host-adapter slice, and its evidence is `not-run`
 * until then.
 */

import { performance } from 'node:perf_hooks';

import { deepFreeze } from '../manifest/canonical-json.mjs';
import { createUiFrameGuard } from '../policy/ui-frame-guard.mjs';
import { POLICY_STAGE } from '../policy/decision.mjs';
import { policyFail } from '../schema-error.mjs';
import { wireDenial } from '../sdk/errors.mjs';

/**
 * @typedef {import('../policy/ui-frame-guard.mjs').UiFrameGuard} UiFrameGuard
 * @typedef {Object} Tier2UiMediatorOptions
 * @property {{ pluginId: string, capabilities: Record<string, unknown> }} pack admitted Tier 2 policy pack
 * @property {number} instanceEpoch
 * @property {() => number} [now] monotonic host clock in milliseconds (default performance.now)
 * @property {{ append: (record: unknown) => unknown, appendUi: (record: unknown) => unknown }} [journal] decision journal
 * @typedef {Object} Tier2UiMediationResult
 * @property {'committed' | 'dropped'} outcome
 * @property {import('../policy/decision.mjs').PolicyDecisionRecord | import('../policy/ui-decision.mjs').UiFrameDecisionRecord} decision
 * @property {import('../sdk/ui-frame.mjs').ValidatedUiFrame | null} frame renderable only when committed
 * @property {import('../policy/ui-frame-guard.mjs').UiFrameTrace | null} trace
 */

/**
 * @param {unknown} value
 * @returns {value is Record<string, unknown>}
 */
function isPlainRecord(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * Create the UI mediator for one admitted Tier 2 pack and instance epoch.
 *
 * @param {Tier2UiMediatorOptions} options
 * @returns {{
 *   mediateUiFrame: (frame: unknown) => Tier2UiMediationResult,
 *   snapshot: () => ReturnType<UiFrameGuard['snapshot']>,
 * }}
 */
export function createTier2UiMediator(options) {
  if (
    !isPlainRecord(options) ||
    !isPlainRecord(options.pack) ||
    !isPlainRecord(options.pack.capabilities)
  ) {
    throw policyFail(
      'tier2 ui mediator options',
      'must carry an admitted Tier 2 policy pack',
      'type mismatch',
    );
  }
  const pluginId = options.pack.pluginId;
  if (typeof pluginId !== 'string' || pluginId.length === 0) {
    throw policyFail('tier2 ui mediator pack.pluginId', 'must be a non-empty string', pluginId);
  }
  const uiGroup = options.pack.capabilities.ui;
  if (!isPlainRecord(uiGroup)) {
    throw policyFail(
      'tier2 ui mediator pack.capabilities.ui',
      'must approve ui slots and limits for UI mediation',
      'missing ui capabilities',
    );
  }
  if (
    options.journal !== undefined &&
    (typeof options.journal.append !== 'function' || typeof options.journal.appendUi !== 'function')
  ) {
    throw policyFail(
      'tier2 ui mediator journal',
      'must provide append() and appendUi()',
      'type mismatch',
    );
  }
  const now = options.now ?? (() => Math.floor(performance.now()));
  if (typeof now !== 'function') {
    throw policyFail('tier2 ui mediator now', 'must be a clock function', 'type mismatch');
  }
  const guard = createUiFrameGuard({
    pluginId,
    instanceEpoch: options.instanceEpoch,
    slots: uiGroup.slots,
    maxFrameBytes: uiGroup.maxFrameBytes,
    maxHz: uiGroup.maxHz,
  });

  /**
   * Mediate one guest UI frame submission.
   *
   * @param {unknown} frameInput
   * @returns {Tier2UiMediationResult}
   */
  function mediateUiFrame(frameInput) {
    const nowMs = now();
    if (typeof nowMs !== 'number' || !Number.isFinite(nowMs)) {
      throw policyFail(
        'tier2 ui mediator clock',
        'must return a finite millisecond observation',
        'invalid clock',
      );
    }
    const evaluated = guard.evaluateCommit(frameInput, { nowMs });
    if (evaluated.denial !== null) {
      // Journal the denial decision before any effect. The denial's pending
      // transition is a no-op; it is applied only after a successful append so
      // a failed journal leaves quota state untouched.
      options.journal?.append(evaluated.decision);
      evaluated.apply();
      throw wireDenial(
        evaluated.denial.code,
        evaluated.denial.field,
        evaluated.denial.expectation,
        evaluated.denial.actual,
        POLICY_STAGE,
      );
    }
    // Journal the commit/drop decision before the quota-state effect: a failed
    // journal append propagates and the pending transition never runs.
    options.journal?.appendUi(evaluated.decision);
    evaluated.apply();
    /** @type {Tier2UiMediationResult} */
    const result = {
      outcome: evaluated.frame !== null ? 'committed' : 'dropped',
      decision: evaluated.decision,
      frame: evaluated.frame,
      trace: evaluated.trace,
    };
    return /** @type {Tier2UiMediationResult} */ (deepFreeze(result));
  }

  return Object.freeze({
    mediateUiFrame,
    snapshot: () => guard.snapshot(),
  });
}
