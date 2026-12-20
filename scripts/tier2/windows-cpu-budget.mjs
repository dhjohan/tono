/**
 * CPU-budget evidence evaluation for the Windows Tier 2
 * `TIER2-RESOURCE-LIMITS` case.
 *
 * The CPU sub-assertion previously demanded charged user time above an
 * arbitrary 5 s floor, while the approved CPU budget the launcher was given
 * (derived from the manifest's `initTimeoutMs`) was 2 s. The assertion here
 * checks the charged user time against the approved budget with a documented
 * accounting tolerance, so prompt OS quota enforcement is evidence rather
 * than a false failure.
 */

import { deriveCpuSeconds } from '../../src/membrane/host/tier2-policy-pack.mjs';

/**
 * @typedef {Object} CpuBudget
 * @property {number} cpuSeconds approved per-job CPU budget in whole seconds
 * @property {number} budget100ns same budget in 100ns accounting units
 */

/**
 * Derive the approved CPU budget from the harness fixture manifest, using the
 * same derivation the launch authorization applies.
 *
 * @param {string} manifestText
 * @returns {CpuBudget}
 */
export function cpuBudgetFromManifest(manifestText) {
  const manifest = JSON.parse(manifestText);
  const limits =
    typeof manifest === 'object' && manifest !== null && typeof manifest.capabilities === 'object'
      ? /** @type {{ capabilities?: { limits?: { initTimeoutMs?: unknown } } }} */ (manifest)
          .capabilities?.limits
      : undefined;
  const initTimeoutMs = limits?.initTimeoutMs;
  if (
    typeof initTimeoutMs !== 'number' ||
    !Number.isSafeInteger(initTimeoutMs) ||
    initTimeoutMs <= 0
  ) {
    throw new Error('manifest has no usable initTimeoutMs');
  }
  const cpuSeconds = deriveCpuSeconds(initTimeoutMs);
  return { cpuSeconds, budget100ns: cpuSeconds * 10_000_000 };
}

/**
 * Windows may terminate the job slightly before or after the configured budget
 * depending on accounting granularity and scheduling; a 10 % accounting
 * tolerance keeps the floor from being a coin flip while still proving the job
 * was charged real CPU against the approved budget.
 */
const CPU_ACCOUNTING_TOLERANCE = 0.1;

/**
 * @typedef {Object} CpuBudgetEvaluation
 * @property {boolean} ok whether the evidence is consistent with the approved CPU budget
 * @property {number} budget100ns approved budget in 100ns units
 * @property {number} budgetFloor100ns charged-user-time floor with accounting tolerance
 */

/**
 * Evaluate the CPU sub-assertion against the approved budget: the probe must
 * not have ended at the wall timeout, must have started, must have an observed
 * nonzero exit, and the job accounting must report charged user time at least
 * the budget floor. The wall deadline is a separate control: reaching it means
 * the CPU budget was not the terminator, which fails this evidence.
 *
 * @param {{
 *   status: string,
 *   exitCode: number | null,
 *   observedExit: boolean,
 *   totalUserTime100ns: number | null | undefined,
 *   cpuSeconds: number,
 * }} evidence
 * @returns {CpuBudgetEvaluation}
 */
export function evaluateCpuBudget(evidence) {
  const { status, exitCode, observedExit, totalUserTime100ns, cpuSeconds } = evidence;
  const budget100ns = cpuSeconds * 10_000_000;
  const budgetFloor100ns = Math.floor(budget100ns * (1 - CPU_ACCOUNTING_TOLERANCE));
  const ok =
    status !== 'timeout' &&
    exitCode !== null &&
    typeof exitCode === 'number' &&
    Number.isSafeInteger(exitCode) &&
    exitCode !== 0 &&
    observedExit === true &&
    typeof totalUserTime100ns === 'number' &&
    Number.isSafeInteger(totalUserTime100ns) &&
    totalUserTime100ns >= budgetFloor100ns;
  return { ok, budget100ns, budgetFloor100ns };
}

/**
 * @param {number | null | undefined} exitCode
 * @returns {string}
 */
export function formatExitCode(exitCode) {
  if (exitCode === null || exitCode === undefined) {
    return 'missing';
  }
  return `0x${(exitCode >>> 0).toString(16).toUpperCase().padStart(8, '0')}`;
}
