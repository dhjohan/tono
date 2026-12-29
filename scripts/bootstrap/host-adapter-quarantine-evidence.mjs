/**
 * Pure evaluation for the protected quarantine admission harness
 * (`PI-HOST-ADAPTER-QUARANTINE`, ADR 0007 addendum).
 *
 * The harness proves the Tier 0/1 managed host-adapter admission gate on the
 * retained targets: an exact quarantine content identity and a re-approved
 * policy pack with the same identity are refused with the frozen
 * `E_GUEST_QUARANTINED` / stage `policy` denial before any `host_spawn`; a
 * malformed store is refused with `E_SCHEMA_INVALID` at stage `lockfile`; and a
 * released (empty) store launches the pinned pi host through the real adapter
 * with a clean readiness/disposal lifecycle. Fail closed on every missing or
 * malformed input.
 */

import {
  adapterRecords,
  launchProvenanceChecks,
  lifecycleCounts,
} from './host-adapter-reload-evidence.mjs';

const DECISION_ID_PATTERN = /dec-[0-9a-f]{16}/;

/**
 * @typedef {Object} RefusalObservation
 * @property {string | null} errorCode
 * @property {string | null} errorStage
 * @property {string | null} errorMessage
 * @property {boolean} traceExists
 * @property {boolean} runRootExists
 */

/**
 * @param {RefusalObservation} refusal
 * @param {string} label
 * @param {string[]} failures
 * @param {{ code: string, stage: string, decision?: boolean, pluginId?: string | null }} expected
 */
function refusalChecks(refusal, label, failures, expected) {
  if (refusal.errorCode !== expected.code) {
    failures.push(`${label}: expected ${expected.code}, found ${String(refusal.errorCode)}`);
  }
  if (refusal.errorStage !== expected.stage) {
    failures.push(
      `${label}: expected stage ${expected.stage}, found ${String(refusal.errorStage)}`,
    );
  }
  if (expected.decision === true) {
    if (
      typeof refusal.errorMessage !== 'string' ||
      !DECISION_ID_PATTERN.test(refusal.errorMessage)
    ) {
      failures.push(`${label}: denial did not include a dec-* decision id`);
    }
    if (typeof expected.pluginId !== 'string' || expected.pluginId.length === 0) {
      failures.push(`${label}: expected pluginId is missing`);
    } else if (!String(refusal.errorMessage).includes(expected.pluginId)) {
      failures.push(`${label}: denial scope did not name the quarantined plugin`);
    }
  }
  if (refusal.traceExists) {
    failures.push(`${label}: trace exists, so a host_spawn was possible`);
  }
  if (refusal.runRootExists) {
    failures.push(`${label}: refused launch created a run root`);
  }
}

/**
 * @param {{
 *   errorMessage: string | null,
 *   expectedRunId?: string | null,
 *   expectedAdapterDigest?: string | null,
 *   expectedPluginId?: string | null,
 *   originalApprovalId?: string | null,
 *   reapprovedApprovalId?: string | null,
 *   originalPolicyDigest?: string | null,
 *   reapprovedPolicyDigest?: string | null,
 *   denied: RefusalObservation,
 *   reapproved: RefusalObservation,
 *   malformed: RefusalObservation,
 *   released: {
 *     records: import('../../src/bootstrap/trace.mjs').TraceRecord[],
 *     errorMessage: string | null,
 *     hostExitCode: number | null,
 *     hostSignalCode: string | null,
 *     hostForcedTermination: boolean,
 *   },
 * }} input
 * @returns {{ status: 'pass' | 'fail', failures: string[], counts: Record<string, number> }}
 */
export function evaluateQuarantineEvidence(input) {
  /** @type {string[]} */
  const failures = [];
  if (input.errorMessage !== null) {
    failures.push(`case reported error: ${input.errorMessage}`);
  }
  const pluginId = input.expectedPluginId ?? null;

  refusalChecks(input.denied, 'denied', failures, {
    code: 'E_GUEST_QUARANTINED',
    stage: 'policy',
    decision: true,
    pluginId,
  });

  if (typeof input.originalApprovalId !== 'string' || input.originalApprovalId.length === 0) {
    failures.push('original approvalId is missing');
  }
  if (typeof input.reapprovedApprovalId !== 'string' || input.reapprovedApprovalId.length === 0) {
    failures.push('reapproved approvalId is missing');
  }
  if (
    typeof input.originalApprovalId === 'string' &&
    typeof input.reapprovedApprovalId === 'string' &&
    input.originalApprovalId === input.reapprovedApprovalId
  ) {
    failures.push('re-approval did not use a distinct approvalId');
  }
  if (
    typeof input.originalPolicyDigest !== 'string' ||
    typeof input.reapprovedPolicyDigest !== 'string' ||
    input.originalPolicyDigest === input.reapprovedPolicyDigest
  ) {
    failures.push('re-approval did not change the bound policy digest');
  }
  refusalChecks(input.reapproved, 'reapproved', failures, {
    code: 'E_GUEST_QUARANTINED',
    stage: 'policy',
    decision: true,
    pluginId,
  });
  refusalChecks(input.malformed, 'malformed', failures, {
    code: 'E_SCHEMA_INVALID',
    stage: 'lockfile',
  });

  const released = input.released;
  if (released.errorMessage !== null) {
    failures.push(`released launch reported error: ${released.errorMessage}`);
  }
  if (
    released.hostExitCode !== 0 ||
    released.hostSignalCode !== null ||
    released.hostForcedTermination === true
  ) {
    failures.push(
      `released pi host did not exit gracefully with code 0 and no signal (exitCode=${String(released.hostExitCode)}, signal=${String(released.hostSignalCode)}, forced=${String(released.hostForcedTermination)})`,
    );
  }
  launchProvenanceChecks(released.records, failures, input.expectedRunId ?? null);
  const adapter = adapterRecords(released.records);
  if (
    typeof input.expectedAdapterDigest !== 'string' ||
    !/^[0-9a-f]{64}$/.test(input.expectedAdapterDigest)
  ) {
    failures.push('expected adapter digest is missing or malformed');
  } else if (adapter.some((record) => record.artifactDigest !== input.expectedAdapterDigest)) {
    failures.push('released adapter trace records do not carry the expected adapter digest');
  }
  const lifecycle = lifecycleCounts(adapter);
  if (lifecycle.imports !== 1) {
    failures.push(`expected exactly 1 adapter_import, found ${lifecycle.imports}`);
  }
  if (lifecycle.ready !== 1) {
    failures.push(`expected exactly 1 membrane_ready, found ${lifecycle.ready}`);
  }
  if (lifecycle.disposes < 1) {
    failures.push('expected at least 1 adapter_dispose after shutdown');
  }
  const lifecycleOrder = adapter.map((record) => record.eventType);
  if (
    JSON.stringify(lifecycleOrder) !==
    JSON.stringify(['adapter_import', 'membrane_ready', 'adapter_dispose'])
  ) {
    failures.push(
      `expected released trace lifecycle adapter_import,membrane_ready,adapter_dispose, found ${lifecycleOrder.join(',')}`,
    );
  }

  const hostSpawns = released.records.filter((record) => record.eventType === 'host_spawn');
  const counts = {
    refusedDeniedTraces: input.denied.traceExists ? 1 : 0,
    refusedReapprovedTraces: input.reapproved.traceExists ? 1 : 0,
    refusedMalformedTraces: input.malformed.traceExists ? 1 : 0,
    releasedHostSpawn: hostSpawns.length,
    releasedAdapterImport: lifecycle.imports,
    releasedReady: lifecycle.ready,
    releasedDispose: lifecycle.disposes,
  };
  return {
    status: failures.length === 0 ? 'pass' : 'fail',
    failures,
    counts,
  };
}
