/**
 * Kernel-harness trace records and evidence reports.
 *
 * These records are deliberately separate from the pi-shaped bootstrap evidence
 * schema. They describe a single kernel backend, target, and owned scenario. They do
 * not claim host support, a host adapter, real UI/network/filesystem/secret behavior,
 * or any capability beyond the host policy decisions linked by `decisionId`.
 */

import { deepFreeze } from '../manifest/canonical-json.mjs';
import { kernelFail } from '../schema-error.mjs';
import {
  KERNEL_BACKENDS,
  readKernelBackend,
  readKernelDigest,
  readKernelInteger,
  readKernelString,
} from './diagnostics.mjs';

/** The closed kernel trace event vocabulary of `docs/kernel-runtime-spec.md` §9. */
export const KERNEL_TRACE_EVENTS = Object.freeze([
  'kernel_admit',
  'guest_instantiate',
  'capability_granted',
  'capability_denied',
  'ui_frame_commit',
  'ui_frame_drop',
  'ui_frame_reject',
  'guest_trap',
  'guest_quarantine_enter',
  'guest_dispose',
  'backend_exit',
]);

/** Evidence statuses, shared with the repository evidence discipline. */
export const KERNEL_EVIDENCE_STATUSES = Object.freeze(['pass', 'fail', 'not-run', 'unsupported']);

/** Trap classes of the runtime contract. */
export const KERNEL_TRAP_CLASSES = Object.freeze([
  'fuel',
  'memory',
  'guest',
  'deadline',
  'protocol',
  'backend',
]);

const TRACE_EVENT_SET = new Set(KERNEL_TRACE_EVENTS);
const EVIDENCE_STATUS_SET = new Set(KERNEL_EVIDENCE_STATUSES);
const TRAP_CLASS_SET = new Set(KERNEL_TRAP_CLASSES);
const IDENTIFIER_PATTERN = /^[a-z][a-z0-9-]{0,62}$/;
const DECISION_ID_PATTERN = /^dec-[0-9a-f]{16}$/;

/**
 * @typedef {Object} KernelTraceInput
 * @property {number} sequence
 * @property {string} event
 * @property {'quickjs' | 'wasmtime'} backend
 * @property {string} instanceId
 * @property {string} pluginId
 * @property {number} instanceEpoch
 * @property {string | null} [decisionId]
 * @property {string | null} [code]
 * @property {string | null} [stage]
 * @property {string | null} [slot]
 * @property {string | null} [reasonClass]
 * @property {string | null} [trapClass]
 */

/**
 * Create one frozen, sanitized kernel trace record. Only structural metadata is
 * accepted; guest source, raw payloads, secrets, absolute paths, and environment
 * values are not fields of this record.
 *
 * @param {KernelTraceInput} input
 * @returns {Readonly<KernelTraceInput>}
 */
export function createKernelTrace(input) {
  const sequence = readKernelInteger(
    input.sequence,
    'kernel trace.sequence',
    1,
    Number.MAX_SAFE_INTEGER,
  );
  const event = readKernelString(input.event, 'kernel trace.event', 64);
  if (!TRACE_EVENT_SET.has(event)) {
    throw kernelFail(
      'kernel trace.event',
      `must be one of: ${KERNEL_TRACE_EVENTS.join(', ')}`,
      event,
    );
  }
  const backend = readKernelBackend(input.backend, 'kernel trace.backend');
  const instanceId = readKernelString(input.instanceId, 'kernel trace.instanceId', 128);
  const pluginId = readKernelString(input.pluginId, 'kernel trace.pluginId', 63);
  if (!IDENTIFIER_PATTERN.test(pluginId) || pluginId.endsWith('-')) {
    throw kernelFail(
      'kernel trace.pluginId',
      'must be a lowercase ASCII identifier of 1-63 characters',
      pluginId,
    );
  }
  const instanceEpoch = readKernelInteger(
    input.instanceEpoch,
    'kernel trace.instanceEpoch',
    1,
    Number.MAX_SAFE_INTEGER,
  );
  const decisionId = readOptionalTraceText(input.decisionId, 'kernel trace.decisionId', 32);
  if (decisionId !== null && !DECISION_ID_PATTERN.test(decisionId)) {
    throw kernelFail(
      'kernel trace.decisionId',
      'must match the frozen decision-id shape',
      decisionId,
    );
  }
  const code = readOptionalTraceText(input.code, 'kernel trace.code', 64);
  const stage = readOptionalTraceText(input.stage, 'kernel trace.stage', 32);
  const slot = readOptionalTraceText(input.slot, 'kernel trace.slot', 64);
  const reasonClass = readOptionalTraceText(input.reasonClass, 'kernel trace.reasonClass', 32);
  const trapClass = readOptionalTraceText(input.trapClass, 'kernel trace.trapClass', 32);
  if (trapClass !== null && !TRAP_CLASS_SET.has(trapClass)) {
    throw kernelFail('kernel trace.trapClass', 'must be a frozen trap class', trapClass);
  }
  return /** @type {Readonly<KernelTraceInput>} */ (
    deepFreeze({
      sequence,
      event,
      backend,
      instanceId,
      pluginId,
      instanceEpoch,
      decisionId,
      code,
      stage,
      slot,
      reasonClass,
      trapClass,
    })
  );
}

/**
 * @param {unknown} value
 * @param {string} field
 * @param {number} maxLength
 * @returns {string | null}
 */
function readOptionalTraceText(value, field, maxLength) {
  if (value === undefined || value === null) {
    return null;
  }
  return readKernelString(value, field, maxLength);
}

/**
 * @typedef {Object} KernelEvidenceInput
 * @property {string} [generatedAtUtc]
 * @property {'quickjs' | 'wasmtime'} backend
 * @property {string} backendVersion
 * @property {string} runtimeArtifactDigest
 * @property {string} artifactDigest
 * @property {string} instanceEpochLabel
 * @property {string} caseId
 * @property {string} [variant]
 * @property {string} nodeVersion
 * @property {string | null} [rustVersion]
 * @property {string} os
 * @property {string} architecture
 * @property {'pass' | 'fail' | 'not-run' | 'unsupported'} status
 * @property {string} expectedResult
 * @property {string} actualResult
 * @property {string | null} [trapClass]
 * @property {boolean} disposed
 * @property {boolean} exitObserved
 * @property {number} retainedResources
 * @property {string[]} capabilityDecisionIds
 * @property {string | null} [notRunReason]
 */

/**
 * Create one frozen kernel evidence report. The caller supplies the exact executing
 * target and backend identity; the builder never guesses a missing required value.
 *
 * @param {KernelEvidenceInput} input
 * @returns {Readonly<Record<string, unknown>>}
 */
export function createKernelEvidenceReport(input) {
  const generatedAtUtc =
    input.generatedAtUtc === undefined ? new Date().toISOString() : input.generatedAtUtc;
  if (Number.isNaN(Date.parse(generatedAtUtc))) {
    throw kernelFail(
      'kernel evidence.generatedAtUtc',
      'must be an ISO-8601 date-time',
      generatedAtUtc,
    );
  }
  const status = readKernelString(input.status, 'kernel evidence.status', 16);
  if (!EVIDENCE_STATUS_SET.has(status)) {
    throw kernelFail(
      'kernel evidence.status',
      `must be one of: ${KERNEL_EVIDENCE_STATUSES.join(', ')}`,
      status,
    );
  }
  const trapClass = input.trapClass ?? null;
  if (trapClass !== null && !TRAP_CLASS_SET.has(trapClass)) {
    throw kernelFail('kernel evidence.trapClass', 'must be a frozen trap class or null', trapClass);
  }
  const notRunReason = input.notRunReason ?? null;
  if (status === 'not-run' && notRunReason === null) {
    throw kernelFail(
      'kernel evidence.notRunReason',
      "must be non-null when status is 'not-run'",
      null,
    );
  }
  if (status !== 'not-run' && notRunReason !== null) {
    throw kernelFail(
      'kernel evidence.notRunReason',
      `must be null when status is '${status}'`,
      notRunReason,
    );
  }
  if (!Array.isArray(input.capabilityDecisionIds)) {
    throw kernelFail(
      'kernel evidence.capabilityDecisionIds',
      'must be an array of decision IDs',
      input.capabilityDecisionIds,
    );
  }
  const seenDecisionIds = new Set();
  const capabilityDecisionIds = input.capabilityDecisionIds.map((decisionId, index) => {
    if (typeof decisionId !== 'string' || !DECISION_ID_PATTERN.test(decisionId)) {
      throw kernelFail(
        `kernel evidence.capabilityDecisionIds[${index}]`,
        'must match the frozen decision-id shape',
        decisionId,
      );
    }
    if (seenDecisionIds.has(decisionId)) {
      throw kernelFail(
        `kernel evidence.capabilityDecisionIds[${index}]`,
        'must be unique across the report',
        decisionId,
      );
    }
    seenDecisionIds.add(decisionId);
    return decisionId;
  });
  if (typeof input.disposed !== 'boolean' || typeof input.exitObserved !== 'boolean') {
    throw kernelFail(
      'kernel evidence lifecycle fields',
      'disposed and exitObserved must be booleans',
      `${String(input.disposed)}/${String(input.exitObserved)}`,
    );
  }
  const retainedResources = readKernelInteger(
    input.retainedResources,
    'kernel evidence.retainedResources',
    0,
    Number.MAX_SAFE_INTEGER,
  );

  return /** @type {Readonly<Record<string, unknown>>} */ (
    deepFreeze({
      schemaVersion: 1,
      generatedAtUtc,
      surface: 'kernel-harness',
      backend: readKernelBackend(input.backend, 'kernel evidence.backend'),
      backendVersion: readKernelString(input.backendVersion, 'kernel evidence.backendVersion', 128),
      runtimeArtifactDigest: readKernelDigest(
        input.runtimeArtifactDigest,
        'kernel evidence.runtimeArtifactDigest',
      ),
      artifactDigest: readKernelDigest(input.artifactDigest, 'kernel evidence.artifactDigest'),
      instanceEpoch: readKernelString(
        input.instanceEpochLabel,
        'kernel evidence.instanceEpoch',
        160,
      ),
      caseId: readKernelString(input.caseId, 'kernel evidence.caseId', 64),
      variant:
        input.variant === undefined
          ? null
          : readKernelString(input.variant, 'kernel evidence.variant', 128),
      nodeVersion: readKernelString(input.nodeVersion, 'kernel evidence.nodeVersion', 64),
      rustVersion:
        input.rustVersion === undefined || input.rustVersion === null
          ? null
          : readKernelString(input.rustVersion, 'kernel evidence.rustVersion', 64),
      os: readKernelString(input.os, 'kernel evidence.os', 64),
      architecture: readKernelString(input.architecture, 'kernel evidence.architecture', 64),
      status,
      expectedResult: readKernelString(
        input.expectedResult,
        'kernel evidence.expectedResult',
        1024,
      ),
      actualResult: readKernelString(input.actualResult, 'kernel evidence.actualResult', 1024),
      trapClass,
      disposed: input.disposed,
      exitObserved: input.exitObserved,
      retainedResources,
      capabilityDecisionIds,
      notRunReason,
    })
  );
}

/**
 * @typedef {Object} KernelParityInput
 * @property {string} [generatedAtUtc]
 * @property {string} pairId
 * @property {'quickjs' | 'wasmtime'} leftBackend
 * @property {'quickjs' | 'wasmtime'} rightBackend
 * @property {string} leftRuntimeArtifactDigest
 * @property {string} rightRuntimeArtifactDigest
 * @property {string} guestArtifactDigest
 * @property {'pass' | 'fail' | 'not-run' | 'unsupported'} status
 * @property {string} expectedResult
 * @property {string} actualResult
 * @property {string | null} [trapClass]
 * @property {number} decisionCount
 * @property {boolean} disposed
 * @property {boolean} exitObserved
 * @property {number} retainedResources
 * @property {string} nodeVersion
 * @property {string | null} [rustVersion]
 * @property {string} os
 * @property {string} architecture
 * @property {string | null} [notRunReason]
 */

/**
 * Create one frozen cross-kernel parity report. This report describes the normalized
 * comparison only; backend-specific traces and generated decision IDs stay in raw local
 * evidence.
 *
 * @param {KernelParityInput} input
 * @returns {Readonly<Record<string, unknown>>}
 */
export function createKernelParityReport(input) {
  const generatedAtUtc =
    input.generatedAtUtc === undefined ? new Date().toISOString() : input.generatedAtUtc;
  if (Number.isNaN(Date.parse(generatedAtUtc))) {
    throw kernelFail(
      'kernel parity.generatedAtUtc',
      'must be an ISO-8601 date-time',
      generatedAtUtc,
    );
  }
  const leftBackend = readKernelBackend(input.leftBackend, 'kernel parity.leftBackend');
  const rightBackend = readKernelBackend(input.rightBackend, 'kernel parity.rightBackend');
  if (leftBackend === rightBackend) {
    throw kernelFail('kernel parity backends', 'must name two different backends', leftBackend);
  }
  const status = readKernelString(input.status, 'kernel parity.status', 16);
  if (!EVIDENCE_STATUS_SET.has(status)) {
    throw kernelFail(
      'kernel parity.status',
      `must be one of: ${KERNEL_EVIDENCE_STATUSES.join(', ')}`,
      status,
    );
  }
  const notRunReason = input.notRunReason ?? null;
  if (status === 'not-run' && notRunReason === null) {
    throw kernelFail(
      'kernel parity.notRunReason',
      "must be non-null when status is 'not-run'",
      null,
    );
  }
  if (status !== 'not-run' && notRunReason !== null) {
    throw kernelFail(
      'kernel parity.notRunReason',
      `must be null when status is '${status}'`,
      notRunReason,
    );
  }
  const trapClass = input.trapClass ?? null;
  if (trapClass !== null && !TRAP_CLASS_SET.has(trapClass)) {
    throw kernelFail('kernel parity.trapClass', 'must be a frozen trap class or null', trapClass);
  }
  if (typeof input.disposed !== 'boolean' || typeof input.exitObserved !== 'boolean') {
    throw kernelFail(
      'kernel parity lifecycle fields',
      'disposed and exitObserved must be booleans',
      `${String(input.disposed)}/${String(input.exitObserved)}`,
    );
  }
  return /** @type {Readonly<Record<string, unknown>>} */ (
    deepFreeze({
      schemaVersion: 1,
      generatedAtUtc,
      surface: 'kernel-parity',
      pairId: readKernelString(input.pairId, 'kernel parity.pairId', 64),
      leftBackend,
      rightBackend,
      leftRuntimeArtifactDigest: readKernelDigest(
        input.leftRuntimeArtifactDigest,
        'kernel parity.leftRuntimeArtifactDigest',
      ),
      rightRuntimeArtifactDigest: readKernelDigest(
        input.rightRuntimeArtifactDigest,
        'kernel parity.rightRuntimeArtifactDigest',
      ),
      guestArtifactDigest: readKernelDigest(
        input.guestArtifactDigest,
        'kernel parity.guestArtifactDigest',
      ),
      status,
      expectedResult: readKernelString(input.expectedResult, 'kernel parity.expectedResult', 1024),
      actualResult: readKernelString(input.actualResult, 'kernel parity.actualResult', 1024),
      trapClass,
      decisionCount: readKernelInteger(
        input.decisionCount,
        'kernel parity.decisionCount',
        0,
        Number.MAX_SAFE_INTEGER,
      ),
      disposed: input.disposed,
      exitObserved: input.exitObserved,
      retainedResources: readKernelInteger(
        input.retainedResources,
        'kernel parity.retainedResources',
        0,
        Number.MAX_SAFE_INTEGER,
      ),
      nodeVersion: readKernelString(input.nodeVersion, 'kernel parity.nodeVersion', 64),
      rustVersion:
        input.rustVersion === undefined || input.rustVersion === null
          ? null
          : readKernelString(input.rustVersion, 'kernel parity.rustVersion', 64),
      os: readKernelString(input.os, 'kernel parity.os', 64),
      architecture: readKernelString(input.architecture, 'kernel parity.architecture', 64),
      notRunReason,
    })
  );
}

/** Exported for architecture guards that verify the closed backend vocabulary. */
export const KERNEL_EVIDENCE_BACKENDS = KERNEL_BACKENDS;
