import { fail } from './bootstrap-error.mjs';

/**
 * @typedef {'pass' | 'fail' | 'not-run' | 'unsupported'} EvidenceStatus
 * @typedef {'direct' | 'managed'} EvidenceLaunchMode
 */

/**
 * @typedef {Object} EvidenceReport
 * @property {number} schemaVersion
 * @property {string} generatedAtUtc
 * @property {string} component
 * @property {string} hostPackage
 * @property {string} hostVersion
 * @property {string} nodeVersion
 * @property {string} os
 * @property {string} architecture
 * @property {string} caseId
 * @property {EvidenceLaunchMode} launchMode
 * @property {EvidenceStatus} status
 * @property {string} expectedResult
 * @property {string} actualResult
 * @property {string} traceReference
 * @property {number | null} pluginTier
 * @property {string | null} manifestDigest
 * @property {string | null} lockDigest
 * @property {string | null} pluginDigest
 * @property {string | null} configurationDigest
 * @property {string | null} adapterDigest
 * @property {string | null} trapReason
 * @property {string | null} quarantineReason
 * @property {Record<string, unknown> | null} failureDiagnostic
 * @property {string | null} notRunReason
 * @property {string[]} capabilityDecisionIds
 */

export const EVIDENCE_REPORT_SCHEMA_VERSION = 1;

/** @type {readonly EvidenceStatus[]} */
export const EVIDENCE_STATUSES = Object.freeze(['pass', 'fail', 'not-run', 'unsupported']);

/** @type {readonly EvidenceLaunchMode[]} */
export const EVIDENCE_LAUNCH_MODES = Object.freeze(['direct', 'managed']);

const EVIDENCE_STAGE = 'evidence-report';
const DIGEST_PATTERN = /^[0-9a-f]{64}$/;
const STATUSES = /** @type {readonly string[]} */ (EVIDENCE_STATUSES);
const LAUNCH_MODES = /** @type {readonly string[]} */ (EVIDENCE_LAUNCH_MODES);

/**
 * Render an invalid input value for the structured diagnostic `actual` field.
 *
 * @param {unknown} value
 * @returns {string}
 */
function describeActual(value) {
  if (value === undefined) {
    return 'undefined';
  }
  const serialized = JSON.stringify(value);
  return serialized === undefined ? String(value) : serialized;
}

/**
 * @param {unknown} value
 * @returns {string}
 */
function readGeneratedAtUtc(value) {
  if (value === undefined) {
    return new Date().toISOString();
  }
  if (typeof value !== 'string' || value.length === 0 || Number.isNaN(Date.parse(value))) {
    fail(EVIDENCE_STAGE, 'ISO-8601 date-time string for generatedAtUtc', describeActual(value));
  }
  return value;
}

/**
 * @param {unknown} value
 * @param {string} field
 * @returns {string}
 */
function requireString(value, field) {
  if (typeof value !== 'string' || value.length === 0) {
    fail(EVIDENCE_STAGE, `non-empty string for ${field}`, describeActual(value));
  }
  return value;
}

/**
 * @param {unknown} value
 * @param {string} field
 * @returns {string | null}
 */
function readNullableString(value, field) {
  if (value === undefined || value === null) {
    return null;
  }
  return requireString(value, field);
}

/**
 * @param {unknown} value
 * @param {string} field
 * @returns {string | null}
 */
function readNullableDigest(value, field) {
  if (value === undefined || value === null) {
    return null;
  }
  if (typeof value !== 'string' || !DIGEST_PATTERN.test(value)) {
    fail(
      EVIDENCE_STAGE,
      `null or 64-char lowercase hex digest for ${field}`,
      describeActual(value),
    );
  }
  return value;
}

/**
 * @param {unknown} value
 * @returns {number | null}
 */
function readNullablePluginTier(value) {
  if (value === undefined || value === null) {
    return null;
  }
  if (typeof value !== 'number' || !Number.isInteger(value) || value < 0) {
    fail(EVIDENCE_STAGE, 'null or non-negative integer for pluginTier', describeActual(value));
  }
  return value;
}

/**
 * @param {unknown} value
 * @returns {Record<string, unknown> | null}
 */
function readNullableFailureDiagnostic(value) {
  if (value === undefined || value === null) {
    return null;
  }
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    fail(EVIDENCE_STAGE, 'null or plain object for failureDiagnostic', describeActual(value));
  }
  const record = /** @type {Record<string, unknown>} */ (value);
  if (record.membrane !== 'bootstrap-fail') {
    fail(
      EVIDENCE_STAGE,
      "failureDiagnostic.membrane === 'bootstrap-fail'",
      describeActual(record.membrane),
    );
  }
  return record;
}

/**
 * Recursively freeze a plain-object graph so reports cannot be mutated.
 *
 * @template T
 * @param {T} value
 * @returns {T}
 */
function deepFreeze(value) {
  if (typeof value === 'object' && value !== null) {
    for (const key of Object.keys(value)) {
      deepFreeze(/** @type {Record<string, unknown>} */ (value)[key]);
    }
    Object.freeze(value);
  }
  return value;
}

/**
 * Validate one harness evidence summary against the frozen contract in
 * `docs/bootstrap-verification-contract.md` §11 and return a deeply frozen
 * report containing every documented field. Missing explicit-null-allowed
 * fields become `null`; a missing `capabilityDecisionIds` becomes `[]`.
 * `generatedAtUtc`, `os`, `architecture`, and `nodeVersion` default from the
 * executing process/Date and may be overridden explicitly. Any invalid input
 * fails closed with a structured `MembraneBootstrapError`; the builder never
 * guesses or fills a missing required field.
 *
 * @param {unknown} input
 * @returns {EvidenceReport}
 */
export function createEvidenceReport(input) {
  if (typeof input !== 'object' || input === null || Array.isArray(input)) {
    fail(EVIDENCE_STAGE, 'plain object input', describeActual(input));
  }
  const fields = /** @type {Record<string, unknown>} */ (input);

  if (fields.schemaVersion !== EVIDENCE_REPORT_SCHEMA_VERSION) {
    fail(
      EVIDENCE_STAGE,
      `schemaVersion ${EVIDENCE_REPORT_SCHEMA_VERSION}`,
      describeActual(fields.schemaVersion),
    );
  }

  const status = requireString(fields.status, 'status');
  if (!STATUSES.includes(status)) {
    fail(EVIDENCE_STAGE, `status in [${STATUSES.join(', ')}]`, status);
  }

  const launchMode = requireString(fields.launchMode, 'launchMode');
  if (!LAUNCH_MODES.includes(launchMode)) {
    fail(EVIDENCE_STAGE, `launchMode in [${LAUNCH_MODES.join(', ')}]`, launchMode);
  }

  const report = {
    schemaVersion: EVIDENCE_REPORT_SCHEMA_VERSION,
    generatedAtUtc: readGeneratedAtUtc(fields.generatedAtUtc),
    component: requireString(fields.component, 'component'),
    hostPackage: requireString(fields.hostPackage, 'hostPackage'),
    hostVersion: requireString(fields.hostVersion, 'hostVersion'),
    nodeVersion:
      fields.nodeVersion === undefined
        ? process.versions.node
        : requireString(fields.nodeVersion, 'nodeVersion'),
    os: fields.os === undefined ? process.platform : requireString(fields.os, 'os'),
    architecture:
      fields.architecture === undefined
        ? process.arch
        : requireString(fields.architecture, 'architecture'),
    caseId: requireString(fields.caseId, 'caseId'),
    launchMode: /** @type {EvidenceLaunchMode} */ (launchMode),
    status: /** @type {EvidenceStatus} */ (status),
    expectedResult: requireString(fields.expectedResult, 'expectedResult'),
    actualResult: requireString(fields.actualResult, 'actualResult'),
    traceReference: requireString(fields.traceReference, 'traceReference'),
    pluginTier: readNullablePluginTier(fields.pluginTier),
    manifestDigest: readNullableDigest(fields.manifestDigest, 'manifestDigest'),
    lockDigest: readNullableDigest(fields.lockDigest, 'lockDigest'),
    pluginDigest: readNullableDigest(fields.pluginDigest, 'pluginDigest'),
    configurationDigest: readNullableDigest(fields.configurationDigest, 'configurationDigest'),
    adapterDigest: readNullableDigest(fields.adapterDigest, 'adapterDigest'),
    trapReason: readNullableString(fields.trapReason, 'trapReason'),
    quarantineReason: readNullableString(fields.quarantineReason, 'quarantineReason'),
    failureDiagnostic: readNullableFailureDiagnostic(fields.failureDiagnostic),
    notRunReason: readNullableString(fields.notRunReason, 'notRunReason'),
    capabilityDecisionIds: readCapabilityDecisionIds(fields.capabilityDecisionIds),
  };

  if (report.status === 'not-run' && report.notRunReason === null) {
    fail(EVIDENCE_STAGE, "non-null notRunReason when status is 'not-run'", 'null');
  }
  if (report.status !== 'not-run' && report.notRunReason !== null) {
    fail(
      EVIDENCE_STAGE,
      `null notRunReason when status is '${report.status}'`,
      report.notRunReason,
    );
  }

  return deepFreeze(report);
}

/**
 * @param {unknown} value
 * @returns {string[]}
 */
function readCapabilityDecisionIds(value) {
  if (value === undefined) {
    return [];
  }
  if (!Array.isArray(value)) {
    fail(EVIDENCE_STAGE, 'array of strings for capabilityDecisionIds', describeActual(value));
  }
  return value.map((entry) => requireString(entry, 'capabilityDecisionIds entry'));
}
