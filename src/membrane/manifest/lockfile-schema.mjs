import { schemaFail, SchemaError } from '../schema-error.mjs';
import { parseStrictJson } from '../json/strict-json.mjs';
import { deepFreeze } from './canonical-json.mjs';
import {
  computeCapabilitiesDigest,
  computeManifestDigest,
  validateHostContracts,
  validateIdentifier,
  validateManifest,
  validateSha256Literal,
  validateStrictSemver,
  validateTier,
} from './manifest-schema.mjs';

/**
 * @typedef {Object} ValidatedLockfile
 * @property {number} lockVersion
 * @property {import('./manifest-schema.mjs').ValidatedLockEntry[]} entries
 * @typedef {Object} VerifiedLock
 * @property {import('./manifest-schema.mjs').ValidatedManifest} manifest
 * @property {import('./manifest-schema.mjs').ValidatedLockEntry} entry
 */

export const LOCK_VERSION = 1;

const LOCK_TOP_LEVEL_KEYS = new Set(['lockVersion', 'entries']);
const LOCK_ENTRY_KEYS = new Set([
  'pluginId',
  'version',
  'tier',
  'entrySha256',
  'manifestSha256',
  'capabilitiesSha256',
  'hostContracts',
  'approvalId',
]);
const APPROVAL_ID_MAX_LENGTH = 128;

/**
 * @param {unknown} value
 * @returns {value is Record<string, unknown>}
 */
function isRecord(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * @param {Record<string, unknown>} record
 * @param {Set<string>} allowedKeys
 * @param {string} field
 */
function checkClosedKeys(record, allowedKeys, field) {
  for (const key of Object.keys(record)) {
    if (!allowedKeys.has(key)) {
      throw schemaFail('lockfile', `${field}.${key}`, 'is not a permitted field', key);
    }
  }
}

/**
 * @param {Record<string, unknown>} record
 * @param {Set<string>} requiredKeys
 * @param {string} field
 */
function checkRequiredKeys(record, requiredKeys, field) {
  for (const key of requiredKeys) {
    if (!(key in record)) {
      throw schemaFail('lockfile', `${field}.${key}`, 'is required', undefined);
    }
  }
}

/**
 * @param {unknown} value
 * @returns {string}
 */
function validateApprovalId(value) {
  if (typeof value !== 'string' || value.length === 0) {
    throw schemaFail('lockfile', 'entry.approvalId', 'must be a non-empty string', value);
  }
  if (value.length > APPROVAL_ID_MAX_LENGTH) {
    throw schemaFail(
      'lockfile',
      'entry.approvalId',
      `must be at most ${APPROVAL_ID_MAX_LENGTH} characters`,
      value,
    );
  }
  if (/[\r\n]/.test(value)) {
    throw schemaFail('lockfile', 'entry.approvalId', 'must not contain line breaks', value);
  }
  return value;
}

/**
 * Validate one lock entry. Returns a deeply frozen clone in canonical field order.
 *
 * @param {unknown} value
 * @returns {import('./manifest-schema.mjs').ValidatedLockEntry}
 */
export function validateLockEntry(value) {
  if (!isRecord(value)) {
    throw schemaFail('lockfile', 'entry', 'must be a plain object', value);
  }
  checkClosedKeys(value, LOCK_ENTRY_KEYS, 'entry');
  checkRequiredKeys(value, LOCK_ENTRY_KEYS, 'entry');

  /** @type {import('./manifest-schema.mjs').ValidatedLockEntry} */
  const entry = {
    pluginId: validateIdentifier(value.pluginId, 'entry.pluginId', 'lockfile'),
    version: validateStrictSemver(value.version, 'entry.version', 'lockfile'),
    tier: validateTier(value.tier, 'entry.tier', 'lockfile'),
    entrySha256: validateSha256Literal(value.entrySha256, 'entry.entrySha256', 'lockfile'),
    manifestSha256: validateSha256Literal(value.manifestSha256, 'entry.manifestSha256', 'lockfile'),
    capabilitiesSha256: validateSha256Literal(
      value.capabilitiesSha256,
      'entry.capabilitiesSha256',
      'lockfile',
    ),
    hostContracts: validateHostContracts(value.hostContracts, 'lockfile'),
    approvalId: validateApprovalId(value.approvalId),
  };

  return /** @type {import('./manifest-schema.mjs').ValidatedLockEntry} */ (deepFreeze(entry));
}

/**
 * Validate a lockfile. Rejects malformed structure and duplicate `pluginId@version` entries.
 *
 * @param {unknown} value
 * @returns {ValidatedLockfile}
 */
export function validateLockfile(value) {
  if (!isRecord(value)) {
    throw schemaFail('lockfile', 'lockfile', 'must be a plain object', value);
  }
  checkClosedKeys(value, LOCK_TOP_LEVEL_KEYS, 'lockfile');
  if (value.lockVersion !== LOCK_VERSION) {
    throw schemaFail(
      'lockfile',
      'lockVersion',
      `must be exactly ${LOCK_VERSION}`,
      value.lockVersion,
    );
  }
  if (!Array.isArray(value.entries)) {
    throw schemaFail('lockfile', 'entries', 'must be an array', value.entries);
  }

  const entries = /** @type {import('./manifest-schema.mjs').ValidatedLockEntry[]} */ ([]);
  const seen = new Set();
  for (const rawEntry of value.entries) {
    const entry = validateLockEntry(rawEntry);
    const entryKey = `${entry.pluginId}@${entry.version}`;
    if (seen.has(entryKey)) {
      throw schemaFail('lockfile', 'entries', 'must be unique by pluginId@version', entryKey);
    }
    seen.add(entryKey);
    entries.push(entry);
  }

  /** @type {ValidatedLockfile} */
  const lockfile = { lockVersion: LOCK_VERSION, entries };
  return /** @type {ValidatedLockfile} */ (deepFreeze(lockfile));
}

/**
 * @param {string} field
 * @param {string} expected
 * @param {unknown} actual
 * @returns {SchemaError}
 */
function integrityFail(field, expected, actual) {
  return new SchemaError(
    'E_INTEGRITY_MISMATCH',
    'lockfile',
    `${field} ${expected}`,
    String(actual),
  );
}

/**
 * Validate a manifest against one lock entry. The manifest and entry must be individually
 * well-formed; the matching rules are exact equality, never tolerance-based. A manifest
 * without a matching entry, or an entry that disagrees with the manifest, is an integrity
 * mismatch that fails closed.
 *
 * @param {unknown} manifestValue
 * @param {unknown} lockEntryValue
 * @returns {VerifiedLock}
 */
export function validateManifestAgainstLock(manifestValue, lockEntryValue) {
  const manifest = validateManifest(manifestValue);
  const entry = validateLockEntry(lockEntryValue);

  if (entry.pluginId !== manifest.pluginId) {
    throw integrityFail(
      'entry.pluginId',
      `must equal the manifest pluginId ${manifest.pluginId}`,
      entry.pluginId,
    );
  }
  if (entry.version !== manifest.version) {
    throw integrityFail(
      'entry.version',
      `must equal the manifest version ${manifest.version}`,
      entry.version,
    );
  }
  if (entry.tier !== manifest.tier) {
    throw integrityFail('entry.tier', `must equal the manifest tier ${manifest.tier}`, entry.tier);
  }
  if (entry.entrySha256 !== manifest.entrySha256) {
    throw integrityFail(
      'entry.entrySha256',
      'must equal the manifest entrySha256',
      entry.entrySha256,
    );
  }

  const manifestDigest = computeManifestDigest(manifestValue);
  if (entry.manifestSha256 !== manifestDigest) {
    throw integrityFail(
      'entry.manifestSha256',
      `must equal the manifest digest ${manifestDigest}`,
      entry.manifestSha256,
    );
  }

  const capabilitiesDigest = computeCapabilitiesDigest(manifest.capabilities);
  if (entry.capabilitiesSha256 !== capabilitiesDigest) {
    throw integrityFail(
      'entry.capabilitiesSha256',
      `must equal the capabilities digest ${capabilitiesDigest}`,
      entry.capabilitiesSha256,
    );
  }

  const manifestContractKeys = Object.keys(manifest.hostContracts).sort();
  const entryContractKeys = Object.keys(entry.hostContracts).sort();
  if (manifestContractKeys.join(',') !== entryContractKeys.join(',')) {
    throw integrityFail(
      'entry.hostContracts',
      `must declare exactly the host contracts ${manifestContractKeys.join(', ')}`,
      entryContractKeys.join(', '),
    );
  }
  for (const key of manifestContractKeys) {
    if (entry.hostContracts[key] !== manifest.hostContracts[key]) {
      throw integrityFail(
        `entry.hostContracts.${key}`,
        `must equal the manifest range ${manifest.hostContracts[key]}`,
        entry.hostContracts[key],
      );
    }
  }

  return /** @type {VerifiedLock} */ (deepFreeze({ manifest, entry }));
}

/**
 * Parse one lockfile JSON text with strict duplicate-key rejection. Parsing happens before
 * schema validation; the caller must still call `validateLockfile` on the parsed value.
 *
 * @param {string} text
 * @returns {import('../json/strict-json.mjs').StrictJsonValue}
 */
export function parseLockfileJson(text) {
  return parseStrictJson(text, 'lockfile');
}
