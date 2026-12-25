/**
 * Trusted host policy-pack ingestion.
 *
 * The wrapper owns the manifest, lockfile, and guest artifact paths. This module
 * revalidates those exact bytes, matches the manifest to its approved lock entry, runs
 * the static audit and tier classification, refuses Tier 2, and binds the resulting
 * policy to a digest. It performs no guest start, host call, capability grant, or pi
 * registration; it is admission analysis for the Phase F host adapter.
 */

import { Buffer } from 'node:buffer';
import { createHash, timingSafeEqual } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { isAbsolute } from 'node:path';

import { runMountPreflight } from '../audit/mount-preflight.mjs';
import { canonicalJsonStringify, deepFreeze } from '../manifest/canonical-json.mjs';
import { policyFail, SchemaError } from '../schema-error.mjs';

/** The policy-pack digest schema bound into adapter readiness. */
export const POLICY_PACK_SCHEMA = 'membrane.policy-pack.v1';

const INPUT_KEYS = new Set(['manifestText', 'lockfileText', 'entryBytes', 'expectedPolicyDigest']);
const PATH_INPUT_KEYS = new Set(['manifestPath', 'lockPath', 'entryPath', 'expectedPolicyDigest']);
const SHA256_PATTERN = /^[0-9a-f]{64}$/;
const MAX_ENTRY_BYTES = 16 * 1024 * 1024;

/** Verified entry bytes kept per pack, so callers never re-read the entry path. */
/** @type {WeakMap<object, Uint8Array>} */
const packEntryBytes = new WeakMap();

/**
 * @typedef {Object} PolicyPack
 * @property {string} pluginId
 * @property {string} version
 * @property {number} tier
 * @property {Record<string, unknown>} manifest
 * @property {Record<string, unknown>} lockEntry
 * @property {Record<string, unknown>} capabilities
 * @property {readonly string[]} findingIds
 * @property {string} manifestSha256
 * @property {string} capabilitiesSha256
 * @property {string} entrySha256
 * @property {string} policyDigest
 */

/**
 * @param {unknown} value
 * @param {string} field
 * @returns {string}
 */
function readDigest(value, field) {
  if (typeof value !== 'string' || !SHA256_PATTERN.test(value)) {
    throw policyFail(field, 'must be a lowercase SHA-256 digest', value);
  }
  return value;
}

/**
 * @param {unknown} value
 * @param {string} field
 * @returns {string}
 */
function readAbsolutePath(value, field) {
  if (typeof value !== 'string' || value.length === 0 || !isAbsolute(value)) {
    throw policyFail(field, 'must be an absolute wrapper-owned path', value);
  }
  return value;
}

/**
 * @param {unknown} value
 * @returns {value is Record<string, unknown>}
 */
function isPlainRecord(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * Compute the canonical policy digest over the exact approved identity and digests.
 * The digest binds the plugin, version, tier, lock approval, and all three byte
 * identities; it does not hash host paths or environment values.
 *
 * @param {{
 *   pluginId: string,
 *   version: string,
 *   tier: number,
 *   entrySha256: string,
 *   manifestSha256: string,
 *   capabilitiesSha256: string,
 *   approvalId: string,
 * }} input
 * @returns {string}
 */
export function computePolicyDigest(input) {
  const record = {
    schema: POLICY_PACK_SCHEMA,
    pluginId: input.pluginId,
    version: input.version,
    tier: input.tier,
    entrySha256: input.entrySha256,
    manifestSha256: input.manifestSha256,
    capabilitiesSha256: input.capabilitiesSha256,
    approvalId: input.approvalId,
  };
  return createHash('sha256').update(canonicalJsonStringify(record)).digest('hex');
}

/**
 * Validate one policy pack from already-read bytes and bind it to the expected digest.
 * Tier 2 is refused before any host or guest object exists.
 *
 * @param {{
 *   manifestText: string,
 *   lockfileText: string,
 *   entryBytes: Uint8Array,
 *   expectedPolicyDigest: string,
 * }} input
 * @returns {PolicyPack}
 */
export function createPolicyPack(input) {
  if (!isPlainRecord(input)) {
    throw policyFail('policy pack input', 'must be a plain object', input);
  }
  for (const key of Object.keys(input)) {
    if (!INPUT_KEYS.has(key)) {
      throw policyFail(`policy pack input.${key}`, 'is not a permitted field', key);
    }
  }
  for (const key of INPUT_KEYS) {
    if (!Object.prototype.hasOwnProperty.call(input, key)) {
      throw policyFail(`policy pack input.${key}`, 'is required', undefined);
    }
  }
  if (
    typeof input.manifestText !== 'string' ||
    typeof input.lockfileText !== 'string' ||
    !(input.entryBytes instanceof Uint8Array)
  ) {
    throw policyFail(
      'policy pack input',
      'must carry manifest text, lockfile text, and entry bytes',
      'type mismatch',
    );
  }
  if (input.entryBytes.length === 0 || input.entryBytes.length > MAX_ENTRY_BYTES) {
    throw policyFail(
      'policy pack entryBytes',
      `must be between 1 and ${MAX_ENTRY_BYTES} bytes`,
      input.entryBytes.length,
    );
  }
  const expectedPolicyDigest = readDigest(
    input.expectedPolicyDigest,
    'policy pack expectedPolicyDigest',
  );

  let preflight;
  try {
    preflight = runMountPreflight({
      manifestText: input.manifestText,
      lockfileText: input.lockfileText,
      entryBytes: input.entryBytes,
    });
  } catch (error) {
    if (error instanceof SchemaError) {
      throw policyFail(
        'policy pack preflight',
        'must pass manifest, lock, audit, and tier checks',
        {
          code: error.code,
          stage: error.stage,
        },
      );
    }
    throw error;
  }
  if (preflight.tier > 1) {
    throw policyFail(
      'policy pack tier',
      'must be tier 0 or tier 1; tier 2 is refused by the host adapter',
      preflight.tier,
    );
  }
  const approvalId = preflight.lockEntry.approvalId;
  if (typeof approvalId !== 'string' || approvalId.length === 0) {
    throw policyFail('policy pack lockEntry.approvalId', 'must be a non-empty string', approvalId);
  }
  const pluginId = /** @type {string} */ (preflight.manifest.pluginId);
  const version = /** @type {string} */ (preflight.manifest.version);
  const policyDigest = computePolicyDigest({
    pluginId,
    version,
    tier: preflight.tier,
    entrySha256: preflight.entrySha256,
    manifestSha256: preflight.manifestSha256,
    capabilitiesSha256: preflight.capabilitiesSha256,
    approvalId,
  });
  if (policyDigest !== expectedPolicyDigest) {
    throw policyFail(
      'policy pack digest',
      `must equal the wrapper-owned policy digest ${expectedPolicyDigest}`,
      policyDigest,
    );
  }

  const pack = /** @type {PolicyPack} */ (
    deepFreeze({
      pluginId,
      version,
      tier: preflight.tier,
      manifest: preflight.manifest,
      lockEntry: preflight.lockEntry,
      capabilities: /** @type {Record<string, unknown>} */ (preflight.manifest.capabilities),
      findingIds: preflight.findingIds,
      manifestSha256: preflight.manifestSha256,
      capabilitiesSha256: preflight.capabilitiesSha256,
      entrySha256: preflight.entrySha256,
      policyDigest,
    })
  );
  // Retain the exact audited bytes so loading the adapter never re-reads the
  // entry path; a re-read would be a TOCTOU window.
  packEntryBytes.set(pack, new Uint8Array(input.entryBytes));
  return pack;
}

/**
 * Read and validate one wrapper-owned policy pack from the exact absolute paths.
 *
 * @param {{
 *   manifestPath: string,
 *   lockPath: string,
 *   entryPath: string,
 *   expectedPolicyDigest: string,
 * }} input
 * @returns {PolicyPack}
 */
export function loadPolicyPack(input) {
  if (!isPlainRecord(input)) {
    throw policyFail('policy pack paths', 'must be a plain object', input);
  }
  for (const key of Object.keys(input)) {
    if (!PATH_INPUT_KEYS.has(key)) {
      throw policyFail(`policy pack paths.${key}`, 'is not a permitted field', key);
    }
  }
  for (const key of PATH_INPUT_KEYS) {
    if (!Object.prototype.hasOwnProperty.call(input, key)) {
      throw policyFail(`policy pack paths.${key}`, 'is required', undefined);
    }
  }
  const manifestPath = readAbsolutePath(input.manifestPath, 'policy pack paths.manifestPath');
  const lockPath = readAbsolutePath(input.lockPath, 'policy pack paths.lockPath');
  const entryPath = readAbsolutePath(input.entryPath, 'policy pack paths.entryPath');
  let manifestText;
  let lockfileText;
  let entryBytes;
  try {
    manifestText = readFileSync(manifestPath, 'utf8');
    lockfileText = readFileSync(lockPath, 'utf8');
    entryBytes = new Uint8Array(readFileSync(entryPath));
  } catch {
    throw policyFail(
      'policy pack files',
      'must all be readable wrapper-owned files',
      'read failed',
    );
  }
  return createPolicyPack({
    manifestText,
    lockfileText,
    entryBytes,
    expectedPolicyDigest: input.expectedPolicyDigest,
  });
}

/**
 * Return a copy of the exact entry bytes that back an admitted policy pack, so
 * the adapter never re-reads the entry path after admission. Fails closed on a
 * pack that did not come from this module.
 *
 * @param {PolicyPack} pack
 * @returns {Uint8Array}
 */
export function readVerifiedPolicyEntryBytes(pack) {
  if (!isPlainRecord(pack)) {
    throw policyFail('policy pack', 'must be an admitted pack from this module', pack);
  }
  const bytes = packEntryBytes.get(/** @type {PolicyPack} */ (pack));
  if (bytes === undefined) {
    throw policyFail('policy pack', 'must be an admitted pack from this module', 'unknown pack');
  }
  return bytes.slice();
}

/**
 * Verify the adapter's own bytes against the wrapper-owned adapter digest.
 *
 * @param {{ adapterBytes: Uint8Array, expectedAdapterDigest: string }} input
 * @returns {string}
 */
export function verifyAdapterDigest(input) {
  if (!isPlainRecord(input) || !(input.adapterBytes instanceof Uint8Array)) {
    throw policyFail('adapter digest input', 'must carry adapter bytes', 'type mismatch');
  }
  const expectedAdapterDigest = readDigest(
    input.expectedAdapterDigest,
    'adapter digest expectedAdapterDigest',
  );
  const adapterDigest = createHash('sha256').update(input.adapterBytes).digest();
  const expectedBytes = Buffer.from(expectedAdapterDigest, 'hex');
  if (
    adapterDigest.length !== expectedBytes.length ||
    !timingSafeEqual(adapterDigest, expectedBytes)
  ) {
    throw policyFail(
      'adapter digest',
      `must equal the wrapper-owned adapter digest ${expectedAdapterDigest}`,
      adapterDigest.toString('hex'),
    );
  }
  return adapterDigest.toString('hex');
}
