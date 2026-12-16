/**
 * Tier 2 policy-pack identity and consent gate
 * (`docs/tier2-os-sandbox-spec.md` §2–§4, ADR 0005).
 *
 * The wrapper owns the manifest, lockfile, entry, and sandbox-profile paths
 * and values. This module revalidates those exact bytes, matches the manifest
 * to its approved lock entry, runs the static audit and tier classification,
 * requires the Tier 2 pack conditions (declared and required tier both 2, a
 * pinned wrapper-owned sandbox profile), and binds the result to the Tier 2
 * policy digest. The sandbox profile is bound into the digest so a profile
 * change invalidates previously computed digests without touching the frozen
 * manifest or lockfile schemas; the expected digest itself remains
 * wrapper-owned trusted configuration.
 *
 * The gate is fail-closed before any process exists: a missing, mismatched,
 * or revoked approval, a profile change, or a digest mismatch refuses here,
 * and no Tier 2 subprocess can be created from a refused pack. This module
 * itself spawns nothing and loads no guest code; process start belongs to the
 * per-platform launcher slices.
 */

import { readFileSync } from 'node:fs';
import { isAbsolute } from 'node:path';

import { runMountPreflight } from '../audit/mount-preflight.mjs';
import { auditGuestBundle } from '../audit/static-audit.mjs';
import { canonicalJsonStringify, computeDigest, deepFreeze } from '../manifest/canonical-json.mjs';
import { policyFail, SchemaError, tierMismatchFail } from '../schema-error.mjs';

/** The Tier 2 policy-pack digest schema. Distinct from Tier 0/1 by design. */
export const TIER2_POLICY_PACK_SCHEMA = 'membrane.tier2-policy-pack.v1';

/** The sandbox-profile digest schema. */
export const SANDBOX_PROFILE_SCHEMA = 'membrane.tier2-sandbox-profile.v1';

/**
 * @typedef {Object} Tier2SandboxProfile
 * @property {string} profileId
 * @property {number} profileVersion
 * @property {string} platform `linux` or `windows`
 * @property {string} mechanism sandbox mechanism identifier
 * @property {string} backendPin pinned backend provenance statement
 * @property {string} profileDigest canonical digest of the profile record
 */

/**
 * @param {{ profileId: string, profileVersion: number, platform: string, mechanism: string, backendPin: string }} profile
 * @returns {string}
 */
export function computeSandboxProfileDigest(profile) {
  return computeDigest(
    canonicalJsonStringify({ schema: SANDBOX_PROFILE_SCHEMA, ...profile }, 'lockfile'),
  );
}

/**
 * Build one frozen sandbox profile record with its digest bound in.
 *
 * @param {{ profileId: string, profileVersion: number, platform: string, mechanism: string, backendPin: string }} raw
 * @returns {Tier2SandboxProfile}
 */
function buildSandboxProfile(raw) {
  return /** @type {Tier2SandboxProfile} */ (
    deepFreeze({ ...raw, profileDigest: computeSandboxProfileDigest(raw) })
  );
}

/** Linux profile: bubblewrap + seccomp on Ubuntu 24.04 x64 (ADR 0005 §2). */
export const LINUX_BWRAP_PROFILE = buildSandboxProfile({
  profileId: 'linux-bwrap-seccomp-v1',
  profileVersion: 1,
  platform: 'linux',
  mechanism: 'bubblewrap+seccomp',
  backendPin: 'bubblewrap 0.9.0 (ubuntu 24.04 noble 0.9.0-1ubuntu1)',
});

/** Windows profile: AppContainer on Windows 11 x64 (ADR 0005 §3). */
export const WINDOWS_APPCONTAINER_PROFILE = buildSandboxProfile({
  profileId: 'windows-appcontainer-v1',
  profileVersion: 1,
  platform: 'windows',
  mechanism: 'appcontainer',
  backendPin: 'windows appcontainer (os builtin, no fetched dependency)',
});

/**
 * Select the wrapper-owned sandbox profile for a Node.js platform string
 * (`linux`, `win32`). Any other platform has no Tier 2 profile and fails
 * closed: silently reusing another platform's profile would be a false
 * confinement claim (`TM-PORT-001`).
 *
 * @param {string} platform
 * @returns {Tier2SandboxProfile}
 */
export function selectSandboxProfile(platform) {
  if (platform === 'linux') {
    return LINUX_BWRAP_PROFILE;
  }
  if (platform === 'win32') {
    return WINDOWS_APPCONTAINER_PROFILE;
  }
  throw policyFail(
    'tier2 sandbox platform',
    'must be a retained platform with a pinned sandbox profile (linux or win32)',
    platform,
  );
}

/**
 * Compute the canonical Tier 2 policy digest over the exact approved identity
 * and the sandbox profile. Mirrors `computePolicyDigest()` for Tier 0/1 under
 * a distinct schema so the two digest domains can never collide.
 *
 * @param {{
 *   pluginId: string,
 *   version: string,
 *   tier: number,
 *   entrySha256: string,
 *   manifestSha256: string,
 *   capabilitiesSha256: string,
 *   approvalId: string,
 *   sandboxProfile: Tier2SandboxProfile,
 * }} input
 * @returns {string}
 */
export function computeTier2PolicyDigest(input) {
  const record = {
    schema: TIER2_POLICY_PACK_SCHEMA,
    pluginId: input.pluginId,
    version: input.version,
    tier: input.tier,
    entrySha256: input.entrySha256,
    manifestSha256: input.manifestSha256,
    capabilitiesSha256: input.capabilitiesSha256,
    approvalId: input.approvalId,
    sandboxProfileId: input.sandboxProfile.profileId,
    sandboxProfileVersion: input.sandboxProfile.profileVersion,
    sandboxProfileDigest: input.sandboxProfile.profileDigest,
  };
  return computeDigest(canonicalJsonStringify(record, 'lockfile'));
}

const SHA256_PATTERN = /^[0-9a-f]{64}$/;
const MAX_ENTRY_BYTES = 16 * 1024 * 1024;
const CREATE_INPUT_KEYS = new Set([
  'manifestText',
  'lockfileText',
  'entryBytes',
  'expectedTier2PolicyDigest',
  'sandboxProfile',
]);
const PATH_INPUT_KEYS = new Set([
  'manifestPath',
  'lockPath',
  'entryPath',
  'expectedTier2PolicyDigest',
  'sandboxProfile',
]);
const PROFILE_KEYS = new Set([
  'profileId',
  'profileVersion',
  'platform',
  'mechanism',
  'backendPin',
  'profileDigest',
]);

/**
 * @typedef {Object} Tier2PolicyPack
 * @property {string} pluginId
 * @property {string} version
 * @property {number} tier always 2
 * @property {Record<string, unknown>} manifest
 * @property {Record<string, unknown>} lockEntry
 * @property {Record<string, unknown>} capabilities
 * @property {readonly string[]} findingIds
 * @property {string} manifestSha256
 * @property {string} capabilitiesSha256
 * @property {string} entrySha256
 * @property {Tier2SandboxProfile} sandboxProfile
 * @property {string} tier2PolicyDigest
 */

/**
 * @param {unknown} value
 * @returns {value is Record<string, unknown>}
 */
function isPlainRecord(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * Require the Tier 2 pack tier conditions: declared and required tier both 2.
 * A declared tier weaker than native evidence is already refused by the audit
 * (`E_TIER_MISMATCH`); this refuses every remaining non-Tier-2 declaration so
 * the Tier 2 pack can never admit a Tier 0/Tier 1 guest by confusion.
 *
 * @param {number} declaredTier
 * @param {number} requiredTier
 * @returns {void}
 */
export function assertTier2PackTier(declaredTier, requiredTier) {
  if (declaredTier !== 2 || requiredTier !== 2) {
    throw tierMismatchFail(
      'declared tier',
      'tier 2 for the Tier 2 policy pack',
      `declared tier ${declaredTier}, required tier ${requiredTier}`,
    );
  }
}

/**
 * Canonicalize a caller-supplied sandbox profile to one of the two pinned
 * wrapper-owned profiles. The record must be exactly a pinned profile: field
 * set, values, and bound digest all compared. Anything else — an unknown
 * profile, a drifted pin, a self-computed digest over altered fields — fails
 * closed, and the returned profile is the frozen pinned constant, never the
 * caller's copy.
 *
 * @param {unknown} value
 * @returns {Tier2SandboxProfile}
 */
export function assertKnownSandboxProfile(value) {
  if (!isPlainRecord(value)) {
    throw policyFail('tier2 sandbox profile', 'must be a plain object', value);
  }
  for (const key of Object.keys(value)) {
    if (!PROFILE_KEYS.has(key)) {
      throw policyFail(`tier2 sandbox profile.${key}`, 'is not a permitted field', key);
    }
  }
  for (const key of PROFILE_KEYS) {
    if (!Object.prototype.hasOwnProperty.call(value, key)) {
      throw policyFail(`tier2 sandbox profile.${key}`, 'is required', undefined);
    }
  }
  const candidate = {
    profileId: value.profileId,
    profileVersion: value.profileVersion,
    platform: value.platform,
    mechanism: value.mechanism,
    backendPin: value.backendPin,
    profileDigest: value.profileDigest,
  };
  if (
    typeof candidate.profileId !== 'string' ||
    typeof candidate.profileVersion !== 'number' ||
    typeof candidate.platform !== 'string' ||
    typeof candidate.mechanism !== 'string' ||
    typeof candidate.backendPin !== 'string' ||
    typeof candidate.profileDigest !== 'string' ||
    !SHA256_PATTERN.test(candidate.profileDigest) ||
    computeSandboxProfileDigest({
      profileId: candidate.profileId,
      profileVersion: candidate.profileVersion,
      platform: candidate.platform,
      mechanism: candidate.mechanism,
      backendPin: candidate.backendPin,
    }) !== candidate.profileDigest
  ) {
    throw policyFail(
      'tier2 sandbox profile',
      'must be a pinned profile with a self-consistent digest',
      'profile mismatch',
    );
  }
  for (const pinned of [LINUX_BWRAP_PROFILE, WINDOWS_APPCONTAINER_PROFILE]) {
    if (
      canonicalJsonStringify(pinned, 'lockfile') === canonicalJsonStringify(candidate, 'lockfile')
    ) {
      return pinned;
    }
  }
  throw policyFail(
    'tier2 sandbox profile',
    'must equal a pinned wrapper-owned sandbox profile',
    candidate.profileId,
  );
}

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
 * Validate one Tier 2 policy pack from already-read bytes and bind it to the
 * expected digest under the pinned sandbox profile. Missing, mismatched, or
 * revoked approval fails in preflight before any pack exists; Tier 0/Tier 1
 * declarations fail the tier gate; an unknown or drifted profile fails closed.
 *
 * @param {{
 *   manifestText: string,
 *   lockfileText: string,
 *   entryBytes: Uint8Array,
 *   expectedTier2PolicyDigest: string,
 *   sandboxProfile: Tier2SandboxProfile,
 * }} input
 * @returns {Tier2PolicyPack}
 */
export function createTier2PolicyPack(input) {
  if (!isPlainRecord(input)) {
    throw policyFail('tier2 policy pack input', 'must be a plain object', input);
  }
  for (const key of Object.keys(input)) {
    if (!CREATE_INPUT_KEYS.has(key)) {
      throw policyFail(`tier2 policy pack input.${key}`, 'is not a permitted field', key);
    }
  }
  for (const key of CREATE_INPUT_KEYS) {
    if (!Object.prototype.hasOwnProperty.call(input, key)) {
      throw policyFail(`tier2 policy pack input.${key}`, 'is required', undefined);
    }
  }
  if (
    typeof input.manifestText !== 'string' ||
    typeof input.lockfileText !== 'string' ||
    !(input.entryBytes instanceof Uint8Array)
  ) {
    throw policyFail(
      'tier2 policy pack input',
      'must carry manifest text, lockfile text, and entry bytes',
      'type mismatch',
    );
  }
  if (input.entryBytes.length === 0 || input.entryBytes.length > MAX_ENTRY_BYTES) {
    throw policyFail(
      'tier2 policy pack entryBytes',
      `must be between 1 and ${MAX_ENTRY_BYTES} bytes`,
      input.entryBytes.length,
    );
  }
  const expectedTier2PolicyDigest = readDigest(
    input.expectedTier2PolicyDigest,
    'tier2 policy pack expectedTier2PolicyDigest',
  );
  const sandboxProfile = assertKnownSandboxProfile(input.sandboxProfile);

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
        'tier2 policy pack preflight',
        'must pass manifest, lock, audit, and tier checks',
        { code: error.code, stage: error.stage },
      );
    }
    throw error;
  }
  const audit = auditGuestBundle({
    manifest: preflight.manifest,
    entryBytes: input.entryBytes,
  });
  assertTier2PackTier(preflight.tier, audit.tier.requiredTier);

  const approvalId = preflight.lockEntry.approvalId;
  if (typeof approvalId !== 'string' || approvalId.length === 0) {
    throw policyFail(
      'tier2 policy pack lockEntry.approvalId',
      'must be a non-empty string',
      approvalId,
    );
  }
  const pluginId = /** @type {string} */ (preflight.manifest.pluginId);
  const version = /** @type {string} */ (preflight.manifest.version);
  const tier2PolicyDigest = computeTier2PolicyDigest({
    pluginId,
    version,
    tier: preflight.tier,
    entrySha256: preflight.entrySha256,
    manifestSha256: preflight.manifestSha256,
    capabilitiesSha256: preflight.capabilitiesSha256,
    approvalId,
    sandboxProfile,
  });
  if (tier2PolicyDigest !== expectedTier2PolicyDigest) {
    throw policyFail(
      'tier2 policy pack digest',
      `must equal the wrapper-owned Tier 2 policy digest ${expectedTier2PolicyDigest}`,
      tier2PolicyDigest,
    );
  }

  return /** @type {Tier2PolicyPack} */ (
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
      sandboxProfile,
      tier2PolicyDigest,
    })
  );
}

/**
 * Read and validate one wrapper-owned Tier 2 policy pack from the exact
 * absolute paths. Bytes are read once and admitted as a single pack; no
 * guest start or capability grant happens here.
 *
 * @param {{
 *   manifestPath: string,
 *   lockPath: string,
 *   entryPath: string,
 *   expectedTier2PolicyDigest: string,
 *   sandboxProfile: Tier2SandboxProfile,
 * }} input
 * @returns {Tier2PolicyPack}
 */
export function loadTier2PolicyPack(input) {
  if (!isPlainRecord(input)) {
    throw policyFail('tier2 policy pack paths', 'must be a plain object', input);
  }
  for (const key of Object.keys(input)) {
    if (!PATH_INPUT_KEYS.has(key)) {
      throw policyFail(`tier2 policy pack paths.${key}`, 'is not a permitted field', key);
    }
  }
  for (const key of PATH_INPUT_KEYS) {
    if (!Object.prototype.hasOwnProperty.call(input, key)) {
      throw policyFail(`tier2 policy pack paths.${key}`, 'is required', undefined);
    }
  }
  const manifestPath = readAbsolutePath(input.manifestPath, 'tier2 policy pack paths.manifestPath');
  const lockPath = readAbsolutePath(input.lockPath, 'tier2 policy pack paths.lockPath');
  const entryPath = readAbsolutePath(input.entryPath, 'tier2 policy pack paths.entryPath');
  let manifestText;
  let lockfileText;
  let entryBytes;
  try {
    manifestText = readFileSync(manifestPath, 'utf8');
    lockfileText = readFileSync(lockPath, 'utf8');
    entryBytes = new Uint8Array(readFileSync(entryPath));
  } catch {
    throw policyFail(
      'tier2 policy pack files',
      'must all be readable wrapper-owned files',
      'read failed',
    );
  }
  return createTier2PolicyPack({
    manifestText,
    lockfileText,
    entryBytes,
    expectedTier2PolicyDigest: input.expectedTier2PolicyDigest,
    sandboxProfile: input.sandboxProfile,
  });
}
