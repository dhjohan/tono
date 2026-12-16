/**
 * Tier 2 policy-pack identity: sandbox profile records and the Tier 2 policy
 * digest (`docs/tier2-os-sandbox-spec.md` §3–§4, ADR 0005).
 *
 * This module is identity computation only. It spawns nothing, loads nothing,
 * and grants nothing; admission (the consent gate) and process start arrive in
 * later Phase G slices. The sandbox profile is wrapper-owned: it is bound into
 * the Tier 2 policy digest so a profile change invalidates previously computed
 * digests without touching the frozen manifest or lockfile schemas. The
 * expected digest itself remains wrapper-owned trusted configuration.
 */

import { canonicalJsonStringify, computeDigest, deepFreeze } from '../manifest/canonical-json.mjs';
import { policyFail } from '../schema-error.mjs';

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
