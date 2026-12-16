/**
 * Wrapper-owned approval core for Tier 2 plugins
 * (`docs/tier2-os-sandbox-spec.md` §2, §7).
 *
 * This is the user-action side of the one approval system all tiers share: it
 * validates a manifest and its entry bytes, classifies the tier, and produces
 * or replaces the single `membrane.lock` entry for `pluginId@version`. It is
 * pure text/bytes in, text out — file IO and argv parsing live in the CLI
 * entry (`scripts/cli/membrane.mjs`) — and it spawns nothing, loads nothing,
 * and grants nothing beyond recording the user's explicit approval.
 */

import { auditGuestBundle } from '../audit/static-audit.mjs';
import { runMountPreflight } from '../audit/mount-preflight.mjs';
import {
  assertTier2PackTier,
  computeTier2PolicyDigest,
  selectSandboxProfile,
} from '../host/tier2-policy-pack.mjs';
import { createTier2ArtifactClosure } from '../host/tier2-artifacts.mjs';
import {
  parseLockfileJson,
  validateLockEntry,
  validateLockfile,
} from '../manifest/lockfile-schema.mjs';
import { canonicalJsonStringify, deepFreeze } from '../manifest/canonical-json.mjs';
import {
  computeCapabilitiesDigest,
  computeManifestDigest,
  parseManifestJson,
  validateManifest,
} from '../manifest/manifest-schema.mjs';

/**
 * @typedef {Object} Tier2ApprovalSummary
 * @property {string} pluginId
 * @property {string} version
 * @property {number} tier
 * @property {string} approvalId
 * @property {string} entrySha256
 * @property {string} manifestSha256
 * @property {string} capabilitiesSha256
 * @property {string} artifactClosureSha256
 * @property {readonly import('../host/tier2-artifacts.mjs').Tier2ArtifactDescriptor[]} artifacts
 * @property {Record<string, string>} hostContracts
 * @property {string} sandboxProfileId
 * @property {number} sandboxProfileVersion
 * @property {string} sandboxProfileDigest
 * @property {string} tier2PolicyDigest
 */

/**
 * Build and validate the replacement lock entry for one Tier 2 manifest from
 * its exact bytes. Entry integrity, audit blockers, and tier mismatch fail
 * closed with the existing structured codes before any entry exists.
 *
 * @param {{
 *   manifestText: string,
 *   entryBytes: Uint8Array,
 *   artifacts: import('../host/tier2-artifacts.mjs').Tier2ArtifactInput[],
 *   approvalId: string,
 * }} input
 * @returns {{
 *   entry: import('../manifest/manifest-schema.mjs').ValidatedLockEntry,
 *   manifestSha256: string,
 *   capabilitiesSha256: string,
 *   artifactClosureSha256: string,
 *   artifacts: readonly import('../host/tier2-artifacts.mjs').Tier2ArtifactDescriptor[],
 *   findingIds: readonly string[],
 * }}
 */
export function buildTier2LockEntry(input) {
  const manifest = validateManifest(parseManifestJson(input.manifestText));
  const audit = auditGuestBundle({ manifest, entryBytes: input.entryBytes });
  assertTier2PackTier(manifest.tier, audit.tier.requiredTier);
  const closure = createTier2ArtifactClosure({
    artifacts: input.artifacts,
    entryPath: manifest.entry,
    entryBytes: input.entryBytes,
    nativeRequired: audit.findingIds.includes('SA-NATIVE-ADDON'),
  });

  const entry = validateLockEntry({
    pluginId: manifest.pluginId,
    version: manifest.version,
    tier: manifest.tier,
    entrySha256: audit.entrySha256,
    manifestSha256: computeManifestDigest(manifest),
    capabilitiesSha256: computeCapabilitiesDigest(manifest.capabilities),
    hostContracts: manifest.hostContracts,
    approvalId: input.approvalId,
  });

  return {
    entry,
    manifestSha256: entry.manifestSha256,
    capabilitiesSha256: entry.capabilitiesSha256,
    artifactClosureSha256: closure.artifactClosureSha256,
    artifacts: closure.artifacts,
    findingIds: audit.findingIds,
  };
}

/**
 * Replace (or append) the single entry for `pluginId@version` in an existing
 * lockfile text, returning canonical lockfile text. Other entries are
 * preserved byte-for-byte at the value level; a malformed existing lockfile
 * fails closed and is never rewritten around.
 *
 * @param {string} lockfileText
 * @param {import('../manifest/manifest-schema.mjs').ValidatedLockEntry} entry
 * @returns {string}
 */
export function upsertLockEntry(lockfileText, entry) {
  const lockfile = validateLockfile(parseLockfileJson(lockfileText));
  const key = `${entry.pluginId}@${entry.version}`;
  /** @type {Array<import('../manifest/manifest-schema.mjs').ValidatedLockEntry>} */
  const entries = lockfile.entries.filter(
    (existing) => `${existing.pluginId}@${existing.version}` !== key,
  );
  entries.push(entry);
  const replaced = validateLockfile({ lockVersion: 1, entries });
  return `${canonicalJsonStringify(replaced, 'lockfile')}\n`;
}

/**
 * Approve one Tier 2 plugin: validate manifest, entry, audit, and tier;
 * upsert its lock entry; and bind the Tier 2 policy digest for the wrapper's
 * platform sandbox profile. `existingLockfileText` may be null when no lock
 * file exists yet, in which case a fresh single-entry lockfile is produced.
 *
 * @param {{
 *   manifestText: string,
 *   entryBytes: Uint8Array,
 *   artifacts: import('../host/tier2-artifacts.mjs').Tier2ArtifactInput[],
 *   approvalId: string,
 *   existingLockfileText: string | null,
 *   platform: string,
 * }} input
 * @returns {{ lockfileText: string, summary: Tier2ApprovalSummary }}
 */
export function approveTier2(input) {
  const built = buildTier2LockEntry({
    manifestText: input.manifestText,
    entryBytes: input.entryBytes,
    artifacts: input.artifacts,
    approvalId: input.approvalId,
  });
  const sandboxProfile = selectSandboxProfile(input.platform);
  const lockfileText =
    input.existingLockfileText === null
      ? `${canonicalJsonStringify({ lockVersion: 1, entries: [built.entry] }, 'lockfile')}\n`
      : upsertLockEntry(input.existingLockfileText, built.entry);

  /** @type {Tier2ApprovalSummary} */
  const summary = {
    pluginId: built.entry.pluginId,
    version: built.entry.version,
    tier: built.entry.tier,
    approvalId: built.entry.approvalId,
    entrySha256: built.entry.entrySha256,
    manifestSha256: built.entry.manifestSha256,
    capabilitiesSha256: built.entry.capabilitiesSha256,
    artifactClosureSha256: built.artifactClosureSha256,
    artifacts: built.artifacts,
    hostContracts: { ...built.entry.hostContracts },
    sandboxProfileId: sandboxProfile.profileId,
    sandboxProfileVersion: sandboxProfile.profileVersion,
    sandboxProfileDigest: sandboxProfile.profileDigest,
    tier2PolicyDigest: computeTier2PolicyDigest({
      pluginId: built.entry.pluginId,
      version: built.entry.version,
      tier: built.entry.tier,
      entrySha256: built.entry.entrySha256,
      manifestSha256: built.entry.manifestSha256,
      capabilitiesSha256: built.entry.capabilitiesSha256,
      approvalId: built.entry.approvalId,
      artifactClosureSha256: built.artifactClosureSha256,
      sandboxProfile,
    }),
  };
  return { lockfileText, summary: /** @type {Tier2ApprovalSummary} */ (deepFreeze(summary)) };
}

/**
 * Inspect one Tier 2 approval read-only: run the full mount preflight
 * (manifest, lock matching, entry integrity, audit, tier classification) and
 * print the approved identity with its Tier 2 policy digest. A missing or
 * mismatched lock entry fails closed exactly as a mount would; inspection
 * grants nothing.
 *
 * @param {{
 *   manifestText: string,
 *   lockfileText: string,
 *   entryBytes: Uint8Array,
 *   artifacts: import('../host/tier2-artifacts.mjs').Tier2ArtifactInput[],
 *   platform: string,
 * }} input
 * @returns {Tier2ApprovalSummary & { findingIds: readonly string[] }}
 */
export function inspectTier2(input) {
  const preflight = runMountPreflight({
    manifestText: input.manifestText,
    lockfileText: input.lockfileText,
    entryBytes: input.entryBytes,
  });
  const audit = auditGuestBundle({
    manifest: preflight.manifest,
    entryBytes: input.entryBytes,
  });
  assertTier2PackTier(preflight.tier, audit.tier.requiredTier);
  const closure = createTier2ArtifactClosure({
    artifacts: input.artifacts,
    entryPath: /** @type {string} */ (preflight.manifest.entry),
    entryBytes: input.entryBytes,
    nativeRequired: preflight.findingIds.includes('SA-NATIVE-ADDON'),
  });
  const sandboxProfile = selectSandboxProfile(input.platform);
  const approvalId = /** @type {string} */ (preflight.lockEntry.approvalId);

  /** @type {Tier2ApprovalSummary & { findingIds: readonly string[] }} */
  const summary = {
    pluginId: /** @type {string} */ (preflight.manifest.pluginId),
    version: /** @type {string} */ (preflight.manifest.version),
    tier: preflight.tier,
    approvalId,
    entrySha256: preflight.entrySha256,
    manifestSha256: preflight.manifestSha256,
    capabilitiesSha256: preflight.capabilitiesSha256,
    artifactClosureSha256: closure.artifactClosureSha256,
    artifacts: closure.artifacts,
    hostContracts: { .../** @type {Record<string, string>} */ (preflight.lockEntry.hostContracts) },
    sandboxProfileId: sandboxProfile.profileId,
    sandboxProfileVersion: sandboxProfile.profileVersion,
    sandboxProfileDigest: sandboxProfile.profileDigest,
    tier2PolicyDigest: computeTier2PolicyDigest({
      pluginId: /** @type {string} */ (preflight.manifest.pluginId),
      version: /** @type {string} */ (preflight.manifest.version),
      tier: preflight.tier,
      entrySha256: preflight.entrySha256,
      manifestSha256: preflight.manifestSha256,
      capabilitiesSha256: preflight.capabilitiesSha256,
      approvalId,
      artifactClosureSha256: closure.artifactClosureSha256,
      sandboxProfile,
    }),
    findingIds: audit.findingIds,
  };
  return /** @type {Tier2ApprovalSummary & { findingIds: readonly string[] }} */ (
    deepFreeze(summary)
  );
}
