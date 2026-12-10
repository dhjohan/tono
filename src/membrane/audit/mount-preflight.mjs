/**
 * Mount pre-flight: validate, match, audit, and classify before any guest
 * runtime exists. Pre-flight is analysis only: it spawns nothing, loads nothing,
 * and hosts nothing. The isolation kernel remains the only confinement boundary.
 */

import {
  computeCapabilitiesDigest,
  computeManifestDigest,
  parseManifestJson,
  validateManifest,
} from '../manifest/manifest-schema.mjs';
import {
  parseLockfileJson,
  validateLockfile,
  validateManifestAgainstLock,
} from '../manifest/lockfile-schema.mjs';
import { auditGuestBundle } from './static-audit.mjs';

/** @typedef {Record<string, unknown>} JsonObject */

/**
 * @typedef {Object} MountPreflightInput
 * @property {string} manifestText raw manifest bytes as UTF-8 text
 * @property {string} lockfileText raw lockfile bytes as UTF-8 text
 * @property {Uint8Array} entryBytes raw entry file bytes
 */

/**
 * @typedef {Object} MountPreflightResult
 * @property {'pass'} status
 * @property {JsonObject} manifest the validated manifest
 * @property {JsonObject} lockEntry the matched lock entry
 * @property {string} manifestSha256 canonical manifest digest
 * @property {string} capabilitiesSha256 canonical capabilities digest
 * @property {string} entrySha256 audited entry digest
 * @property {readonly string[]} findingIds audit finding IDs (empty on pass)
 * @property {number} tier the declared-and-verified tier
 */

/**
 * Run the full pre-flight chain in the documented order:
 * manifest validation, lockfile validation, manifest-lock matching, entry
 * integrity, lexical scan, tier classification.
 *
 * @param {MountPreflightInput} input
 * @returns {MountPreflightResult}
 */
export function runMountPreflight(input) {
  const manifest = validateManifest(parseManifestJson(input.manifestText));
  const lockfile = validateLockfile(parseLockfileJson(input.lockfileText));
  const verified = validateManifestAgainstLock(manifest, lockfile.entries[0]);

  const audit = auditGuestBundle({ manifest, entryBytes: input.entryBytes });

  return Object.freeze({
    status: /** @type {'pass'} */ ('pass'),
    manifest: Object.freeze({ ...manifest }),
    lockEntry: Object.freeze({ ...verified.entry }),
    manifestSha256: computeManifestDigest(manifest),
    capabilitiesSha256: computeCapabilitiesDigest(manifest.capabilities),
    entrySha256: audit.entrySha256,
    findingIds: audit.findingIds,
    tier: audit.tier.declaredTier,
  });
}
