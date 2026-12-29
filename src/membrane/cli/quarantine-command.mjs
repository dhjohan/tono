/**
 * Quarantine CLI action orchestration (`docs/trace-quarantine-cli-spec.md` §3.3).
 *
 * `preflightQuarantine` runs the same read-only Tier 2 preflight as
 * `membrane inspect` before the quarantine store is read or written.
 * `applyQuarantineAction` then mutates only the quarantine store, never the
 * manifest, lockfile, or approval. Both functions are pure text/bytes in,
 * text/out; file IO and the replacement mutex stay in the CLI entry and
 * `quarantine-io.mjs`.
 */

import { SchemaError } from '../schema-error.mjs';
import { inspectTier2 } from './approval.mjs';
import {
  buildQuarantineEntry,
  parseQuarantineStoreText,
  releaseQuarantineEntry,
  summarizeQuarantine,
  upsertQuarantineEntry,
} from '../quarantine/quarantine-store.mjs';

/**
 * @typedef {import('../host/tier2-artifacts.mjs').Tier2ArtifactInput} Tier2ArtifactInput
 */

/**
 * @typedef {Object} QuarantineInspected
 * @property {string} pluginId
 * @property {string} version
 * @property {number} tier
 * @property {string} entrySha256
 * @property {string} manifestSha256
 * @property {string} capabilitiesSha256
 * @property {Record<string, string>} hostContracts
 */

/**
 * @param {{
 *   manifestText: string,
 *   lockfileText: string,
 *   entryBytes: Uint8Array,
 *   artifacts: Tier2ArtifactInput[],
 *   platform: string,
 * }} input
 * @returns {QuarantineInspected}
 */
export function preflightQuarantine(input) {
  const inspected = inspectTier2({
    manifestText: input.manifestText,
    lockfileText: input.lockfileText,
    entryBytes: input.entryBytes,
    artifacts: input.artifacts,
    platform: input.platform,
  });
  return {
    pluginId: inspected.pluginId,
    version: inspected.version,
    tier: inspected.tier,
    entrySha256: inspected.entrySha256,
    manifestSha256: inspected.manifestSha256,
    capabilitiesSha256: inspected.capabilitiesSha256,
    hostContracts: { ...inspected.hostContracts },
  };
}

/**
 * @param {{
 *   inspected: QuarantineInspected,
 *   action: 'quarantine' | 'release',
 *   quarantineStoreText: string | null,
 *   reason?: string,
 *   now: () => string,
 * }} input
 * @returns {{ storeText: string, summary: ReturnType<typeof summarizeQuarantine> }}
 */
export function applyQuarantineAction(input) {
  if (input.action === 'quarantine') {
    if (typeof input.reason !== 'string') {
      throw new SchemaError(
        'E_SCHEMA_INVALID',
        'lockfile',
        '--reason is required and must be a string for --action quarantine',
        'missing reason',
      );
    }
    const entry = buildQuarantineEntry(input.inspected, input.reason, input.now());
    const storeText = upsertQuarantineEntry(input.quarantineStoreText, entry);
    const store = parseQuarantineStoreText(storeText);
    return {
      storeText,
      summary: summarizeQuarantine('quarantine', input.inspected, store.entries.length),
    };
  }

  const storeText = releaseQuarantineEntry(input.quarantineStoreText, input.inspected);
  const store = parseQuarantineStoreText(storeText);
  return {
    storeText,
    summary: summarizeQuarantine('release', input.inspected, store.entries.length),
  };
}
