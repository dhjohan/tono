/**
 * Trusted kernel-harness admission helpers.
 *
 * The harness builds a fixture manifest/lock from the checked-in scenario catalog and
 * runs the same manifest -> lock -> digest -> static audit -> tier chain used by the
 * production analysis layer. This is a test approval, not a user approval mechanism.
 */

import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

import { runMountPreflight } from '../../src/membrane/audit/mount-preflight.mjs';
import {
  computeCapabilitiesDigest,
  computeManifestDigest,
} from '../../src/membrane/manifest/manifest-schema.mjs';

const FIXTURE_ROOT = fileURLToPath(new URL('../../fixtures/kernel/', import.meta.url));

/**
 * @typedef {Object} Scenario
 * @property {string} id
 * @property {string} backend
 * @property {string} artifact
 * @property {string} artifactSha256
 * @property {string} caseId
 * @property {string} [variant]
 * @property {string} [parityKey]
 * @property {number} instanceEpoch
 * @property {Record<string, number>} [limits]
 * @property {Record<string, unknown>} expected
 * @property {string} baseline
 * @typedef {Object} ScenarioCatalog
 * @property {string} pluginId
 * @property {number} tier
 * @property {Record<string, unknown>} capabilities
 * @property {Scenario[]} scenarios
 */

/**
 * @param {ScenarioCatalog} catalog
 * @param {Scenario} scenario
 * @returns {{
 *   preflight: {
 *     status: 'pass',
 *     manifest: Record<string, unknown>,
 *     lockEntry: Record<string, unknown>,
 *     manifestSha256: string,
 *     capabilitiesSha256: string,
 *     entrySha256: string,
 *     findingIds: readonly string[],
 *     tier: number,
 *   },
 *   artifactBytes: Uint8Array,
 * }}
 */
export function approveQuickJSFixture(catalog, scenario) {
  if (!scenario.artifact.endsWith('.mjs')) {
    throw new Error(`QuickJS fixture must use the .mjs manifest entry grammar: ${scenario.id}`);
  }
  const artifactBytes = new Uint8Array(readFileSync(`${FIXTURE_ROOT}${scenario.artifact}`));
  const baseLimits = /** @type {Record<string, number>} */ (
    /** @type {Record<string, unknown>} */ (catalog.capabilities.limits)
  );
  const mergedCapabilities = {
    ...catalog.capabilities,
    limits: { ...baseLimits, ...(scenario.limits ?? {}) },
  };
  const manifest = {
    schema: 'membrane.v1',
    pluginId: catalog.pluginId,
    version: '0.1.0',
    tier: catalog.tier,
    entry: `fixtures/kernel/${scenario.artifact}`,
    entrySha256: scenario.artifactSha256,
    hostContracts: { piExtensionApi: '^1.1.0' },
    capabilities: mergedCapabilities,
  };
  const manifestText = JSON.stringify(manifest);
  const lockfileText = JSON.stringify({
    lockVersion: 1,
    entries: [
      {
        pluginId: manifest.pluginId,
        version: manifest.version,
        tier: manifest.tier,
        entrySha256: manifest.entrySha256,
        manifestSha256: computeManifestDigest(manifest),
        capabilitiesSha256: computeCapabilitiesDigest(manifest.capabilities),
        hostContracts: manifest.hostContracts,
        approvalId: `kernel-fixture-${scenario.id}`,
      },
    ],
  });
  return {
    preflight: runMountPreflight({ manifestText, lockfileText, entryBytes: artifactBytes }),
    artifactBytes,
  };
}
