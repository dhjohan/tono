/**
 * Regenerate the committed rate-quarantine policy pack used by the Phase F
 * `PI-HOST-ADAPTER-RATE-QUARANTINE` evidence (MI-RATE-001, ADR 0006 decision 6).
 *
 * Digests are recomputed from the exact guest bytes with the same manifest, capability,
 * and policy digest functions the adapter loader revalidates; never hand-edit a generated
 * digest to obtain a pass. After regenerating, run `npm run format`.
 *
 * The manifest approves a `ui` capability group with a small maxFrameBytes so the guest's
 * oversized frames drop (recording breaker strikes), and one tool. Five quota drops trip the
 * per-instance breaker (the adapter threshold is 5); the next request is denied
 * E_GUEST_QUARANTINED.
 */

import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  computeCapabilitiesDigest,
  computeManifestDigest,
} from '../../src/membrane/manifest/manifest-schema.mjs';
import { computePolicyDigest, loadPolicyPack } from '../../src/membrane/host/policy-pack.mjs';

const PLUGIN_ID = 'host-adapter-rate-quarantine-fixture';
const VERSION = '0.1.0';
const TIER = 1;
const APPROVAL_ID = 'host-adapter-rate-quarantine-fixture-0001';
const PACK_RELATIVE_ROOT = 'fixtures/host-adapter/policy-pack-rate';

/**
 * @param {string} root absolute repository root
 */
export function buildRatePolicyPack(root) {
  const packRoot = resolve(root, PACK_RELATIVE_ROOT);
  const entryBytes = readFileSync(resolve(packRoot, 'guest.mjs'));
  const entrySha256 = createHash('sha256').update(entryBytes).digest('hex');
  const manifest = {
    schema: 'membrane.v1',
    pluginId: PLUGIN_ID,
    version: VERSION,
    tier: TIER,
    entry: 'guest.mjs',
    entrySha256,
    hostContracts: {
      piExtensionApi: '^1.1.0',
    },
    capabilities: {
      tools: {
        register: ['kernel_rate_probe'],
        allowOverrideBuiltins: false,
      },
      ui: {
        slots: ['statusline'],
        maxFrameBytes: 64,
        maxHz: 10,
      },
      limits: {
        memoryBytes: 8388608,
        initTimeoutMs: 10000,
        callTimeoutMs: 10000,
        fuelPerCall: 50000000,
        maxInflightHostCalls: 4,
      },
    },
  };
  const manifestSha256 = computeManifestDigest(manifest);
  const capabilitiesSha256 = computeCapabilitiesDigest(manifest.capabilities);
  const policyDigest = computePolicyDigest({
    pluginId: PLUGIN_ID,
    version: VERSION,
    tier: TIER,
    entrySha256,
    manifestSha256,
    capabilitiesSha256,
    approvalId: APPROVAL_ID,
  });
  const lock = {
    lockVersion: 1,
    entries: [
      {
        pluginId: PLUGIN_ID,
        version: VERSION,
        tier: TIER,
        entrySha256,
        manifestSha256,
        capabilitiesSha256,
        hostContracts: {
          piExtensionApi: '^1.1.0',
        },
        approvalId: APPROVAL_ID,
      },
    ],
  };
  return { manifest, lock, policyDigest, entrySha256, manifestSha256, capabilitiesSha256 };
}

/**
 * @param {string} root absolute repository root
 */
export function writeRatePolicyPack(root) {
  const packRoot = resolve(root, PACK_RELATIVE_ROOT);
  const generated = buildRatePolicyPack(root);
  writeFileSync(
    resolve(packRoot, 'membrane.manifest.json'),
    `${JSON.stringify(generated.manifest, null, 2)}\n`,
    'utf8',
  );
  writeFileSync(
    resolve(packRoot, 'membrane.lock'),
    `${JSON.stringify(generated.lock, null, 2)}\n`,
    'utf8',
  );
  writeFileSync(resolve(packRoot, 'policy.sha256'), `${generated.policyDigest}\n`, 'utf8');
  const loaded = loadPolicyPack({
    manifestPath: resolve(packRoot, 'membrane.manifest.json'),
    lockPath: resolve(packRoot, 'membrane.lock'),
    entryPath: resolve(packRoot, 'guest.mjs'),
    expectedPolicyDigest: generated.policyDigest,
  });
  if (loaded.policyDigest !== generated.policyDigest || loaded.tier !== TIER) {
    throw new Error('generated rate-quarantine policy pack did not revalidate');
  }
  return generated;
}

const isMainModule =
  typeof process.argv[1] === 'string' &&
  resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMainModule) {
  const root = resolve(fileURLToPath(new URL('../..', import.meta.url)));
  const generated = writeRatePolicyPack(root);
  process.stdout.write(
    `${PLUGIN_ID}: entry ${generated.entrySha256} policy ${generated.policyDigest}\n`,
  );
}
