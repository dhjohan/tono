/**
 * Regenerate the committed tool-denial policy packs used by Phase F
 * `PI-HOST-ADAPTER-TOOL-DENIALS` and `PI-HOST-ADAPTER-TOOL-COLLISION`.
 *
 * Digests are recomputed from the exact guest bytes with the same manifest,
 * capability, and policy digest functions the adapter loader revalidates; never
 * hand-edit a generated digest to obtain a pass. After regenerating, run
 * `npm run format` — the digests are canonical and do not depend on JSON
 * whitespace formatting.
 */

import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  computeCapabilitiesDigest,
  computeManifestDigest,
} from '../../src/membrane/manifest/manifest-schema.mjs';
import { computePolicyDigest, loadPolicyPack } from '../../src/membrane/host/policy-pack.mjs';

const VERSION = '0.1.0';
const TIER = 1;
const PACKS = Object.freeze([
  Object.freeze({
    directory: 'fixtures/host-adapter/policy-pack-tool-denials',
    pluginId: 'host-adapter-tool-denial-fixture',
    approvalId: 'host-adapter-tool-denial-fixture-0001',
    tools: Object.freeze(['kernel_atomic', 'kernel_echo']),
  }),
  Object.freeze({
    directory: 'fixtures/host-adapter/policy-pack-tool-collision',
    pluginId: 'host-adapter-tool-collision-fixture',
    approvalId: 'host-adapter-tool-collision-fixture-0001',
    tools: Object.freeze(['kernel_echo']),
  }),
]);

/**
 * @param {string} root absolute repository root
 * @param {typeof PACKS[number]} pack
 */
export function buildToolDenialPack(root, pack) {
  const packRoot = resolve(root, pack.directory);
  const entryBytes = readFileSync(resolve(packRoot, 'guest.mjs'));
  const entrySha256 = createHash('sha256').update(entryBytes).digest('hex');
  const manifest = {
    schema: 'membrane.v1',
    pluginId: pack.pluginId,
    version: VERSION,
    tier: TIER,
    entry: 'guest.mjs',
    entrySha256,
    hostContracts: {
      piExtensionApi: '^1.1.0',
    },
    capabilities: {
      tools: {
        register: [...pack.tools],
        allowOverrideBuiltins: false,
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
    pluginId: pack.pluginId,
    version: VERSION,
    tier: TIER,
    entrySha256,
    manifestSha256,
    capabilitiesSha256,
    approvalId: pack.approvalId,
  });
  const lock = {
    lockVersion: 1,
    entries: [
      {
        pluginId: pack.pluginId,
        version: VERSION,
        tier: TIER,
        entrySha256,
        manifestSha256,
        capabilitiesSha256,
        hostContracts: {
          piExtensionApi: '^1.1.0',
        },
        approvalId: pack.approvalId,
      },
    ],
  };
  return { manifest, lock, policyDigest, entrySha256, manifestSha256, capabilitiesSha256 };
}

/**
 * @param {string} root absolute repository root
 */
export function writeToolDenialPacks(root) {
  return PACKS.map((pack) => {
    const packRoot = resolve(root, pack.directory);
    const generated = buildToolDenialPack(root, pack);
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
      throw new Error(`generated tool-denial pack ${pack.pluginId} did not revalidate`);
    }
    return { pluginId: pack.pluginId, ...generated };
  });
}

const isMainModule =
  typeof process.argv[1] === 'string' &&
  resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMainModule) {
  const root = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
  for (const generated of writeToolDenialPacks(root)) {
    process.stdout.write(
      `${generated.pluginId}: entry ${generated.entrySha256} policy ${generated.policyDigest}\n`,
    );
  }
}
