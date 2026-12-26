/**
 * Regenerate the committed hook-forged-sender policy pack used by the Phase F
 * `PI-HOST-ADAPTER-HOOK-FORGED-SENDER` evidence (ADR 0006, MI-HOOK-002).
 *
 * Digests are recomputed from the exact guest bytes with the same manifest, capability,
 * and policy digest functions the adapter loader revalidates; never hand-edit a generated
 * digest to obtain a pass. After regenerating, run `npm run format` — the digests are
 * canonical and do not depend on JSON whitespace formatting.
 *
 * The manifest approves exactly the `tool_call` hook with `canMutateToolArgs: false`
 * (mutation is never granted in membrane.v1) and `canBlockToolCall: false` (blocking is a
 * separate, lock-gated decision not exercised here). One target tool is registered. The
 * guest attempts a forged-identity subscription and a forged sender claim; the host must
 * deny/ignore both and keep the sender host-owned.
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

const PLUGIN_ID = 'host-adapter-hook-forged-sender-fixture';
const VERSION = '0.1.0';
const TIER = 1;
const APPROVAL_ID = 'host-adapter-hook-forged-sender-fixture-0001';
const PACK_RELATIVE_ROOT = 'fixtures/host-adapter/policy-pack-hook-forged-sender';

/**
 * @param {string} root absolute repository root
 */
export function buildHookForgedSenderPolicyPack(root) {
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
        register: ['kernel_hook_target'],
        allowOverrideBuiltins: false,
      },
      hooks: {
        subscribe: ['tool_call'],
        canMutateToolArgs: false,
        canBlockToolCall: false,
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
export function writeHookForgedSenderPolicyPack(root) {
  const packRoot = resolve(root, PACK_RELATIVE_ROOT);
  const generated = buildHookForgedSenderPolicyPack(root);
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
  // Fail loudly at generation time if the written pack does not revalidate through
  // the same loader the adapter uses.
  const loaded = loadPolicyPack({
    manifestPath: resolve(packRoot, 'membrane.manifest.json'),
    lockPath: resolve(packRoot, 'membrane.lock'),
    entryPath: resolve(packRoot, 'guest.mjs'),
    expectedPolicyDigest: generated.policyDigest,
  });
  if (loaded.policyDigest !== generated.policyDigest || loaded.tier !== TIER) {
    throw new Error('generated hook-forged-sender policy pack did not revalidate');
  }
  return generated;
}

const isMainModule =
  typeof process.argv[1] === 'string' &&
  resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMainModule) {
  const root = resolve(fileURLToPath(new URL('../..', import.meta.url)));
  const generated = writeHookForgedSenderPolicyPack(root);
  process.stdout.write(
    `${PLUGIN_ID}: entry ${generated.entrySha256} policy ${generated.policyDigest}\n`,
  );
}
