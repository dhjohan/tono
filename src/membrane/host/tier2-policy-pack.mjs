/**
 * Tier 2 policy-pack identity, artifact consent, and launch authorization
 * (`docs/tier2-os-sandbox-spec.md` §2–§4, ADR 0005).
 *
 * The wrapper owns the manifest, lockfile, artifact closure, expected policy
 * digest, and sandbox profile. Admission revalidates the exact approved bytes,
 * including every native `.node` payload, and binds the actual launcher source
 * into the profile digest. A pack alone cannot spawn: each process requires a
 * branded, one-use launch authorization issued from an admitted pack. Platform
 * launchers consume that authorization only after their backend checks pass.
 */

import { readFileSync } from 'node:fs';
import { isAbsolute } from 'node:path';
import { fileURLToPath } from 'node:url';

import { runMountPreflight } from '../audit/mount-preflight.mjs';
import { auditGuestBundle } from '../audit/static-audit.mjs';
import { canonicalJsonStringify, computeDigest, deepFreeze } from '../manifest/canonical-json.mjs';
import { policyFail, SchemaError, tierMismatchFail } from '../schema-error.mjs';
import { createTier2ArtifactClosure } from './tier2-artifacts.mjs';

/** The Tier 2 policy-pack digest schema. Version 2 binds the artifact closure. */
export const TIER2_POLICY_PACK_SCHEMA = 'membrane.tier2-policy-pack.v2';

/** The sandbox-profile digest schema. Version 2 binds the sandbox program. */
export const SANDBOX_PROFILE_SCHEMA = 'membrane.tier2-sandbox-profile.v2';
export const SANDBOX_PROGRAM_SCHEMA = 'membrane.tier2-sandbox-program.v1';

const SHA256_PATTERN = /^[0-9a-f]{64}$/;
const NATIVE_SIGNAL_ID = 'SA-NATIVE-ADDON';

/**
 * @typedef {Object} Tier2ProgramArtifact
 * @property {string} path repository-relative launcher source/build input
 * @property {string} sha256
 * @property {number} byteLength
 */

/**
 * @typedef {Object} Tier2SandboxProfile
 * @property {string} profileId
 * @property {number} profileVersion
 * @property {string} platform `linux` or `windows`
 * @property {string} mechanism sandbox mechanism identifier
 * @property {string} backendPin pinned backend provenance statement
 * @property {readonly Tier2ProgramArtifact[]} programArtifacts
 * @property {string} programDigest digest over the exact sandbox program inputs
 * @property {string} profileDigest canonical digest of the profile record
 */

/**
 * @param {readonly string[]} paths
 * @returns {readonly Tier2ProgramArtifact[]}
 */
function readProgramArtifacts(paths) {
  const artifacts = paths.map((path) => {
    const bytes = new Uint8Array(
      readFileSync(fileURLToPath(new URL(`../../../${path}`, import.meta.url))),
    );
    return {
      path,
      sha256: computeDigest(bytes),
      byteLength: bytes.length,
    };
  });
  return /** @type {readonly Tier2ProgramArtifact[]} */ (deepFreeze(artifacts));
}

/**
 * @param {readonly Tier2ProgramArtifact[]} programArtifacts
 * @returns {string}
 */
function computeProgramDigest(programArtifacts) {
  return computeDigest(
    canonicalJsonStringify(
      { schema: SANDBOX_PROGRAM_SCHEMA, artifacts: programArtifacts },
      'lockfile',
    ),
  );
}

/**
 * @param {{
 *   profileId: string,
 *   profileVersion: number,
 *   platform: string,
 *   mechanism: string,
 *   backendPin: string,
 *   programArtifacts: readonly Tier2ProgramArtifact[],
 *   programDigest: string,
 * }} profile
 * @returns {string}
 */
export function computeSandboxProfileDigest(profile) {
  return computeDigest(
    canonicalJsonStringify({ schema: SANDBOX_PROFILE_SCHEMA, ...profile }, 'lockfile'),
  );
}

/**
 * @param {{
 *   profileId: string,
 *   profileVersion: number,
 *   platform: string,
 *   mechanism: string,
 *   backendPin: string,
 * }} raw
 * @param {readonly string[]} programPaths
 * @returns {Tier2SandboxProfile}
 */
function buildSandboxProfile(raw, programPaths) {
  const programArtifacts = readProgramArtifacts(programPaths);
  const withProgram = {
    ...raw,
    programArtifacts,
    programDigest: computeProgramDigest(programArtifacts),
  };
  return /** @type {Tier2SandboxProfile} */ (
    deepFreeze({ ...withProgram, profileDigest: computeSandboxProfileDigest(withProgram) })
  );
}

/** Linux profile: bubblewrap + seccomp on Ubuntu 24.04 x64 (ADR 0005 §2). */
export const LINUX_BWRAP_PROFILE = buildSandboxProfile(
  {
    profileId: 'linux-bwrap-seccomp-v2',
    profileVersion: 2,
    platform: 'linux',
    mechanism: 'bubblewrap+seccomp',
    backendPin: 'bubblewrap 0.9.0 (ubuntu 24.04 noble-updates 0.9.0-1ubuntu0.3)',
  },
  [
    'src/membrane/tier2/linux-bwrap.mjs',
    'src/membrane/tier2/linux-cgroup.mjs',
    'src/membrane/tier2/seccomp-filter.mjs',
    'src/membrane/tier2/launch-root.mjs',
    'src/membrane/tier2/child-process.mjs',
    // The mandatory quarantine admission gate and its store closure: a change
    // to quarantine logic must rotate the profile digest even when the launcher
    // sources themselves are untouched.
    'src/membrane/tier2/quarantine-gate.mjs',
    'src/membrane/quarantine/quarantine-store.mjs',
    'src/membrane/quarantine/quarantine-io.mjs',
  ],
);

/** Windows profile: AppContainer on Windows Server 2025 x64 (ADR 0005 §3, build >= 26100). */
export const WINDOWS_APPCONTAINER_PROFILE = buildSandboxProfile(
  {
    profileId: 'windows-appcontainer-v2',
    profileVersion: 2,
    platform: 'windows',
    mechanism: 'appcontainer',
    backendPin: 'windows appcontainer (os builtin, no fetched dependency)',
  },
  [
    'runtime/tier2-appcontainer/src/main.rs',
    'runtime/tier2-appcontainer/Cargo.toml',
    'runtime/tier2-appcontainer/Cargo.lock',
    'src/membrane/tier2/windows-appcontainer.mjs',
    'src/membrane/tier2/launch-root.mjs',
    'src/membrane/tier2/child-process.mjs',
    'src/membrane/tier2/launcher-pin.mjs',
    'runtime/tier2-appcontainer/launcher.sha256.json',
    '.cargo/config.toml',
    // The mandatory quarantine admission gate and its store closure: a change
    // to quarantine logic must rotate the profile digest even when the launcher
    // sources themselves are untouched.
    'src/membrane/tier2/quarantine-gate.mjs',
    'src/membrane/quarantine/quarantine-store.mjs',
    'src/membrane/quarantine/quarantine-io.mjs',
  ],
);

/**
 * Select the wrapper-owned sandbox profile for a Node.js platform string.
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
 * Compute the canonical Tier 2 policy digest over approved plugin identity,
 * artifact closure, and sandbox program profile.
 *
 * @param {{
 *   pluginId: string,
 *   version: string,
 *   tier: number,
 *   entrySha256: string,
 *   manifestSha256: string,
 *   capabilitiesSha256: string,
 *   approvalId: string,
 *   artifactClosureSha256: string,
 *   sandboxProfile: Tier2SandboxProfile,
 * }} input
 * @returns {string}
 */
export function computeTier2PolicyDigest(input) {
  if (!SHA256_PATTERN.test(input.artifactClosureSha256)) {
    throw policyFail(
      'tier2 policy digest artifactClosureSha256',
      'must be a lowercase SHA-256 digest',
      input.artifactClosureSha256,
    );
  }
  const record = {
    schema: TIER2_POLICY_PACK_SCHEMA,
    pluginId: input.pluginId,
    version: input.version,
    tier: input.tier,
    entrySha256: input.entrySha256,
    manifestSha256: input.manifestSha256,
    capabilitiesSha256: input.capabilitiesSha256,
    approvalId: input.approvalId,
    artifactClosureSha256: input.artifactClosureSha256,
    sandboxProfileId: input.sandboxProfile.profileId,
    sandboxProfileVersion: input.sandboxProfile.profileVersion,
    sandboxProfileDigest: input.sandboxProfile.profileDigest,
  };
  return computeDigest(canonicalJsonStringify(record, 'lockfile'));
}

const CREATE_INPUT_KEYS = new Set([
  'manifestText',
  'lockfileText',
  'entryBytes',
  'artifacts',
  'expectedTier2PolicyDigest',
  'sandboxProfile',
]);
const PATH_INPUT_KEYS = new Set([
  'manifestPath',
  'lockPath',
  'entryPath',
  'artifactPaths',
  'expectedTier2PolicyDigest',
  'sandboxProfile',
]);
const PROFILE_KEYS = new Set([
  'profileId',
  'profileVersion',
  'platform',
  'mechanism',
  'backendPin',
  'programArtifacts',
  'programDigest',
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
 * @property {string} artifactClosureSha256
 * @property {readonly import('./tier2-artifacts.mjs').Tier2ArtifactDescriptor[]} artifacts
 * @property {Tier2SandboxProfile} sandboxProfile
 * @property {string} tier2PolicyDigest
 */

/**
 * @typedef {Object} Tier2LaunchAuthorization
 * @property {string} schema
 * @property {string} pluginId
 * @property {string} version
 * @property {string} approvalId
 * @property {string} entryPath
 * @property {string} artifactClosureSha256
 * @property {readonly import('./tier2-artifacts.mjs').Tier2ArtifactDescriptor[]} artifacts
 * @property {number} memoryBytes
 * @property {number} timeoutMs
 * @property {number} cpuSeconds
 * @property {Tier2SandboxProfile} sandboxProfile
 * @property {string} tier2PolicyDigest
 */

/** @type {WeakSet<object>} */
const admittedPacks = new WeakSet();
/** @type {WeakMap<object, ReadonlyMap<string, Uint8Array>>} */
const packArtifactBytes = new WeakMap();
/** @type {WeakSet<object>} */
const liveAuthorizations = new WeakSet();
/** @type {WeakMap<object, ReadonlyMap<string, Uint8Array>>} */
const authorizationBytes = new WeakMap();

/**
 * @param {unknown} value
 * @returns {value is Record<string, unknown>}
 */
function isPlainRecord(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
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
 * Canonicalize a caller-supplied sandbox profile to a pinned wrapper profile.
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
  for (const pinned of [LINUX_BWRAP_PROFILE, WINDOWS_APPCONTAINER_PROFILE]) {
    if (canonicalJsonStringify(pinned, 'lockfile') === canonicalJsonStringify(value, 'lockfile')) {
      return pinned;
    }
  }
  throw policyFail(
    'tier2 sandbox profile',
    'must equal a pinned wrapper-owned sandbox profile with its bound program digest',
    isPlainRecord(value) ? value.profileId : value,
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
 * Validate one Tier 2 policy pack from already-read bytes. Preflight integrity,
 * audit, and lock errors deliberately retain their original code and stage.
 *
 * @param {{
 *   manifestText: string,
 *   lockfileText: string,
 *   entryBytes: Uint8Array,
 *   artifacts: import('./tier2-artifacts.mjs').Tier2ArtifactInput[],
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
  const expectedTier2PolicyDigest = readDigest(
    input.expectedTier2PolicyDigest,
    'tier2 policy pack expectedTier2PolicyDigest',
  );
  const sandboxProfile = assertKnownSandboxProfile(input.sandboxProfile);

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
    nativeRequired: preflight.findingIds.includes(NATIVE_SIGNAL_ID),
  });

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
    artifactClosureSha256: closure.artifactClosureSha256,
    sandboxProfile,
  });
  if (tier2PolicyDigest !== expectedTier2PolicyDigest) {
    throw new SchemaError(
      'E_INTEGRITY_MISMATCH',
      'policy',
      `tier2 policy pack digest must equal the wrapper-owned Tier 2 policy digest ${expectedTier2PolicyDigest}`,
      tier2PolicyDigest,
    );
  }

  const pack = /** @type {Tier2PolicyPack} */ (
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
      artifactClosureSha256: closure.artifactClosureSha256,
      artifacts: closure.artifacts,
      sandboxProfile,
      tier2PolicyDigest,
    })
  );
  admittedPacks.add(pack);
  packArtifactBytes.set(pack, closure.artifactBytes);
  return pack;
}

/**
 * Read and validate one wrapper-owned Tier 2 policy pack from absolute paths.
 * `artifactPaths` pairs each closure-relative path with its host file; it must
 * include the manifest entry and every approved companion/native artifact.
 *
 * @param {{
 *   manifestPath: string,
 *   lockPath: string,
 *   entryPath: string,
 *   artifactPaths: Array<{ path: string, filePath: string }>,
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
  if (!Array.isArray(input.artifactPaths)) {
    throw policyFail(
      'tier2 policy pack paths.artifactPaths',
      'must be an array',
      input.artifactPaths,
    );
  }
  let manifestText;
  let lockfileText;
  let entryBytes;
  /** @type {Array<{ path: string, bytes: Uint8Array }>} */
  const artifacts = [];
  try {
    manifestText = readFileSync(manifestPath, 'utf8');
    lockfileText = readFileSync(lockPath, 'utf8');
    entryBytes = new Uint8Array(readFileSync(entryPath));
    for (const artifact of input.artifactPaths) {
      if (!isPlainRecord(artifact)) {
        throw new TypeError('artifact path must be a record');
      }
      const relativePath = artifact.path;
      if (typeof relativePath !== 'string') {
        throw new TypeError('artifact relative path must be a string');
      }
      const filePath = readAbsolutePath(
        artifact.filePath,
        'tier2 policy pack paths.artifactPaths.filePath',
      );
      artifacts.push({ path: relativePath, bytes: new Uint8Array(readFileSync(filePath)) });
    }
  } catch (error) {
    if (error instanceof SchemaError) {
      throw error;
    }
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
    artifacts,
    expectedTier2PolicyDigest: input.expectedTier2PolicyDigest,
    sandboxProfile: input.sandboxProfile,
  });
}

/**
 * Derive the approved per-job CPU budget in whole seconds from the manifest's
 * initialization timeout. Exported so the Tier 2 Windows harness can verify
 * charged user CPU against the same budget the launch authorization grants,
 * instead of an unrelated wall-clock or arbitrary threshold.
 *
 * @param {number} initTimeoutMs
 * @returns {number} whole seconds of approved CPU budget
 */
export function deriveCpuSeconds(initTimeoutMs) {
  return Math.max(1, Math.ceil(initTimeoutMs / 1000));
}

/**
 * Issue a branded, one-use authorization from an admitted pack. No caller-
 * supplied paths, argv, limits, or lookalike pack records are accepted.
 *
 * @param {Tier2PolicyPack} pack
 * @returns {Tier2LaunchAuthorization}
 */
export function authorizeTier2Launch(pack) {
  if (!admittedPacks.has(pack)) {
    throw policyFail('tier2 launch pack', 'must be an admitted pack from this policy gate', pack);
  }
  const artifactBytes = packArtifactBytes.get(pack);
  if (artifactBytes === undefined) {
    throw policyFail('tier2 launch pack', 'must retain its approved artifact bytes', 'missing');
  }
  const limits = pack.capabilities.limits;
  if (!isPlainRecord(limits)) {
    throw policyFail('tier2 launch limits', 'must be the approved limits record', limits);
  }
  const memoryBytes = limits.memoryBytes;
  const timeoutMs = limits.callTimeoutMs;
  const initTimeoutMs = limits.initTimeoutMs;
  if (
    typeof memoryBytes !== 'number' ||
    typeof timeoutMs !== 'number' ||
    typeof initTimeoutMs !== 'number' ||
    !Number.isInteger(memoryBytes) ||
    !Number.isInteger(timeoutMs) ||
    !Number.isInteger(initTimeoutMs)
  ) {
    throw policyFail('tier2 launch limits', 'must contain approved integer budgets', limits);
  }
  const authorization = /** @type {Tier2LaunchAuthorization} */ (
    deepFreeze({
      schema: 'membrane.tier2-launch-authorization.v1',
      pluginId: pack.pluginId,
      version: pack.version,
      approvalId: pack.lockEntry.approvalId,
      entryPath: pack.manifest.entry,
      artifactClosureSha256: pack.artifactClosureSha256,
      artifacts: pack.artifacts,
      memoryBytes,
      timeoutMs,
      cpuSeconds: deriveCpuSeconds(initTimeoutMs),
      sandboxProfile: pack.sandboxProfile,
      tier2PolicyDigest: pack.tier2PolicyDigest,
    })
  );
  liveAuthorizations.add(authorization);
  authorizationBytes.set(authorization, artifactBytes);
  return authorization;
}

/**
 * Validate an authorization without consuming it, for backend preflight.
 *
 * @param {unknown} value
 * @param {'linux' | 'win32'} platform
 * @returns {Tier2LaunchAuthorization}
 */
export function assertTier2LaunchAuthorization(value, platform) {
  if (typeof value !== 'object' || value === null || !liveAuthorizations.has(value)) {
    throw policyFail(
      'tier2 launch authorization',
      'must be a live authorization issued by the policy gate',
      value,
    );
  }
  const authorization = /** @type {Tier2LaunchAuthorization} */ (value);
  const expectedProfile = platform === 'linux' ? 'linux' : 'windows';
  if (authorization.sandboxProfile.platform !== expectedProfile) {
    throw policyFail(
      'tier2 launch authorization profile',
      `must target ${expectedProfile}`,
      authorization.sandboxProfile.platform,
    );
  }
  return authorization;
}

/**
 * Consume the one-use authorization and return its private approved bytes to
 * the wrapper-owned staging boundary. Consumption happens before staging; any
 * later failure is terminal for this authorization and cannot be retried with
 * substituted inputs.
 *
 * @param {unknown} value
 * @param {'linux' | 'win32'} platform
 * @returns {{ authorization: Tier2LaunchAuthorization, artifactBytes: ReadonlyMap<string, Uint8Array> }}
 */
export function consumeTier2LaunchAuthorization(value, platform) {
  const authorization = assertTier2LaunchAuthorization(value, platform);
  const artifactBytes = authorizationBytes.get(authorization);
  liveAuthorizations.delete(authorization);
  authorizationBytes.delete(authorization);
  if (artifactBytes === undefined) {
    throw policyFail('tier2 launch authorization', 'must retain its approved bytes', 'missing');
  }
  return { authorization, artifactBytes };
}
