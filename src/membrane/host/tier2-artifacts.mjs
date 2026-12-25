/**
 * Tier 2 approved artifact closure (`docs/tier2-os-sandbox-spec.md` §2).
 *
 * The frozen manifest continues to identify the JavaScript entry. Tier 2 also
 * needs every staged companion artifact, especially native `.node` payloads,
 * bound into the wrapper-owned policy digest. Callers provide that closure
 * explicitly; no source rewriting, module loading, dependency execution, or
 * ambient directory discovery occurs here.
 */

import { createHash } from 'node:crypto';

import { canonicalJsonStringify, computeDigest, deepFreeze } from '../manifest/canonical-json.mjs';
import { policyFail } from '../schema-error.mjs';
import { isWindowsDeviceSegment } from '../windows-paths.mjs';

export const TIER2_ARTIFACT_CLOSURE_SCHEMA = 'membrane.tier2-artifact-closure.v1';
export const TIER2_MAX_ARTIFACT_BYTES = 16 * 1024 * 1024;
export const TIER2_MAX_CLOSURE_BYTES = 64 * 1024 * 1024;
export const TIER2_MAX_ARTIFACTS = 64;

const PATH_SEGMENT_PATTERN = /^[A-Za-z0-9._-]+$/;

/**
 * @typedef {Object} Tier2ArtifactInput
 * @property {string} path relative POSIX path inside the guest root
 * @property {Uint8Array} bytes exact approved bytes
 */

/**
 * @typedef {Object} Tier2ArtifactDescriptor
 * @property {string} path
 * @property {string} sha256
 * @property {number} byteLength
 */

/**
 * @typedef {Object} Tier2ArtifactClosure
 * @property {string} artifactClosureSha256
 * @property {readonly Tier2ArtifactDescriptor[]} artifacts
 * @property {ReadonlyMap<string, Uint8Array>} artifactBytes private launch copies
 */

/**
 * @param {unknown} value
 * @returns {value is Record<string, unknown>}
 */
function isPlainRecord(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * Validate a relative path that is safe to materialize on either retained OS.
 * Case-insensitive collision checks happen for the whole closure below.
 *
 * @param {unknown} value
 * @returns {string}
 */
function readArtifactPath(value) {
  if (
    typeof value !== 'string' ||
    value.length === 0 ||
    value.length > 240 ||
    value.includes('\\') ||
    value.includes('\0') ||
    value.startsWith('/')
  ) {
    throw policyFail('tier2 artifact path', 'must be a bounded relative POSIX path', value);
  }
  for (const character of value) {
    if (character.charCodeAt(0) <= 0x1f || character === ':') {
      throw policyFail('tier2 artifact path', 'must not contain controls or NTFS streams', value);
    }
  }
  const segments = value.split('/');
  for (const segment of segments) {
    if (
      !PATH_SEGMENT_PATTERN.test(segment) ||
      segment === '.' ||
      segment === '..' ||
      segment.endsWith('.') ||
      segment.endsWith(' ') ||
      isWindowsDeviceSegment(segment)
    ) {
      throw policyFail('tier2 artifact path', 'contains an unsafe path segment', value);
    }
  }
  return value;
}

/**
 * @param {Uint8Array} left
 * @param {Uint8Array} right
 * @returns {boolean}
 */
function bytesEqual(left, right) {
  if (left.length !== right.length) {
    return false;
  }
  for (let index = 0; index < left.length; index += 1) {
    if (left[index] !== right[index]) {
      return false;
    }
  }
  return true;
}

/**
 * Validate and copy the exact approved closure. The returned byte map is an
 * internal launch capability; public pack/summary records expose descriptors
 * and digests only. Every native-classified entry must approve at least one
 * `.node` payload, preventing an entry-only approval from omitting native code.
 *
 * @param {{
 *   artifacts: unknown,
 *   entryPath: string,
 *   entryBytes: Uint8Array,
 *   nativeRequired: boolean,
 * }} input
 * @returns {Tier2ArtifactClosure}
 */
export function createTier2ArtifactClosure(input) {
  if (!Array.isArray(input.artifacts) || input.artifacts.length === 0) {
    throw policyFail('tier2 artifacts', 'must be a non-empty artifact array', input.artifacts);
  }
  if (input.artifacts.length > TIER2_MAX_ARTIFACTS) {
    throw policyFail(
      'tier2 artifacts',
      `must contain at most ${TIER2_MAX_ARTIFACTS} files`,
      input.artifacts.length,
    );
  }

  /** @type {Array<{ path: string, bytes: Uint8Array, sha256: string }>} */
  const validated = [];
  const names = new Set();
  let totalBytes = 0;
  for (const raw of input.artifacts) {
    if (!isPlainRecord(raw)) {
      throw policyFail('tier2 artifact', 'must be a plain object', raw);
    }
    const keys = Object.keys(raw).sort();
    if (keys.join(',') !== 'bytes,path') {
      throw policyFail('tier2 artifact', 'must contain exactly path and bytes', keys);
    }
    const path = readArtifactPath(raw.path);
    const collisionKey = path.toLowerCase();
    if (names.has(collisionKey)) {
      throw policyFail('tier2 artifacts', 'must not contain path collisions', path);
    }
    names.add(collisionKey);
    if (!(raw.bytes instanceof Uint8Array)) {
      throw policyFail(`tier2 artifact ${path}.bytes`, 'must be a Uint8Array', raw.bytes);
    }
    if (raw.bytes.length === 0 || raw.bytes.length > TIER2_MAX_ARTIFACT_BYTES) {
      throw policyFail(
        `tier2 artifact ${path}.bytes`,
        `must be between 1 and ${TIER2_MAX_ARTIFACT_BYTES} bytes`,
        raw.bytes.length,
      );
    }
    totalBytes += raw.bytes.length;
    if (totalBytes > TIER2_MAX_CLOSURE_BYTES) {
      throw policyFail(
        'tier2 artifacts',
        `must total at most ${TIER2_MAX_CLOSURE_BYTES} bytes`,
        totalBytes,
      );
    }
    const bytes = new Uint8Array(raw.bytes);
    validated.push({
      path,
      bytes,
      sha256: createHash('sha256').update(bytes).digest('hex'),
    });
  }

  validated.sort((left, right) => (left.path < right.path ? -1 : left.path > right.path ? 1 : 0));
  const entry = validated.filter((artifact) => artifact.path === input.entryPath);
  if (entry.length !== 1 || !bytesEqual(entry[0].bytes, input.entryBytes)) {
    throw policyFail(
      'tier2 artifacts',
      'must contain exactly the audited entry bytes at the manifest entry path',
      input.entryPath,
    );
  }
  if (input.nativeRequired && !validated.some((artifact) => artifact.path.endsWith('.node'))) {
    throw policyFail(
      'tier2 artifacts',
      'must include the native .node payload closure for native-classified entry bytes',
      'native payload missing',
    );
  }

  const artifacts = validated.map((artifact) => ({
    path: artifact.path,
    sha256: artifact.sha256,
    byteLength: artifact.bytes.length,
  }));
  const artifactClosureSha256 = computeDigest(
    canonicalJsonStringify({ schema: TIER2_ARTIFACT_CLOSURE_SCHEMA, artifacts }, 'lockfile'),
  );
  const artifactBytes = new Map(
    validated.map((artifact) => [artifact.path, new Uint8Array(artifact.bytes)]),
  );
  return {
    artifactClosureSha256,
    artifacts: /** @type {readonly Tier2ArtifactDescriptor[]} */ (deepFreeze(artifacts)),
    artifactBytes,
  };
}
