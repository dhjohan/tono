/**
 * Trusted adapter import-closure verification.
 *
 * The wrapper owns a manifest covering every JavaScript module the adapter can load,
 * including the QuickJS worker referenced through `new URL(..., import.meta.url)`. Before
 * launch it re-reads the actual relative import closure, requires an exact path match, and
 * verifies every file digest plus the manifest's canonical bundle digest.
 *
 * This is a file-integrity boundary, not a hermetic distribution or TOCTOU proof. Package
 * dependencies remain pinned by the lockfile and runtime digests.
 */

import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, isAbsolute, relative, resolve } from 'node:path';

import { parseStrictJson } from '../membrane/json/strict-json.mjs';
import { canonicalJsonStringify } from '../membrane/manifest/canonical-json.mjs';
import { describeJsonValue, SchemaError } from '../membrane/schema-error.mjs';

export const ADAPTER_BUNDLE_SCHEMA = 'membrane.adapter-bundle.v1';

const SHA256_PATTERN = /^[0-9a-f]{64}$/;
const RELATIVE_MODULE_PATTERN =
  /(?:^|[;\n])\s*(?:import|export)\s+(?:[^'";]*?\s+from\s+)?['"](\.[^'"]+)['"]/g;
const DYNAMIC_IMPORT_PATTERN = /\bimport\s*\(\s*['"](\.[^'"]+)['"]\s*\)/g;
const NEW_URL_PATTERN = /new\s+URL\s*\(\s*['"](\.[^'"]+)['"]\s*,\s*import\.meta\.url\s*\)/g;

/**
 * @param {unknown} value
 * @param {string} field
 * @param {string} expected
 * @returns {string}
 */
function readExactString(value, field, expected) {
  if (value !== expected) {
    throw new SchemaError(
      'E_SCHEMA_INVALID',
      'manifest',
      `${field} must equal ${expected}`,
      describeJsonValue(value),
    );
  }
  return expected;
}

/**
 * @param {unknown} value
 * @param {string} field
 * @returns {string}
 */
function readRelativeModulePath(value, field) {
  if (typeof value !== 'string' || value.length === 0) {
    throw new SchemaError(
      'E_SCHEMA_INVALID',
      'manifest',
      `${field} must be a relative path`,
      describeJsonValue(value),
    );
  }
  if (
    isAbsolute(value) ||
    value.includes('\\') ||
    value.split('/').some((segment) => segment === '..' || segment === '.') ||
    !value.endsWith('.mjs')
  ) {
    throw new SchemaError(
      'E_SCHEMA_INVALID',
      'manifest',
      `${field} must be a normalized relative .mjs path inside the repository`,
      describeJsonValue(value),
    );
  }
  return value;
}

/**
 * @param {unknown} value
 * @param {string} field
 * @returns {string}
 */
function readDigest(value, field) {
  if (typeof value !== 'string' || !SHA256_PATTERN.test(value)) {
    throw new SchemaError(
      'E_SCHEMA_INVALID',
      'manifest',
      `${field} must be a lowercase SHA-256 digest`,
      describeJsonValue(value),
    );
  }
  return value;
}

/**
 * @param {string} path
 * @returns {string}
 */
function sha256File(path) {
  return createHash('sha256').update(readFileSync(path)).digest('hex');
}

/**
 * @param {string} source
 * @returns {string}
 */
function stripComments(source) {
  return source.replace(/\/\*[\s\S]*?\*\//g, ' ').replace(/(^|[^:])\/\/[^\n]*/g, '$1');
}

/**
 * @param {string} source
 * @returns {string[]}
 */
function relativeImportSpecifiers(source) {
  const stripped = stripComments(source);
  /** @type {Set<string>} */
  const specifiers = new Set();
  for (const pattern of [RELATIVE_MODULE_PATTERN, DYNAMIC_IMPORT_PATTERN, NEW_URL_PATTERN]) {
    pattern.lastIndex = 0;
    let match;
    while ((match = pattern.exec(stripped)) !== null) {
      specifiers.add(match[1]);
    }
  }
  return [...specifiers];
}

/**
 * Resolve the exact relative module closure rooted at one adapter entrypoint. Imported
 * package dependencies and Node builtins are outside this file-integrity manifest.
 *
 * @param {string} entryPath absolute entrypoint path
 * @returns {string[]} absolute module paths, sorted
 */
export function discoverAdapterClosure(entryPath) {
  if (!isAbsolute(entryPath)) {
    throw new SchemaError(
      'E_SCHEMA_INVALID',
      'manifest',
      'adapter entrypoint must be an absolute path',
      entryPath,
    );
  }
  /** @type {Set<string>} */
  const visited = new Set();
  /** @type {string[]} */
  const pending = [entryPath];
  while (pending.length > 0) {
    const current = /** @type {string} */ (pending.pop());
    if (visited.has(current)) {
      continue;
    }
    if (!current.endsWith('.mjs') || !existsSync(current)) {
      throw new SchemaError(
        'E_SCHEMA_INVALID',
        'manifest',
        'adapter import must resolve to an existing .mjs file',
        current,
      );
    }
    visited.add(current);
    const source = readFileSync(current, 'utf8');
    for (const specifier of relativeImportSpecifiers(source)) {
      pending.push(resolve(dirname(current), specifier));
    }
  }
  return [...visited].sort();
}

/**
 * @param {unknown} value
 * @param {string} field
 * @returns {Array<{ path: string, sha256: string }>}
 */
function readFiles(value, field) {
  if (!Array.isArray(value) || value.length === 0) {
    throw new SchemaError(
      'E_SCHEMA_INVALID',
      'manifest',
      `${field} must be a non-empty array`,
      describeJsonValue(value),
    );
  }
  /** @type {Array<{ path: string, sha256: string }>} */
  const files = [];
  const seen = new Set();
  for (let index = 0; index < value.length; index += 1) {
    const entry = value[index];
    const entryField = `${field}[${index}]`;
    if (typeof entry !== 'object' || entry === null || Array.isArray(entry)) {
      throw new SchemaError(
        'E_SCHEMA_INVALID',
        'manifest',
        `${entryField} must be an object`,
        describeJsonValue(entry),
      );
    }
    const record = /** @type {Record<string, unknown>} */ (entry);
    const keys = Object.keys(record).sort();
    if (keys.join(',') !== 'path,sha256') {
      throw new SchemaError(
        'E_SCHEMA_INVALID',
        'manifest',
        `${entryField} must carry exactly path and sha256`,
        keys.join(','),
      );
    }
    const path = readRelativeModulePath(record.path, `${entryField}.path`);
    if (seen.has(path)) {
      throw new SchemaError(
        'E_SCHEMA_INVALID',
        'manifest',
        `${entryField}.path must be unique`,
        path,
      );
    }
    seen.add(path);
    files.push({ path, sha256: readDigest(record.sha256, `${entryField}.sha256`) });
  }
  files.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  return files;
}

/**
 * Compute the canonical bundle digest over the exact entry and file digest list.
 *
 * @param {string} entry
 * @param {Array<{ path: string, sha256: string }>} files
 * @returns {string}
 */
export function computeAdapterBundleDigest(entry, files) {
  return createHash('sha256')
    .update(
      canonicalJsonStringify({
        schema: ADAPTER_BUNDLE_SCHEMA,
        entry,
        files,
      }),
    )
    .digest('hex');
}

/**
 * @typedef {Object} AdapterBundleVerification
 * @property {string} bundleDigest
 * @property {string} entryPath
 * @property {string[]} files
 */

/**
 * Verify the wrapper-owned adapter bundle against the actual import closure.
 *
 * @param {{
 *   root: string,
 *   manifestPath: string,
 *   entryPath: string,
 *   expectedBundleDigest: string,
 * }} input
 * @returns {AdapterBundleVerification}
 */
export function verifyAdapterBundle(input) {
  const expectedBundleDigest = readDigest(
    input.expectedBundleDigest,
    'adapter bundle expectedBundleDigest',
  );
  let manifestText;
  try {
    manifestText = readFileSync(input.manifestPath, 'utf8');
  } catch {
    throw new SchemaError(
      'E_SCHEMA_INVALID',
      'manifest',
      'adapter bundle manifest must be readable',
      'read failed',
    );
  }
  let parsed;
  try {
    parsed = parseStrictJson(manifestText, 'manifest');
  } catch (error) {
    if (error instanceof SchemaError) {
      throw new SchemaError(
        'E_SCHEMA_INVALID',
        'manifest',
        'adapter bundle manifest must be strict plain JSON',
        error.actual,
      );
    }
    throw error;
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new SchemaError(
      'E_SCHEMA_INVALID',
      'manifest',
      'adapter bundle manifest must be an object',
      describeJsonValue(parsed),
    );
  }
  const manifest = /** @type {Record<string, unknown>} */ (parsed);
  const keys = Object.keys(manifest).sort();
  if (keys.join(',') !== 'entry,files,schema') {
    throw new SchemaError(
      'E_SCHEMA_INVALID',
      'manifest',
      'adapter bundle manifest must carry exactly schema, entry, and files',
      keys.join(','),
    );
  }
  readExactString(manifest.schema, 'adapter bundle schema', ADAPTER_BUNDLE_SCHEMA);
  const entry = readRelativeModulePath(manifest.entry, 'adapter bundle entry');
  const files = readFiles(manifest.files, 'adapter bundle files');
  const bundleDigest = computeAdapterBundleDigest(entry, files);
  if (bundleDigest !== expectedBundleDigest) {
    throw new SchemaError(
      'E_INTEGRITY_MISMATCH',
      'manifest',
      `adapter bundle must hash to ${expectedBundleDigest}`,
      bundleDigest,
    );
  }

  const entryPath = resolve(input.root, entry);
  if (entryPath !== resolve(input.entryPath)) {
    throw new SchemaError(
      'E_INTEGRITY_MISMATCH',
      'manifest',
      'adapter bundle entry must equal the configured adapter path',
      relative(input.root, input.entryPath),
    );
  }
  const actualClosure = discoverAdapterClosure(entryPath).map((path) =>
    relative(input.root, path).replaceAll('\\', '/'),
  );
  const actualSet = new Set(actualClosure);
  const manifestSet = new Set(files.map((file) => file.path));
  if (
    actualSet.size !== manifestSet.size ||
    [...actualSet].some((path) => !manifestSet.has(path))
  ) {
    throw new SchemaError(
      'E_INTEGRITY_MISMATCH',
      'manifest',
      'adapter bundle manifest must cover the exact import closure',
      [...actualSet].sort().join(','),
    );
  }
  for (const file of files) {
    const path = resolve(input.root, file.path);
    const digest = sha256File(path);
    if (digest !== file.sha256) {
      throw new SchemaError(
        'E_INTEGRITY_MISMATCH',
        'manifest',
        `${file.path} must hash to ${file.sha256}`,
        digest,
      );
    }
  }
  return Object.freeze({
    bundleDigest,
    entryPath,
    files: files.map((file) => file.path),
  });
}
