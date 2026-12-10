import { readFileSync } from 'node:fs';

import { fail } from './bootstrap-error.mjs';

/**
 * Anchored pattern for a trusted adapter digest file: exactly 64 lowercase hex
 * characters and nothing else after trailing whitespace is removed.
 */
export const ADAPTER_DIGEST_PATTERN = /^[0-9a-f]{64}$/;

const TRAILING_WHITESPACE = /[\r\n \t]+$/;

/**
 * Read a trusted adapter digest file. The file must contain exactly one lowercase
 * SHA-256 digest (64 hex characters). Only trailing `\r`, `\n`, space, and tab
 * characters are removed; any other trailing content — comments, a second digest,
 * arbitrary text — fails closed. A missing file also fails closed.
 *
 * @param {string} filePath
 * @returns {string} the expected adapter digest
 */
export function readExpectedAdapterDigest(filePath) {
  let raw;
  try {
    raw = readFileSync(filePath, 'utf8');
  } catch {
    fail('adapter-digest-config', 'adapter digest file', 'missing digest file');
  }

  const trimmed = /** @type {string} */ (raw).replace(TRAILING_WHITESPACE, '');
  if (!ADAPTER_DIGEST_PATTERN.test(trimmed)) {
    fail('adapter-digest-config', 'exactly 64 lowercase hex characters', 'malformed digest file');
  }
  return trimmed;
}
