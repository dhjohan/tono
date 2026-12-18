/**
 * Verification of the compiled Windows Tier 2 AppContainer launcher against the
 * wrapper-pinned digests (`runtime/tier2-appcontainer/launcher.sha256.json`).
 *
 * The launcher JavaScript and the sandbox profile bind the launcher *sources*;
 * this module binds the actual executable that `child_process.spawn` receives.
 * Verification is mandatory before every spawn; a mismatch fails closed.
 *
 * The toolchain (pinned Rust 1.100.1 via `rust-toolchain.toml`) and the link
 * flags (`.cargo/config.toml`, `/Brepro`) make builds byte-reproducible per
 * environment. Different toolchains (e.g. a developer MSVC vs the GitHub
 * windows-latest image) can still produce different bytes, so the pin records
 * one digest per audited build environment. Adding an environment requires an
 * audited re-pin via `node scripts/tier2/pin-launcher-digest.mjs --environment
 * <label>`; stale entries should be dropped, not accumulated silently.
 */

import { Buffer } from 'node:buffer';
import { createHash, timingSafeEqual } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

import { parseStrictJson } from '../json/strict-json.mjs';

export const LAUNCHER_PIN_PATH = fileURLToPath(
  new URL('../../../runtime/tier2-appcontainer/launcher.sha256.json', import.meta.url),
);

const SHA256_PATTERN = /^[0-9a-f]{64}$/;

/**
 * @typedef {Object} Tier2LauncherPinEntry
 * @property {string} sha256
 * @property {string} environment
 */

/**
 * @typedef {Object} Tier2LauncherPin
 * @property {2} schemaVersion
 * @property {'sha256'} algorithm
 * @property {readonly Tier2LauncherPinEntry[]} accepted
 */

/**
 * @param {unknown} value
 * @returns {value is Record<string, unknown>}
 */
function isRecord(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * Read and validate a launcher pin file.
 *
 * @param {string} [pinPath]
 * @returns {Tier2LauncherPin}
 */
export function readLauncherPin(pinPath = LAUNCHER_PIN_PATH) {
  /** @type {string} */
  let text;
  try {
    text = readFileSync(pinPath, 'utf8');
  } catch (error) {
    throw new Error(`Tier 2 launcher pin is missing or unreadable at ${pinPath}`, {
      cause: error,
    });
  }
  /** @type {import('../json/strict-json.mjs').StrictJsonValue} */
  let parsed;
  try {
    parsed = parseStrictJson(text, 'lockfile');
  } catch (error) {
    throw new Error(`Tier 2 launcher pin is not strict JSON at ${pinPath}`, {
      cause: error,
    });
  }
  if (!isRecord(parsed)) {
    throw new Error('Tier 2 launcher pin must be a JSON object');
  }
  if (parsed.schemaVersion !== 2) {
    throw new Error('Tier 2 launcher pin schemaVersion must be 2');
  }
  if (parsed.algorithm !== 'sha256') {
    throw new Error('Tier 2 launcher pin algorithm must be sha256');
  }
  if (!Array.isArray(parsed.accepted) || parsed.accepted.length === 0) {
    throw new Error('Tier 2 launcher pin must accept at least one audited build digest');
  }
  /** @type {Tier2LauncherPinEntry[]} */
  const accepted = [];
  for (const entry of parsed.accepted) {
    if (!isRecord(entry)) {
      throw new Error('Tier 2 launcher pin entries must be objects');
    }
    if (typeof entry.sha256 !== 'string' || !SHA256_PATTERN.test(entry.sha256)) {
      throw new Error('Tier 2 launcher pin entries must carry a lowercase sha256 digest');
    }
    if (typeof entry.environment !== 'string' || entry.environment.trim().length === 0) {
      throw new Error('Tier 2 launcher pin entries must name their audited build environment');
    }
    accepted.push(Object.freeze({ sha256: entry.sha256, environment: entry.environment.trim() }));
  }
  const seen = new Set();
  for (const entry of accepted) {
    if (seen.has(entry.sha256)) {
      throw new Error('Tier 2 launcher pin lists a duplicate digest');
    }
    seen.add(entry.sha256);
  }
  return Object.freeze({
    schemaVersion: 2,
    algorithm: 'sha256',
    accepted: Object.freeze(accepted),
  });
}

/**
 * Verify the executable at `executablePath` matches an audited launcher digest.
 *
 * @param {string} executablePath canonical absolute path of the launcher binary
 * @param {string} [pinPath] pin file override (tests and CI tooling only)
 * @returns {string} the matching sha256 hex digest
 */
export function verifyLauncherExecutable(executablePath, pinPath = LAUNCHER_PIN_PATH) {
  const pin = readLauncherPin(pinPath);
  /** @type {Buffer} */
  let bytes;
  try {
    bytes = readFileSync(executablePath);
  } catch (error) {
    throw new Error(`Tier 2 AppContainer launcher is unreadable at ${executablePath}`, {
      cause: error,
    });
  }
  const actual = createHash('sha256').update(bytes).digest();
  for (const entry of pin.accepted) {
    const expected = Buffer.from(entry.sha256, 'hex');
    if (actual.length === expected.length && timingSafeEqual(actual, expected)) {
      return entry.sha256;
    }
  }
  const actualHex = actual.toString('hex');
  throw new Error(
    `Tier 2 AppContainer launcher digest mismatch for ${executablePath} ` +
      `(actual ${actualHex}; accepted builds: ${pin.accepted.map((entry) => entry.environment).join(', ')}). ` +
      'Rebuild with the pinned toolchain and re-pin only after auditing the change ' +
      '(node scripts/tier2/pin-launcher-digest.mjs --environment <label>).',
  );
}
