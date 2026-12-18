/**
 * Verification of the compiled Windows Tier 2 AppContainer launcher against the
 * wrapper-pinned digest (`runtime/tier2-appcontainer/launcher.sha256.json`).
 *
 * The launcher JavaScript and the sandbox profile bind the launcher *sources*;
 * this module binds the actual executable that `child_process.spawn` receives.
 * Verification is mandatory before every spawn; a mismatch fails closed.
 *
 * The pin is produced by an audited build with the deterministic flags in
 * `.cargo/config.toml` (`-C link-args=/Brepro`) on the pinned Rust toolchain.
 * Re-pin only after auditing an intentional launcher change, with
 * `node scripts/tier2/pin-launcher-digest.mjs`.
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
 * @typedef {Object} Tier2LauncherPin
 * @property {1} schemaVersion
 * @property {'sha256'} algorithm
 * @property {{ package: string, profile: string, rustToolchain: string, rustflags: string[], target: string }} build
 * @property {string} sha256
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
  if (parsed.schemaVersion !== 1) {
    throw new Error('Tier 2 launcher pin schemaVersion must be 1');
  }
  if (parsed.algorithm !== 'sha256') {
    throw new Error('Tier 2 launcher pin algorithm must be sha256');
  }
  if (typeof parsed.sha256 !== 'string' || !SHA256_PATTERN.test(parsed.sha256)) {
    throw new Error('Tier 2 launcher pin must carry a lowercase sha256 digest');
  }
  if (!isRecord(parsed.build)) {
    throw new Error('Tier 2 launcher pin must record the pinned build provenance');
  }
  return /** @type {Tier2LauncherPin} */ (/** @type {unknown} */ (parsed));
}

/**
 * Verify the executable at `executablePath` matches the pinned digest.
 *
 * @param {string} executablePath canonical absolute path of the launcher binary
 * @param {string} [pinPath] pin file override (tests and CI tooling only)
 * @returns {string} the verified lowercase sha256 hex digest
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
  const expected = Buffer.from(pin.sha256, 'hex');
  if (actual.length !== expected.length || !timingSafeEqual(actual, expected)) {
    const actualHex = createHash('sha256').update(bytes).digest('hex');
    throw new Error(
      `Tier 2 AppContainer launcher digest mismatch for ${executablePath} ` +
        `(pinned ${pin.sha256}, actual ${actualHex}). ` +
        'Rebuild with the pinned toolchain and re-pin only after auditing the change ' +
        '(node scripts/tier2/pin-launcher-digest.mjs).',
    );
  }
  return pin.sha256;
}
