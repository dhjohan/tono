/**
 * Maintainer tool: record the digest of the locally built Windows Tier 2
 * launcher as the audited digest for this build environment. The pin keeps
 * exactly one digest per named environment; re-running replaces this
 * environment's entry instead of accumulating stale digests.
 *
 * Rebuild first with the pinned toolchain and flags (repo-local
 * .cargo/config.toml applies /Brepro automatically), then run:
 *
 *   node scripts/tier2/pin-launcher-digest.mjs --environment "<label>"
 *
 * CI re-verifies the built launcher on every run; adding an environment or
 * replacing a digest is a deliberate, audited step. Review the resulting diff
 * like any other security-relevant change. Do not record digests you did not
 * personally build or audit.
 */

import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

import { readLauncherPin } from '../../src/membrane/tier2/launcher-pin.mjs';

const repoRoot = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const launcherPath = join(
  repoRoot,
  'runtime',
  'tier2-appcontainer',
  'target',
  'debug',
  'tono-tier2-appcontainer.exe',
);
const pinPath = join(repoRoot, 'runtime', 'tier2-appcontainer', 'launcher.sha256.json');

const args = process.argv.slice(2);
const environmentIndex = args.indexOf('--environment');
const environment = environmentIndex >= 0 ? args[environmentIndex + 1] : undefined;
if (typeof environment !== 'string' || environment.trim().length === 0) {
  process.stderr.write(
    'usage: node scripts/tier2/pin-launcher-digest.mjs --environment "<label>"\n',
  );
  process.exit(2);
}
const label = environment.trim();
const digest = createHash('sha256').update(readFileSync(launcherPath)).digest('hex');

let pin;
try {
  pin = readLauncherPin(pinPath);
} catch (error) {
  process.stderr.write(
    `existing pin unreadable; refusing to rewrite it implicitly: ${
      error instanceof Error ? error.message : String(error)
    }\n`,
  );
  process.exit(1);
}

const accepted = [...pin.accepted];
const existingIndex = accepted.findIndex((entry) => entry.environment === label);
if (existingIndex >= 0) {
  if (accepted[existingIndex].sha256 === digest) {
    process.stdout.write(`pin already accepts ${digest} for "${label}"; no change\n`);
    process.exit(0);
  }
  accepted[existingIndex] = { sha256: digest, environment: label };
  process.stdout.write(`replaced digest for "${label}" with ${digest}\n`);
} else {
  accepted.push({ sha256: digest, environment: label });
  process.stdout.write(`recorded ${digest} for "${label}"\n`);
}

writeFileSync(
  pinPath,
  `${JSON.stringify({ schemaVersion: 2, algorithm: 'sha256', accepted }, null, 2)}\n`,
);
