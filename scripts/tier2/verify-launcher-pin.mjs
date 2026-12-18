/**
 * CI guard: rebuild the Windows Tier 2 launcher and confirm the resulting
 * executable matches the committed pin byte-for-byte. Fails closed on any
 * mismatch so a stale or silently drifting pin cannot ship.
 *
 * Re-pin only after auditing an intentional launcher change with
 * `node scripts/tier2/pin-launcher-digest.mjs`.
 */

import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import {
  readLauncherPin,
  verifyLauncherExecutable,
} from '../../src/membrane/tier2/launcher-pin.mjs';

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

if (process.platform !== 'win32') {
  process.stderr.write('verify-launcher-pin: Windows launcher pin verification requires win32\n');
  process.exit(1);
}
if (!existsSync(launcherPath)) {
  process.stderr.write(
    `verify-launcher-pin: launcher not found at ${launcherPath}; run \`cargo build --locked --manifest-path runtime/tier2-appcontainer/Cargo.toml\` first\n`,
  );
  process.exit(1);
}

const pin = readLauncherPin(pinPath);
const digest = verifyLauncherExecutable(launcherPath, pinPath);
process.stdout.write(
  `verify-launcher-pin: ok (sha256 ${digest}, rust ${pin.build.rustToolchain}, ${pin.build.target})\n`,
);
