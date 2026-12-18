/**
 * Maintainer tool: repin the Windows Tier 2 launcher digest after an audited
 * change to the launcher source. This is deliberately a separate, explicit
 * step — CI fails when the built launcher does not match the committed pin.
 *
 * Rebuild first with the pinned toolchain and flags (repo-local
 * .cargo/config.toml applies /Brepro automatically), then run this script and
 * review the resulting diff like any other security-relevant change.
 */

import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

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

const sha256 = createHash('sha256').update(readFileSync(launcherPath)).digest('hex');
const pin = {
  schemaVersion: 1,
  algorithm: 'sha256',
  build: {
    package: 'tono-tier2-appcontainer',
    profile: 'dev',
    rustToolchain: '1.100.1',
    rustflags: ['-C', 'link-args=/Brepro'],
    target: 'x86_64-pc-windows-msvc',
  },
  sha256,
};
writeFileSync(pinPath, `${JSON.stringify(pin, null, 2)}\n`);
process.stdout.write(`pinned ${sha256} -> ${pinPath}\n`);
