/**
 * pi extension entrypoint for the Membrane host adapter.
 *
 * The wrapper pins this file's digest and passes the closed `TONO_*` environment. The
 * entrypoint verifies its own bytes and delegates to the adapter core; it registers no
 * tool and starts no guest until that validation passes.
 */

import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

import { createPiExtensionEntrypoint } from './adapter.mjs';

const adapterPath = fileURLToPath(import.meta.url);
const adapterBytes = new Uint8Array(readFileSync(adapterPath));

export default createPiExtensionEntrypoint(adapterBytes, adapterPath);
