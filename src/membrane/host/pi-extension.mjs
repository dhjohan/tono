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

const adapterBytes = new Uint8Array(readFileSync(fileURLToPath(import.meta.url)));

export default createPiExtensionEntrypoint(adapterBytes);
