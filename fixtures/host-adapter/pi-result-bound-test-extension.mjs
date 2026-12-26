/**
 * Test-only entrypoint for `PI-HOST-ADAPTER-RESULT-BOUND`.
 *
 * It loads the Membrane adapter and the public result-bound faux provider into one
 * protected pi extension. The wrapper pins this file's digest; the adapter still
 * revalidates the wrapper-owned policy pack and this entrypoint's exact bytes.
 */

import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

import { createPiExtensionEntrypoint } from '../../src/membrane/host/adapter.mjs';
import membraneResultBoundFauxProvider from '../host-investigation/pi/result-bound-provider.mjs';

const entrypointPath = fileURLToPath(import.meta.url);
const entrypointBytes = new Uint8Array(readFileSync(entrypointPath));
const membraneAdapter = createPiExtensionEntrypoint(entrypointBytes, entrypointPath);

/**
 * @param {any} pi
 */
export default async function membranePiResultBoundTestEntrypoint(pi) {
  await membraneAdapter(pi);
  membraneResultBoundFauxProvider(pi);
}
