/**
 * Test-only entrypoint for `PI-HOST-ADAPTER-RATE-QUARANTINE`.
 *
 * It loads the Membrane adapter and the public rate-quarantine faux provider into one
 * protected pi extension. The wrapper pins this file's digest; the adapter still revalidates
 * the wrapper-owned policy pack and this entrypoint's exact bytes.
 */

import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

import { createPiExtensionEntrypoint } from '../../src/membrane/host/adapter.mjs';
import membraneRateFauxProvider from '../host-investigation/pi/rate-provider.mjs';

const entrypointPath = fileURLToPath(import.meta.url);
const entrypointBytes = new Uint8Array(readFileSync(entrypointPath));
const membraneAdapter = createPiExtensionEntrypoint(entrypointBytes, entrypointPath);

/**
 * @param {any} pi
 */
export default async function membranePiRateTestEntrypoint(pi) {
  await membraneAdapter(pi);
  membraneRateFauxProvider(pi);
}
