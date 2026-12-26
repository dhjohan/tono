/**
 * Test-only entrypoint for `PI-HOST-ADAPTER-HOOK-MUTATION`.
 *
 * It loads the Membrane adapter and the public hook-mutation faux provider into one
 * protected pi extension. The wrapper pins this file's digest; the adapter still
 * revalidates the wrapper-owned policy pack and this entrypoint's exact bytes.
 */

import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

import { createPiExtensionEntrypoint } from '../../src/membrane/host/adapter.mjs';
import membraneHookMutationFauxProvider from '../host-investigation/pi/hook-mutation-provider.mjs';

const entrypointPath = fileURLToPath(import.meta.url);
const entrypointBytes = new Uint8Array(readFileSync(entrypointPath));
const membraneAdapter = createPiExtensionEntrypoint(entrypointBytes, entrypointPath);

/**
 * @param {any} pi
 */
export default async function membranePiHookMutationTestEntrypoint(pi) {
  await membraneAdapter(pi);
  membraneHookMutationFauxProvider(pi);
}
