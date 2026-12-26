/**
 * Test-only entrypoint for `PI-HOST-ADAPTER-UI-QUOTA`.
 *
 * It loads the Membrane adapter and the public ui-quota faux provider into one protected
 * pi extension. The wrapper pins this file's digest; the adapter still revalidates the
 * wrapper-owned policy pack and this entrypoint's exact bytes.
 */

import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

import { createPiExtensionEntrypoint } from '../../src/membrane/host/adapter.mjs';
import membraneUiQuotaFauxProvider from '../host-investigation/pi/ui-quota-provider.mjs';

const entrypointPath = fileURLToPath(import.meta.url);
const entrypointBytes = new Uint8Array(readFileSync(entrypointPath));
const membraneAdapter = createPiExtensionEntrypoint(entrypointBytes, entrypointPath);

/**
 * @param {any} pi
 */
export default async function membranePiUiQuotaTestEntrypoint(pi) {
  await membraneAdapter(pi);
  membraneUiQuotaFauxProvider(pi);
}
