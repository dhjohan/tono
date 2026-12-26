/**
 * Test-only entrypoint for `PI-HOST-ADAPTER-UI-ESCAPE`.
 *
 * It loads the Membrane adapter and the public ui-escape faux provider into one protected
 * pi extension. The wrapper pins this file's digest; the adapter still revalidates the
 * wrapper-owned policy pack and this entrypoint's exact bytes.
 */

import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

import { createPiExtensionEntrypoint } from '../../src/membrane/host/adapter.mjs';
import membraneUiEscapeFauxProvider from '../host-investigation/pi/ui-escape-provider.mjs';

const entrypointPath = fileURLToPath(import.meta.url);
const entrypointBytes = new Uint8Array(readFileSync(entrypointPath));
const membraneAdapter = createPiExtensionEntrypoint(entrypointBytes, entrypointPath);

/**
 * @param {any} pi
 */
export default async function membranePiUiEscapeTestEntrypoint(pi) {
  await membraneAdapter(pi);
  membraneUiEscapeFauxProvider(pi);
}
