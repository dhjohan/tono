/**
 * Test-only entrypoint that loads the Membrane adapter and the public faux provider into
 * one protected pi extension. The wrapper pins this file's digest; the adapter still
 * revalidates the wrapper-owned policy pack and this entrypoint's exact bytes.
 */

import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

import { createPiExtensionEntrypoint } from '../../src/membrane/host/adapter.mjs';
import membraneFauxProvider from '../host-investigation/pi/faux-provider.mjs';
import { RELOAD_COMMAND_NAME } from './faux-ids.mjs';

const entrypointPath = fileURLToPath(import.meta.url);
const entrypointBytes = new Uint8Array(readFileSync(entrypointPath));
const membraneAdapter = createPiExtensionEntrypoint(entrypointBytes, entrypointPath);

/**
 * @param {any} pi
 */
export default async function membranePiToolTestEntrypoint(pi) {
  await membraneAdapter(pi);
  membraneFauxProvider(pi);
  pi.registerCommand(RELOAD_COMMAND_NAME, {
    description: 'Membrane protected reload probe',
    handler: async (args, ctx) => {
      await ctx.reload();
    },
  });
}
