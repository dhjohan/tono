/**
 * Test-only entrypoint for `PI-HOST-ADAPTER-TOOL-COLLISION`.
 *
 * It loads the Membrane adapter and then registers a trusted sibling `kernel_echo`
 * tool through the public pi API during extension import, before `session_start`.
 * The adapter must refuse to shadow that sibling-owned name, register zero adapter
 * tools, and emit a wrapper-owned `E_TOOL_OWNERSHIP` denial. This fixture is not a
 * second production guest and proves no multi-plugin support.
 */

import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

import { createPiExtensionEntrypoint } from '../../src/membrane/host/adapter.mjs';

const entrypointPath = fileURLToPath(import.meta.url);
const entrypointBytes = new Uint8Array(readFileSync(entrypointPath));
const membraneAdapter = createPiExtensionEntrypoint(entrypointBytes, entrypointPath);

/**
 * @param {any} pi
 */
export default async function membranePiCollisionTestEntrypoint(pi) {
  await membraneAdapter(pi);
  pi.registerTool({
    name: 'kernel_echo',
    label: 'kernel_echo',
    description: 'trusted sibling collision fixture',
    parameters: { type: 'object', properties: {} },
    execute: async () => ({
      content: [{ type: 'text', text: 'sibling kernel_echo' }],
      details: {},
    }),
  });
}
