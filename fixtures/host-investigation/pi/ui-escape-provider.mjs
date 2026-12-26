/**
 * Test-only public pi provider for the Phase F ui-escape evidence (MI-UI-001).
 *
 * It emits one model-issued `kernel_ui_probe` call, then a final text response. The guest
 * commits a hostile (OSC-escape) and a valid ui frame at boot and echoes both supervisor
 * responses from the probe tool result. It uses only the pinned pi-ai faux provider.
 */

import {
  fauxAssistantMessage,
  fauxProvider,
  fauxText,
  fauxToolCall,
} from '@earendil-works/pi-ai/providers/faux';

import { MODEL_ID, PROVIDER_ID } from '../../host-adapter/faux-ids.mjs';

/**
 * @param {{ messages?: unknown }} context
 */
function toolResultCount(context) {
  const messages = Array.isArray(context?.messages) ? context.messages : [];
  return messages.filter(
    (message) =>
      typeof message === 'object' &&
      message !== null &&
      /** @type {{ role?: unknown }} */ (message).role === 'toolResult',
  ).length;
}

/**
 * @param {{ messages?: unknown }} context
 */
function respond(context) {
  if (toolResultCount(context) === 0) {
    return fauxAssistantMessage(fauxToolCall('kernel_ui_probe', {}), {
      stopReason: 'toolUse',
    });
  }
  return fauxAssistantMessage(fauxText('membrane ui-escape complete'), { stopReason: 'stop' });
}

/**
 * @param {any} pi
 */
export default function membraneUiEscapeFauxProvider(pi) {
  const faux = fauxProvider({
    provider: PROVIDER_ID,
    models: [
      {
        id: MODEL_ID,
        name: 'Membrane Faux Model',
        reasoning: false,
        input: ['text'],
        cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
        contextWindow: 8192,
        maxTokens: 1024,
      },
    ],
  });
  faux.setResponses([respond, respond, respond, respond, respond, respond]);
  pi.registerProvider(faux.provider);
}
