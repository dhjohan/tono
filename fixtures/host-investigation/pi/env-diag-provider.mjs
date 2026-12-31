/**
 * Test-only public pi provider for the Phase F environment diagnostic evidence.
 *
 * It emits one model-issued `kernel_env_diag` call, then a final text response. It
 * uses only the pinned pi-ai faux provider and never handles guest data directly.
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
 * Deterministic transcript-driven response: one environment diagnostic call followed by
 * a final text response.
 *
 * @param {{ messages?: unknown }} context
 */
function respond(context) {
  if (toolResultCount(context) === 0) {
    return fauxAssistantMessage(fauxToolCall('kernel_env_diag', {}), {
      stopReason: 'toolUse',
    });
  }
  return fauxAssistantMessage(fauxText('membrane env-diag complete'), { stopReason: 'stop' });
}

/**
 * @param {any} pi
 */
export default function membraneEnvDiagFauxProvider(pi) {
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
