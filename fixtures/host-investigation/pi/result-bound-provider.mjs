/**
 * Test-only public pi provider for the Phase F result-bound evidence.
 *
 * It emits one model-issued call for the sanitizing hostile result, then one for
 * the scrubbed-key collision rejection, then a final text response. It uses only
 * the pinned pi-ai faux provider and never handles guest data directly.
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
 * Deterministic transcript-driven response: two hostile-result calls followed by
 * a final text response.
 *
 * @param {{ messages?: unknown }} context
 */
function respond(context) {
  const completed = toolResultCount(context);
  if (completed === 0) {
    return fauxAssistantMessage(fauxToolCall('kernel_result_bound', { variant: 'sanitize' }), {
      stopReason: 'toolUse',
    });
  }
  if (completed === 1) {
    return fauxAssistantMessage(fauxToolCall('kernel_result_bound', { variant: 'collision' }), {
      stopReason: 'toolUse',
    });
  }
  return fauxAssistantMessage(fauxText('membrane result-bound complete'), { stopReason: 'stop' });
}

/**
 * @param {any} pi
 */
export default function membraneResultBoundFauxProvider(pi) {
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
