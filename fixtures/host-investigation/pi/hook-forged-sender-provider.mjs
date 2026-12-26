/**
 * Test-only public pi provider for the Phase F forged-sender evidence (MI-HOOK-002).
 *
 * It emits one model-issued `kernel_hook_target` call carrying a `command` argument,
 * then a final text response. It uses only the pinned pi-ai faux provider and never
 * handles guest data directly. The guest subscribes with the correct identity, attempts a
 * forged-identity subscription and a forged sender claim, and the host must deny/ignore
 * both while keeping the sender host-owned and the mutation unapplied.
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
 * Deterministic transcript-driven response: one target tool call followed by a final
 * text response.
 *
 * @param {{ messages?: unknown }} context
 */
function respond(context) {
  if (toolResultCount(context) === 0) {
    return fauxAssistantMessage(fauxToolCall('kernel_hook_target', { command: 'echo original' }), {
      stopReason: 'toolUse',
    });
  }
  return fauxAssistantMessage(fauxText('membrane hook-forged-sender complete'), {
    stopReason: 'stop',
  });
}

/**
 * @param {any} pi
 */
export default function membraneHookForgedSenderFauxProvider(pi) {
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
