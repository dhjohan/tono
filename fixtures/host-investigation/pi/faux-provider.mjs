/**
 * Test-only public pi provider extension.
 *
 * It uses the pinned `pi-ai` faux provider to emit one model-issued tool call and then a
 * final text response. It never calls a tool, reaches into pi internals, or handles guest
 * data. The protected harness loads it as a second trusted test entrypoint beside the
 * Membrane adapter.
 */

import {
  fauxAssistantMessage,
  fauxProvider,
  fauxText,
  fauxToolCall,
} from '@earendil-works/pi-ai/providers/faux';

export const PROVIDER_ID = 'membrane-faux';
export const MODEL_ID = 'membrane-faux-model';

/**
 * @param {any} pi
 */
export default function membraneFauxProvider(pi) {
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
  faux.setResponses([
    fauxAssistantMessage(fauxToolCall('kernel_echo', { value: 'hello' }), {
      stopReason: 'toolUse',
    }),
    fauxAssistantMessage(fauxText('membrane tool completed'), { stopReason: 'stop' }),
  ]);
  pi.registerProvider(faux.provider);
}
