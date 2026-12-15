/**
 * Test-only public pi provider extension.
 *
 * It uses the pinned `pi-ai` faux provider to emit one model-issued tool call and then a
 * final text response. It never calls a tool, reaches into pi internals, or handles guest
 * data. The protected harness loads it as a second trusted test entrypoint beside the
 * Membrane adapter.
 *
 * Responses are computed from the transcript instead of a fixed queue so the provider
 * behaves identically before and after a pi reload (which re-imports this module and
 * would otherwise reset any queued response state).
 */

import {
  fauxAssistantMessage,
  fauxProvider,
  fauxText,
  fauxToolCall,
} from '@earendil-works/pi-ai/providers/faux';

import { MODEL_ID, PROVIDER_ID } from '../../host-adapter/faux-ids.mjs';

/**
 * @param {unknown} message
 * @returns {string}
 */
function messageText(message) {
  if (typeof message !== 'object' || message === null) {
    return '';
  }
  const content = /** @type {{ content?: unknown }} */ (message).content;
  if (typeof content === 'string') {
    return content;
  }
  if (!Array.isArray(content)) {
    return '';
  }
  return content
    .map((part) => {
      if (typeof part !== 'object' || part === null) {
        return '';
      }
      const record = /** @type {{ type?: unknown, text?: unknown }} */ (part);
      return record.type === 'text' && typeof record.text === 'string' ? record.text : '';
    })
    .filter((text) => text.length > 0)
    .join('\n');
}

/**
 * Deterministic transcript-driven response: a tool call whenever the last message is not
 * a tool result, otherwise a final text that distinguishes the post-reload turn.
 *
 * @param {{ messages?: unknown }} context
 */
function respond(context) {
  const messages = Array.isArray(context?.messages) ? context.messages : [];
  const last = messages[messages.length - 1];
  const lastRole =
    typeof last === 'object' && last !== null
      ? /** @type {{ role?: unknown }} */ (last).role
      : undefined;
  if (lastRole === 'toolResult') {
    const lastUser = [...messages]
      .reverse()
      .find(
        (message) =>
          typeof message === 'object' &&
          message !== null &&
          /** @type {{ role?: unknown }} */ (message).role === 'user',
      );
    const againCount = messageText(lastUser)
      .split(/\s+/)
      .filter((word) => word === 'again').length;
    const marker =
      againCount === 1
        ? 'post-reload membrane tool completed'
        : againCount > 1
          ? `post-reload ${againCount} membrane tool completed`
          : 'membrane tool completed';
    return fauxAssistantMessage(fauxText(marker), { stopReason: 'stop' });
  }
  return fauxAssistantMessage(fauxToolCall('kernel_echo', { value: 'hello' }), {
    stopReason: 'toolUse',
  });
}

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
  faux.setResponses([respond, respond, respond, respond]);
  pi.registerProvider(faux.provider);
}
