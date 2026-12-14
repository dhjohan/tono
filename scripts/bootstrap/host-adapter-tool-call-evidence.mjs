/**
 * Pure evaluation helpers for the real-tool-call smoke harness.
 *
 * These helpers inspect only public RPC transcript data. They perform no tool call and
 * hold no guest or pi object.
 */

/**
 * @param {unknown} value
 * @returns {string | null}
 */
export function findToolResultText(value) {
  const messages = Array.isArray(value)
    ? value
    : typeof value === 'object' &&
        value !== null &&
        Array.isArray(/** @type {Record<string, unknown>} */ (value).messages)
      ? /** @type {unknown[]} */ (/** @type {Record<string, unknown>} */ (value).messages)
      : null;
  if (messages === null) {
    return null;
  }
  for (const entry of messages) {
    if (typeof entry !== 'object' || entry === null) {
      continue;
    }
    const record = /** @type {Record<string, unknown>} */ (entry);
    const message =
      typeof record.message === 'object' && record.message !== null
        ? /** @type {Record<string, unknown>} */ (record.message)
        : record;
    if (message.role !== 'toolResult') {
      continue;
    }
    const content = message.content;
    if (!Array.isArray(content)) {
      continue;
    }
    const text = content
      .map((part) =>
        typeof part === 'object' && part !== null && part.type === 'text'
          ? String(/** @type {Record<string, unknown>} */ (part).text)
          : '',
      )
      .join('\n');
    if (text.length > 0) {
      return text;
    }
  }
  return null;
}

/**
 * @param {{ toolResultText: string | null, assistantText: string, errorMessage: string | null }} input
 * @returns {{ status: 'pass' | 'fail', failures: string[] }}
 */
export function evaluateToolCallEvidence(input) {
  /** @type {string[]} */
  const failures = [];
  if (input.errorMessage !== null) {
    failures.push(`case reported error: ${input.errorMessage}`);
  }
  if (input.toolResultText === null) {
    failures.push('no tool result reached the transcript');
  } else {
    if (!input.toolResultText.includes('kernel_echo')) {
      failures.push('tool result did not identify kernel_echo');
    }
    if (!input.toolResultText.includes('hello')) {
      failures.push('tool result did not contain the guest value');
    }
  }
  if (!input.assistantText.includes('membrane tool completed')) {
    failures.push('final assistant text did not follow the tool result');
  }
  return { status: failures.length === 0 ? 'pass' : 'fail', failures };
}
