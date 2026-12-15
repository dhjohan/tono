/**
 * Pure evaluation helpers for the real-tool-call smoke harness.
 *
 * These helpers inspect only public RPC transcript data. They perform no tool call and
 * hold no guest or pi object.
 */

/**
 * @typedef {Object} ToolResultEvidence
 * @property {string} text
 * @property {boolean} isError
 * @property {string | null} toolName
 */

/**
 * @param {unknown} value
 * @returns {ToolResultEvidence | null}
 */
export function findToolResult(value) {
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
      return {
        text,
        isError: message.isError === true,
        toolName: typeof message.toolName === 'string' ? message.toolName : null,
      };
    }
  }
  return null;
}

/**
 * @param {unknown} value
 * @returns {string | null}
 */
export function findToolResultText(value) {
  return findToolResult(value)?.text ?? null;
}

const EXPECTED_TOOL_RESULT_TEXT = '{"name":"kernel_echo","value":"hello"}';

/**
 * @param {{
 *   toolResultText: string | null,
 *   assistantText: string,
 *   errorMessage: string | null,
 *   toolResultIsError?: boolean,
 *   toolName?: string | null,
 * }} input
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
  } else if (input.toolResultText !== EXPECTED_TOOL_RESULT_TEXT) {
    failures.push('tool result was not the exact approved kernel_echo result');
  }
  if (input.toolResultIsError === true) {
    failures.push('tool result was marked as an error');
  }
  if ('toolName' in input && input.toolName !== 'kernel_echo') {
    failures.push('tool result did not identify kernel_echo');
  }
  if (input.assistantText.trim() !== 'membrane tool completed') {
    failures.push('final assistant text did not exactly follow the tool result');
  }
  return { status: failures.length === 0 ? 'pass' : 'fail', failures };
}
