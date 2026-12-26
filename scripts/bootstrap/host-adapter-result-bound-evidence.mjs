/**
 * Pure evaluation helpers for the Phase F result-bound evidence.
 *
 * These helpers inspect only public RPC transcript data, sanitized trace records,
 * and exit status. They perform no tool call and hold no guest or pi object.
 */

import {
  adapterRecords,
  launchProvenanceChecks,
  lifecycleCounts,
} from './host-adapter-reload-evidence.mjs';

/**
 * @typedef {Object} ToolResultEvidence
 * @property {string} text
 * @property {boolean} isError
 * @property {string | null} toolName
 * @property {unknown} details
 */

const TOOL_NAME = 'kernel_result_bound';
const REJECTED_TEXT = 'membrane tool result rejected by the host bound';
const FINAL_TEXT = 'membrane result-bound complete';
// The host sanitizer removes ESC, 8-bit C1 controls, bidi format characters, and
// Unicode default-ignorable characters. CR, LF, and TAB remain ordinary text.
const INVISIBLE_TEXT = /\p{Default_Ignorable_Code_Point}/u;
const REMOVED_OSC_URL = 'https://example.com';
const URL_PATTERN = /https?:\/\/[^\s"'<>\\]+/gu;

/**
 * @param {string} text
 * @returns {boolean}
 */
function retainsRemovedOscUrl(text) {
  const expected = new URL(REMOVED_OSC_URL);
  for (const match of text.matchAll(URL_PATTERN)) {
    let candidate;
    try {
      candidate = new URL(match[0]);
    } catch {
      continue;
    }
    if (candidate.href === expected.href) {
      return true;
    }
  }
  return text.includes(']8;;');
}

/**
 * @param {string} text
 * @returns {boolean}
 */
function hasForbiddenText(text) {
  for (const character of text) {
    const codePoint = character.codePointAt(0);
    if (
      codePoint === undefined ||
      (codePoint <= 0x1f && codePoint !== 0x09 && codePoint !== 0x0a && codePoint !== 0x0d) ||
      (codePoint >= 0x7f && codePoint <= 0x9f) ||
      codePoint === 0x2028 ||
      codePoint === 0x2029 ||
      INVISIBLE_TEXT.test(character)
    ) {
      return true;
    }
  }
  return false;
}

/**
 * @param {unknown} value
 * @returns {ToolResultEvidence[]}
 */
export function collectToolResults(value) {
  const messages = Array.isArray(value)
    ? value
    : typeof value === 'object' &&
        value !== null &&
        Array.isArray(/** @type {Record<string, unknown>} */ (value).messages)
      ? /** @type {unknown[]} */ (/** @type {Record<string, unknown>} */ (value).messages)
      : [];
  /** @type {ToolResultEvidence[]} */
  const results = [];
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
    const text = Array.isArray(content)
      ? content
          .map((part) =>
            typeof part === 'object' && part !== null && part.type === 'text'
              ? String(/** @type {Record<string, unknown>} */ (part).text)
              : '',
          )
          .join('\n')
      : '';
    results.push({
      text,
      isError: message.isError === true,
      toolName: typeof message.toolName === 'string' ? message.toolName : null,
      details: message.details ?? null,
    });
  }
  return results;
}

/**
 * @param {ToolResultEvidence} result
 * @param {string[]} failures
 * @param {number} index
 */
function checkSanitizedResult(result, failures, index) {
  if (result.toolName !== TOOL_NAME) {
    failures.push(`tool result ${index} did not identify ${TOOL_NAME}`);
  }
  if (result.isError) {
    failures.push(`sanitizing tool result ${index} was marked as an error`);
  }
  if (result.text.length === 0) {
    failures.push(`sanitizing tool result ${index} was empty`);
    return;
  }
  if (hasForbiddenText(result.text)) {
    failures.push(`sanitizing tool result ${index} contains a forbidden control or bidi byte`);
  }
  if (retainsRemovedOscUrl(result.text)) {
    failures.push(`sanitizing tool result ${index} retained the removed OSC URL`);
  }
  let parsed;
  try {
    parsed = JSON.parse(result.text);
  } catch {
    failures.push(`sanitizing tool result ${index} is not valid JSON`);
    return;
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    failures.push(`sanitizing tool result ${index} did not parse to a plain object`);
    return;
  }
  const record = /** @type {Record<string, unknown>} */ (parsed);
  if (record.name !== TOOL_NAME) {
    failures.push(`sanitizing tool result ${index} did not preserve the fixture name`);
  }
  if (typeof record.text !== 'string') {
    failures.push(`sanitizing tool result ${index} did not preserve a text field`);
    return;
  }
  if (hasForbiddenText(record.text)) {
    failures.push(`parsed sanitizing result ${index} contains a forbidden control or bidi byte`);
  }
  if (retainsRemovedOscUrl(record.text)) {
    failures.push(`parsed sanitizing result ${index} retained the removed OSC URL`);
  }
  for (const expected of ['red', 'c1', 'separator', 'tag', 'link', 'line-0', 'line-2000']) {
    if (!record.text.includes(expected)) {
      failures.push(`sanitizing tool result ${index} lost ordinary text: ${expected}`);
    }
  }
}

/**
 * @param {ToolResultEvidence} result
 * @param {string[]} failures
 * @param {number} index
 */
function checkRejectedResult(result, failures, index) {
  if (result.toolName !== TOOL_NAME) {
    failures.push(`rejected tool result ${index} did not identify ${TOOL_NAME}`);
  }
  if (!result.isError) {
    failures.push(`colliding tool result ${index} was not marked as an error`);
  }
  if (result.text !== REJECTED_TEXT) {
    failures.push(`colliding tool result ${index} did not use the exact host rejection text`);
  }
  const details =
    typeof result.details === 'object' && result.details !== null
      ? /** @type {Record<string, unknown>} */ (result.details)
      : null;
  if (details?.code !== 'E_SCHEMA_INVALID') {
    failures.push(`colliding tool result ${index} did not report E_SCHEMA_INVALID`);
  }
}

/**
 * @param {{
 *   toolResults?: ToolResultEvidence[],
 *   assistantText: string,
 *   errorMessage: string | null,
 *   records?: import('../../src/bootstrap/trace.mjs').TraceRecord[],
 *   expectedRunId?: string | null,
 *   hostExitCode?: number | null,
 *   hostSignalCode?: string | null,
 *   hostForcedTermination?: boolean,
 * }} input
 * @returns {{ status: 'pass' | 'fail', failures: string[] }}
 */
export function evaluateResultBoundEvidence(input) {
  /** @type {string[]} */
  const failures = [];
  if (input.errorMessage !== null) {
    failures.push(`case reported error: ${input.errorMessage}`);
  }
  if (input.records !== undefined) {
    launchProvenanceChecks(input.records, failures, input.expectedRunId ?? null);
    const adapter = adapterRecords(input.records);
    const counts = lifecycleCounts(adapter);
    if (counts.imports !== 1) {
      failures.push(`expected exactly 1 adapter_import record, found ${counts.imports}`);
    }
    if (counts.ready !== 1) {
      failures.push(`expected exactly 1 membrane_ready record, found ${counts.ready}`);
    }
    if (counts.disposes !== 1) {
      failures.push(`expected exactly 1 adapter_dispose record, found ${counts.disposes}`);
    }
    const lifecycle = adapter.map((entry) => entry.eventType);
    const expected = ['adapter_import', 'membrane_ready', 'adapter_dispose'];
    if (JSON.stringify(lifecycle) !== JSON.stringify(expected)) {
      failures.push(`expected the complete adapter lifecycle trace, found ${lifecycle.join(',')}`);
    }
  }
  if (input.hostExitCode !== undefined) {
    if (input.hostExitCode !== 0 || input.hostSignalCode != null) {
      failures.push(
        `pi host did not exit gracefully (exitCode=${String(input.hostExitCode)}, signal=${String(input.hostSignalCode)})`,
      );
    }
    if (input.hostForcedTermination === true) {
      failures.push('pi host did not exit within the shutdown grace period and was killed');
    }
  }
  const toolResults = input.toolResults ?? [];
  if (toolResults.length !== 2) {
    failures.push(`expected exactly 2 tool results, found ${toolResults.length}`);
  } else {
    checkSanitizedResult(toolResults[0], failures, 0);
    checkRejectedResult(toolResults[1], failures, 1);
  }
  if (input.assistantText.trim() !== FINAL_TEXT) {
    failures.push('final assistant text did not exactly follow both tool results');
  }
  return { status: failures.length === 0 ? 'pass' : 'fail', failures };
}
