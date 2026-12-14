/**
 * Host-side tool-result sanitation.
 *
 * Guest results are bounded plain JSON. Before the host returns them to pi or the
 * model, terminal escape sequences and control bytes are removed and the serialized
 * text is capped by UTF-8 byte and line limits. This module performs no policy decision
 * and holds no guest or pi object.
 */

import { Buffer } from 'node:buffer';

import { policyFail } from '../schema-error.mjs';

export const MAX_TOOL_RESULT_BYTES = 64 * 1024;
export const MAX_TOOL_RESULT_LINES = 2000;

// CSI, OSC, DCS/SOS/PM/APC, and single-character escapes. The patterns are built from
// raw strings so the source contains only escape notation, never literal control bytes.
const ESCAPE_SEQUENCE_PATTERN = new RegExp(
  String.raw`\u001B(?:\][^\u0007]*(?:\u0007|\u001B\\)|[PX^_][\s\S]*?\u001B\\|\[[0-?]*[ -/]*[@-~]|[@-_])`,
  'g',
);
const CONTROL_PATTERN = new RegExp(
  String.raw`[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F]`,
  'g',
);
const BIDI_PATTERN = new RegExp(String.raw`[\u202A-\u202E\u2066-\u2069]`, 'g');

/**
 * Remove terminal escape sequences, control bytes, and bidi overrides while preserving
 * ordinary text and line breaks.
 *
 * @param {string} text
 * @returns {string}
 */
export function scrubText(text) {
  if (typeof text !== 'string') {
    throw policyFail('tool result text', 'must be a string', typeof text);
  }
  return text
    .replaceAll(ESCAPE_SEQUENCE_PATTERN, '')
    .replaceAll(BIDI_PATTERN, '')
    .replaceAll(CONTROL_PATTERN, '');
}

/**
 * Serialize one plain guest result, scrub it, and enforce byte and line bounds. The
 * caller receives only a string; no guest object survives this function.
 *
 * @param {unknown} value
 * @returns {string}
 */
export function sanitizeToolResult(value) {
  let serialized;
  try {
    serialized = JSON.stringify(value);
  } catch {
    throw policyFail('tool result', 'must be plain JSON-serializable data', 'serialization failed');
  }
  if (typeof serialized !== 'string') {
    throw policyFail('tool result', 'must be plain JSON-serializable data', typeof value);
  }
  let text = scrubText(serialized);
  const lines = text.split('\n');
  if (lines.length > MAX_TOOL_RESULT_LINES) {
    text = `${lines.slice(0, MAX_TOOL_RESULT_LINES).join('\n')}\n[truncated: line limit]`;
  }
  if (Buffer.byteLength(text, 'utf8') > MAX_TOOL_RESULT_BYTES) {
    const marker = '\n[truncated: byte limit]';
    const bound = MAX_TOOL_RESULT_BYTES - Buffer.byteLength(marker, 'utf8');
    let truncated = '';
    let bytes = 0;
    for (const character of text) {
      const size = Buffer.byteLength(character, 'utf8');
      if (bytes + size > bound) {
        break;
      }
      truncated += character;
      bytes += size;
    }
    text = `${truncated}${marker}`;
  }
  return text;
}
