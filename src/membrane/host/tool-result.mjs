/**
 * Host-side tool-result sanitation.
 *
 * Guest results are bounded plain JSON. Before the host returns them to pi or the
 * model, terminal escape sequences and control bytes are removed and the serialized
 * text is capped by UTF-8 byte and line limits. This module performs no policy decision
 * and holds no guest or pi object.
 *
 * String values and keys are scrubbed before serialization, so a downstream caller that
 * parses the JSON text again never re-materializes a control, escape, or bidi byte.
 */

import { Buffer } from 'node:buffer';

import { parseStrictJson } from '../json/strict-json.mjs';
import { policyFail } from '../schema-error.mjs';

export const MAX_TOOL_RESULT_BYTES = 64 * 1024;
export const MAX_TOOL_RESULT_LINES = 2000;

// Escape sequences and bidi/default-ignorable characters, both 7-bit and 8-bit C1
// forms. The patterns are built from raw strings so the source contains only escape
// notation, never literal control bytes. OSC/DCS/SOS/PM/APC sequences terminate on
// BEL, ST (7-bit ESC \\ or 8-bit U+009C); CSI sequences end at a final byte in
// @-~. A lone 8-bit C1 introducer without its final byte is removed by the control
// strip below.
const ESCAPE_SEQUENCE_PATTERN = new RegExp(
  String.raw`(?:\u001B\]|\u009D)[^\u0007\u009C]*?(?:\u0007|\u001B\\|\u009C)` +
    String.raw`|(?:\u001B[PX^_]|[\u0090\u0098\u009E\u009F])[\s\S]*?(?:\u001B\\|\u009C)` +
    String.raw`|(?:\u001B\[|\u009B)[0-?]*[ -/]*[@-~]` +
    String.raw`|\u001B[@-_]`,
  'g',
);
const CONTROL_PATTERN = new RegExp(
  String.raw`[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F]`,
  'g',
);
// The full Unicode default-ignorable direction/format set (including U+061C ARABIC
// LETTER MARK, the zero-width spaces, the tag block, and FEFF), plus the
// line/paragraph separators, which are not default-ignorable.
const BIDI_PATTERN = /[\u2028\u2029]|\p{Default_Ignorable_Code_Point}/gu;

/**
 * Remove terminal escape sequences, control bytes, and bidi/default-ignorable
 * characters while preserving ordinary text and line breaks.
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
 * Recursively scrub the strings and object keys of plain JSON data. The input must
 * already be plain JSON (as produced by a round-trip through JSON), so no guest
 * capability survives this function.
 *
 * The rebuilt object has a null prototype: a scrubbed `__proto__` key then stays an
 * ordinary own property instead of invoking the prototype setter (which would drop
 * the key and mutate nothing else), and a key that collides with another key after
 * scrubbing is rejected instead of silently overwriting its predecessor. Both are
 * fail-closed: a guest must not be able to hide, replace, or collide result keys by
 * smuggling invisible or control characters into them.
 *
 * @param {unknown} value
 * @returns {unknown}
 */
function scrubJsonValue(value) {
  if (typeof value === 'string') {
    return scrubText(value);
  }
  if (Array.isArray(value)) {
    return value.map((entry) => scrubJsonValue(entry));
  }
  if (value !== null && typeof value === 'object') {
    /** @type {Record<string, unknown>} */
    const out = /** @type {Record<string, unknown>} */ (Object.create(null));
    for (const [key, child] of Object.entries(value)) {
      const scrubbedKey = scrubText(key);
      if (Object.prototype.hasOwnProperty.call(out, scrubbedKey)) {
        throw policyFail(
          'tool result object keys',
          'must remain distinct after scrubbing',
          scrubbedKey,
        );
      }
      out[scrubbedKey] = scrubJsonValue(child);
    }
    return out;
  }
  return value;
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
  // A JSON round-trip normalizes the input to plain JSON (applying any toJSON the
  // caller's objects define); scrubbing before the final serialization means neither
  // the emitted text nor a downstream parse re-materializes a control byte.
  const reserialized = JSON.stringify(scrubJsonValue(parseStrictJson(serialized, 'rpc')));
  if (typeof reserialized !== 'string') {
    throw policyFail('tool result', 'must be plain JSON-serializable data', 'serialization failed');
  }
  let text = scrubText(reserialized);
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
