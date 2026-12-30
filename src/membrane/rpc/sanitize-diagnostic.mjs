import { schemaFail } from '../schema-error.mjs';
import { containsAbsolutePath, hasUnsafeTextChars } from '../text-safety.mjs';

/**
 * @typedef {unknown} SanitizerInput
 */

const MAX_MESSAGE_LENGTH = 256;

/**
 * Fail closed with a structured `E_SCHEMA_INVALID` at stage `rpc`.
 *
 * @param {string} expected
 * @param {string} actual
 * @returns {never}
 */
function fail(expected, actual) {
  throw schemaFail('rpc', 'error message', expected, actual);
}

/**
 * Validate one guest-bound diagnostic message. The message must be a short single-line
 * description of a capability or schema condition. It must not contain an absolute host
 * path or any control, bidi, or default-ignorable character. Secret and
 * environment-value sanitization belongs to the diagnostic producer; this validator
 * rejects detectable path leakage and unsafe text characters only.
 *
 * @param {SanitizerInput} value
 * @returns {string}
 */
export function sanitizeDiagnosticMessage(value) {
  if (typeof value !== 'string') {
    fail('must be a string', typeof value);
  }
  if (value.length === 0) {
    fail('must be a non-empty string', 'empty');
  }
  if (value.length > MAX_MESSAGE_LENGTH) {
    fail(`must be at most ${MAX_MESSAGE_LENGTH} characters`, `${value.length} characters`);
  }
  if (value.includes('\n') || value.includes('\r')) {
    fail('must not contain line breaks', 'line break');
  }
  if (hasUnsafeTextChars(value)) {
    fail('must not contain control or invisible characters', 'unsafe text character');
  }
  if (containsAbsolutePath(value)) {
    fail('must not contain an absolute host path', 'absolute path syntax');
  }
  return value;
}
