import { schemaFail } from '../schema-error.mjs';

/**
 * @typedef {unknown} SanitizerInput
 */

const MAX_MESSAGE_LENGTH = 256;
const LEADING_PUNCTUATION = new Set(['"', "'", '(', '[', '{', '`', ',', ':', '=', '<']);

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
 * Remove leading punctuation so quoted diagnostic paths are still detected.
 *
 * @param {string} token
 * @returns {string}
 */
function stripLeadingPunctuation(token) {
  let index = 0;
  while (index < token.length && LEADING_PUNCTUATION.has(token[index])) {
    index += 1;
  }
  return token.slice(index);
}

/**
 * @param {string} token
 * @returns {boolean}
 */
function isPosixAbsolutePath(token) {
  const candidate = stripLeadingPunctuation(token);
  return candidate.length > 1 && candidate.startsWith('/');
}

/**
 * @param {string} token
 * @returns {boolean}
 */
function isUncPath(token) {
  const candidate = stripLeadingPunctuation(token);
  return candidate.startsWith('\\\\') && candidate.length > 2;
}

/**
 * @param {string} token
 * @returns {boolean}
 */
function isWindowsAbsolutePath(token) {
  const candidate = stripLeadingPunctuation(token);
  if (candidate.length < 4) {
    return false;
  }
  const driveLetter = candidate[0];
  const isDriveLetter =
    (driveLetter >= 'A' && driveLetter <= 'Z') || (driveLetter >= 'a' && driveLetter <= 'z');
  if (!isDriveLetter || candidate[1] !== ':') {
    return false;
  }
  const separator = candidate[2];
  return separator === '\\' || separator === '/';
}

/**
 * @param {string} value
 * @returns {boolean}
 */
function containsAbsolutePath(value) {
  for (const rawToken of value.split(/\s+/)) {
    /** @type {string[]} */
    const candidates = [rawToken];
    for (let index = 0; index < rawToken.length; index += 1) {
      const delimiter = rawToken[index];
      if (delimiter !== '=' && delimiter !== ':') {
        continue;
      }
      if (
        delimiter === ':' &&
        /^[A-Za-z][A-Za-z0-9+.-]*$/.test(rawToken.slice(0, index)) &&
        rawToken.startsWith('://', index)
      ) {
        continue;
      }
      candidates.push(rawToken.slice(index + 1));
    }
    for (const candidate of candidates) {
      const token = stripLeadingPunctuation(candidate);
      if (isPosixAbsolutePath(token) || isWindowsAbsolutePath(token) || isUncPath(token)) {
        return true;
      }
    }
  }
  return false;
}

/**
 * Validate one guest-bound diagnostic message. The message must be a short single-line
 * description of a capability or schema condition. It must not contain an absolute host
 * path. Secret and environment-value sanitization belongs to the diagnostic producer;
 * this validator rejects detectable path leakage and line-break injection only.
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
  if (containsAbsolutePath(value)) {
    fail('must not contain an absolute host path', 'absolute path syntax');
  }
  return value;
}
