/**
 * Guest SDK console capture payload schema (`docs/guest-sdk-core.md` §8).
 *
 * The guest never receives a raw terminal writer: captured console entries are host-side
 * records, sanitized at capture and quota-counted per epoch. This module validates the
 * captured entry payload only. Every validator takes plain data, returns a deeply frozen
 * clone, never mutates or freezes the caller's input, and fails with a structured
 * `SchemaError` at stage `sdk`.
 */

import { deepFreeze } from '../manifest/canonical-json.mjs';
import { sdkFail } from '../schema-error.mjs';
import { readSdkPayloadObject, utf8ByteLength } from './json-payload.mjs';

/**
 * @typedef {Object} ValidatedConsoleEntry
 * @property {string} level
 * @property {string} message
 * @property {string} pluginId
 * @property {number} instanceEpoch
 */

export const CONSOLE_LEVELS = Object.freeze(['debug', 'log', 'info', 'warn', 'error']);

const CONSOLE_LEVEL_SET = new Set(CONSOLE_LEVELS);
const CONSOLE_ENTRY_KEYS = new Set(['level', 'message', 'pluginId', 'instanceEpoch']);
const IDENTIFIER_PATTERN = /^[a-z][a-z0-9-]{0,62}$/;
const MAX_MESSAGE_LENGTH = 1024;
const LEADING_PUNCTUATION = new Set(['"', "'", '(', '[', '{', '`', ',', ':', '=', '<']);

/**
 * @param {Record<string, unknown>} record
 * @param {Set<string>} allowedKeys
 * @param {string} field
 */
function checkClosedKeys(record, allowedKeys, field) {
  for (const key of Object.keys(record)) {
    if (!allowedKeys.has(key)) {
      throw sdkFail(`${field}.${key}`, 'is not a permitted field', key);
    }
  }
}

/**
 * @param {Record<string, unknown>} record
 * @param {Set<string>} requiredKeys
 * @param {string} field
 */
function checkRequiredKeys(record, requiredKeys, field) {
  for (const key of requiredKeys) {
    if (!(key in record)) {
      throw sdkFail(`${field}.${key}`, 'is required', undefined);
    }
  }
}

/**
 * @param {unknown} value
 * @param {string} field
 * @returns {number}
 */
function readPositiveInteger(value, field) {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < 1) {
    throw sdkFail(field, 'must be a positive integer', value);
  }
  return value;
}

/**
 * Remove leading punctuation so quoted diagnostic paths are still detected. Ported from
 * the RPC diagnostic sanitizer with the `sdk` stage and the console length bound; the
 * sanitizer itself cannot express sdk-stage failures.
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
 * Validate one console message: a non-empty, bounded, single-line string that leaks no
 * absolute host path (POSIX, Windows drive, or UNC). The `actual` failure text describes
 * the violation class instead of echoing the message, so a rejected path is never copied
 * into the failure record.
 *
 * @param {unknown} value
 * @returns {string}
 */
function readConsoleMessage(value) {
  if (typeof value !== 'string' || value.length === 0) {
    throw sdkFail('message', 'must be a non-empty string', value);
  }
  if (utf8ByteLength(value) > MAX_MESSAGE_LENGTH) {
    throw sdkFail(
      'message',
      `must be at most ${MAX_MESSAGE_LENGTH} UTF-8 bytes`,
      `${utf8ByteLength(value)} UTF-8 bytes`,
    );
  }
  if (value.includes('\n') || value.includes('\r')) {
    throw sdkFail('message', 'must not contain line breaks', 'line break');
  }
  if (containsAbsolutePath(value)) {
    throw sdkFail('message', 'must not contain an absolute host path', 'absolute path syntax');
  }
  return value;
}

/**
 * Validate the plugin identifier with the manifest identifier grammar: a lowercase ASCII
 * identifier of 1-63 characters that does not end with a hyphen. Ported with the `sdk`
 * stage because the manifest validator's stage parameter cannot express sdk failures.
 *
 * @param {unknown} value
 * @returns {string}
 */
function readPluginId(value) {
  if (typeof value !== 'string' || !IDENTIFIER_PATTERN.test(value)) {
    throw sdkFail('pluginId', 'must be a lowercase ASCII identifier of 1-63 characters', value);
  }
  if (value.endsWith('-')) {
    throw sdkFail('pluginId', 'must not end with a hyphen', value);
  }
  return value;
}

/**
 * Validate one captured console entry. Returns a deeply frozen clone in canonical field
 * order; the message is validated, never rewritten.
 *
 * @param {unknown} value
 * @returns {ValidatedConsoleEntry}
 */
export function validateConsoleEntry(value) {
  const entry = readSdkPayloadObject(value, 'console entry');
  checkClosedKeys(entry, CONSOLE_ENTRY_KEYS, 'console entry');
  checkRequiredKeys(entry, CONSOLE_ENTRY_KEYS, 'console entry');

  const level = entry.level;
  if (typeof level !== 'string' || !CONSOLE_LEVEL_SET.has(level)) {
    throw sdkFail('level', `must be one of: ${CONSOLE_LEVELS.join(', ')}`, level);
  }
  const message = readConsoleMessage(entry.message);
  const pluginId = readPluginId(entry.pluginId);
  const instanceEpoch = readPositiveInteger(entry.instanceEpoch, 'instanceEpoch');

  /** @type {ValidatedConsoleEntry} */
  const validated = { level, message, pluginId, instanceEpoch };
  return /** @type {ValidatedConsoleEntry} */ (deepFreeze(validated));
}
