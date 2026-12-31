/**
 * Guest SDK fetch payload schemas (`docs/guest-sdk-core.md` §4).
 *
 * The sdk-stage JSON-safety deep clone (`cloneSdkJsonValue`) lives in the shared
 * payload module and is re-exported here for existing importers; wire-code denials
 * and budget failures come from the shared `errors.mjs` module.
 *
 * Every validator takes plain data, returns a deeply frozen clone, never mutates or
 * freezes the caller's input, and fails with a structured `SchemaError` at stage `sdk`.
 * Allowlist matching, capability enforcement, secrets injection, and network IO stay
 * outside this module: `assertEgressAllowed` only compares an already-parsed URL against
 * caller-supplied approved entries and never performs IO.
 */

import { deepFreeze } from '../manifest/canonical-json.mjs';
import { sdkFail } from '../schema-error.mjs';
import { SECRET_HEADER_NAME_PATTERN } from '../secret-reference.mjs';
import { wireDenial } from './errors.mjs';
import { MAX_KERNEL_FETCH_BODY_BYTES } from '../kernel/diagnostics.mjs';
import {
  isPlainObject,
  cloneSdkJsonValue,
  readSdkPayloadObject,
  utf8ByteLength,
} from './json-payload.mjs';
import { validateSdkDnsHost, validateSdkEgressTarget } from './sdk-dns-host.mjs';

export { cloneSdkJsonValue };

/**
 * @typedef {Object} ValidatedFetchRequest
 * @property {string} url
 * @property {string} method
 * @property {Record<string, string>} [headers]
 * @property {string} [body]
 * @property {number} timeoutMs
 * @typedef {Object} ValidatedFetchResponse
 * @property {number} status
 * @property {Record<string, string>} headers
 * @property {string} body
 * @property {string} decisionId
 */
const FETCH_METHODS = Object.freeze(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD']);
const FETCH_METHOD_SET = new Set(FETCH_METHODS);
const FETCH_REQUEST_KEYS = new Set(['url', 'method', 'headers', 'body', 'timeoutMs']);
const FETCH_REQUEST_REQUIRED_KEYS = new Set(['url', 'method', 'timeoutMs']);
const FETCH_RESPONSE_KEYS = new Set(['status', 'headers', 'body', 'decisionId']);
const DECISION_ID_PATTERN = /^dec-[0-9a-f]{16}$/;
const HTTPS_PROTOCOL = 'https:';
const HTTPS_DEFAULT_PORT = 443;
// Canonical decimal port spellings only: no leading zero and no zero value.
const CANONICAL_PORT_PATTERN = /^[1-9][0-9]{0,4}$/;
const MAX_PORT = 65535;
const MAX_HEADER_NAME_LENGTH = 64;
const MAX_HEADER_VALUE_LENGTH = 4096;
// ADR 0008 decision 2: one shared fetch body budget derived from the frozen
// kernel envelope bound (65536 minus the validated frame overhead), so the
// schema layer never accepts a payload the kernel harness would reject. The
// former 65536 request / 1048576 response ceilings are tightened, never raised.
const MAX_REQUEST_BODY_LENGTH = MAX_KERNEL_FETCH_BODY_BYTES;
const MAX_RESPONSE_BODY_LENGTH = MAX_KERNEL_FETCH_BODY_BYTES;
const MAX_TIMEOUT_MS = 60000;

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
 * Parse one URL string with `new URL`. Parsing is validation, not normalization: the
 * caller decides which parts of the parsed URL to check and preserves the source string.
 *
 * @param {string} value
 * @param {string} field
 * @returns {URL}
 */
function parseUrl(value, field) {
  try {
    return new URL(value);
  } catch {
    throw sdkFail(field, 'must be an absolute https URL', value);
  }
}

/**
 * Read the explicit port spelling from the source URL. `new URL` silently
 * normalizes an invalid port such as `0443` to the default port, so canonical-port
 * validation must inspect the source text while returning the requested port.
 *
 * @param {string} value
 * @returns {{ text: string, port: number, explicitPort: boolean }}
 */
function readSourceUrlPort(value) {
  const delimiterStart = value.indexOf('://') + 3;
  let authorityEnd = value.length;
  for (let index = delimiterStart; index < value.length; index += 1) {
    const char = value[index];
    if (char === '/' || char === '?' || char === '#') {
      authorityEnd = index;
      break;
    }
  }
  const authority = value.slice(delimiterStart, authorityEnd);

  if (authority.startsWith('[')) {
    const bracketEnd = authority.indexOf(']');
    if (bracketEnd === -1) {
      const bracketText = authority.slice(1);
      return { text: bracketText, port: Number(bracketText), explicitPort: true };
    }
    const afterBracket = authority.slice(bracketEnd + 1);
    if (afterBracket === '') {
      return { text: '', port: HTTPS_DEFAULT_PORT, explicitPort: false };
    }
    const bracketPortText = afterBracket.startsWith(':') ? afterBracket.slice(1) : afterBracket;
    return { text: bracketPortText, port: Number(bracketPortText), explicitPort: true };
  }

  const portSeparator = authority.lastIndexOf(':');
  if (portSeparator === -1) {
    return { text: '', port: HTTPS_DEFAULT_PORT, explicitPort: false };
  }
  const portText = authority.slice(portSeparator + 1);
  return { text: portText, port: Number(portText), explicitPort: true };
}

/**
 * Read the explicit source-authority host. `new URL()` normalizes host casing, which
 * can disagree with SDK DNS grammar validation, so fetch validation must inspect the
 * original source text while the source URL is preserved unchanged.
 *
 * @param {string} value
 * @returns {string}
 */
function readSourceUrlHost(value) {
  const delimiterStart = value.indexOf('://') + 3;
  let authorityEnd = value.length;
  for (let index = delimiterStart; index < value.length; index += 1) {
    const char = value[index];
    if (char === '/' || char === '?' || char === '#') {
      authorityEnd = index;
      break;
    }
  }
  const authority = value.slice(delimiterStart, authorityEnd);
  if (authority.startsWith('[')) {
    const bracketEnd = authority.indexOf(']');
    return bracketEnd === -1 ? authority.slice(1) : authority.slice(0, bracketEnd + 1);
  }
  const portSeparator = authority.lastIndexOf(':');
  return portSeparator === -1 ? authority : authority.slice(0, portSeparator);
}

/**
 * Validate one absolute `https://` URL for a fetch request. The host must be a fully
 * qualified DNS name under the manifest rules, credentials must not be embedded, and the
 * port must be a canonical decimal integer in [1, 65535], defaulting to 443 when the URL
 * omits it. The source string is preserved unchanged; no allowlist matching happens here.
 *
 * @param {unknown} value
 * @param {string} field
 * @returns {string}
 */
function readHttpsUrl(value, field) {
  if (typeof value !== 'string' || value.length === 0) {
    throw sdkFail(field, 'must be an absolute https URL string', value);
  }
  const parsed = parseUrl(value, field);
  if (parsed.protocol !== HTTPS_PROTOCOL) {
    throw sdkFail(field, 'must use the https protocol', parsed.protocol);
  }
  if (parsed.username !== '' || parsed.password !== '') {
    throw sdkFail(field, 'must not embed user credentials', value);
  }
  validateSdkDnsHost(readSourceUrlHost(value), `${field} host`);

  const sourcePort = readSourceUrlPort(value);
  if (sourcePort.explicitPort) {
    if (!CANONICAL_PORT_PATTERN.test(sourcePort.text)) {
      throw sdkFail(`${field} port`, `must be an integer in [1, ${MAX_PORT}]`, sourcePort.text);
    }
  }
  const port = sourcePort.port;
  if (!Number.isInteger(port) || port < 1 || port > MAX_PORT) {
    throw sdkFail(`${field} port`, `must be an integer in [1, ${MAX_PORT}]`, sourcePort.text);
  }
  return value;
}

/**
 * @param {unknown} value
 * @param {string} field
 * @param {number} min
 * @param {number} max
 * @returns {number}
 */
function readBoundedInteger(value, field, min, max) {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < min || value > max) {
    throw sdkFail(field, `must be an integer in [${min}, ${max}]`, value);
  }
  return value;
}

/**
 * @param {unknown} value
 * @returns {string}
 */
function readFetchMethod(value) {
  if (typeof value !== 'string' || !FETCH_METHOD_SET.has(value)) {
    throw sdkFail('method', `must be one of: ${FETCH_METHODS.join(', ')}`, value);
  }
  return value;
}

/**
 * Validate one header record: header names of 1-64 header-name characters mapping to
 * bounded single-line string values of 1-4096 characters. Returns a fresh plain record;
 * the caller's record is neither mutated nor frozen.
 *
 * @param {unknown} value
 * @param {string} field
 * @returns {Record<string, string>}
 */
function readHeaderRecord(value, field) {
  if (!isPlainObject(value)) {
    throw sdkFail(field, 'must be a plain object of header names and values', value);
  }
  /** @type {Record<string, string>} */
  const headers = {};
  for (const key of Object.keys(value)) {
    if (key.length > MAX_HEADER_NAME_LENGTH || !SECRET_HEADER_NAME_PATTERN.test(key)) {
      throw sdkFail(`${field}.${key}`, 'must be a header name of 1-64 header-name characters', key);
    }
    const headerValue = value[key];
    if (
      typeof headerValue !== 'string' ||
      headerValue.length < 1 ||
      utf8ByteLength(headerValue) > MAX_HEADER_VALUE_LENGTH ||
      headerValue.includes('\n') ||
      headerValue.includes('\r')
    ) {
      throw sdkFail(
        `${field}.${key}`,
        `must be a header value string of 1-${MAX_HEADER_VALUE_LENGTH} UTF-8 bytes without line breaks`,
        headerValue,
      );
    }
    Object.defineProperty(headers, key, {
      value: headerValue,
      enumerable: true,
      writable: true,
      configurable: true,
    });
  }
  return headers;
}

/**
 * Validate one guest fetch request payload. The guest never opens a socket: this is the
 * `tool.call` params schema for the host-provided `fetch` builtin, and egress allowlist
 * matching is the caller's job via `assertEgressAllowed`. Returns a deeply frozen clone
 * in canonical field order; unknown fields and repaired input never occur.
 *
 * @param {unknown} value
 * @returns {ValidatedFetchRequest}
 */
export function validateFetchRequest(value) {
  const request = readSdkPayloadObject(value, 'fetch request');
  checkClosedKeys(request, FETCH_REQUEST_KEYS, 'fetch request');
  checkRequiredKeys(request, FETCH_REQUEST_REQUIRED_KEYS, 'fetch request');

  const url = readHttpsUrl(request.url, 'url');
  const method = readFetchMethod(request.method);
  /** @type {Record<string, unknown>} */
  const validated = { url, method };
  if ('headers' in request) {
    validated.headers = readHeaderRecord(request.headers, 'headers');
  }
  if ('body' in request) {
    const body = request.body;
    if (typeof body !== 'string' || utf8ByteLength(body) > MAX_REQUEST_BODY_LENGTH) {
      throw sdkFail(
        'body',
        `must be a string of at most ${MAX_REQUEST_BODY_LENGTH} UTF-8 bytes`,
        body,
      );
    }
    validated.body = body;
  }
  validated.timeoutMs = readBoundedInteger(request.timeoutMs, 'timeoutMs', 1, MAX_TIMEOUT_MS);
  return /** @type {ValidatedFetchRequest} */ (deepFreeze(validated));
}

/**
 * Validate one fetch response payload produced host-side for the guest. Returns a deeply
 * frozen clone in canonical field order.
 *
 * @param {unknown} value
 * @returns {ValidatedFetchResponse}
 */
export function validateFetchResponse(value) {
  const response = readSdkPayloadObject(value, 'fetch response');
  checkClosedKeys(response, FETCH_RESPONSE_KEYS, 'fetch response');
  checkRequiredKeys(response, FETCH_RESPONSE_KEYS, 'fetch response');

  const status = readBoundedInteger(response.status, 'status', 100, 599);
  const headers = readHeaderRecord(response.headers, 'headers');
  const body = response.body;
  if (typeof body !== 'string' || utf8ByteLength(body) > MAX_RESPONSE_BODY_LENGTH) {
    throw sdkFail(
      'body',
      `must be a string of at most ${MAX_RESPONSE_BODY_LENGTH} UTF-8 bytes`,
      body,
    );
  }
  const decisionId = response.decisionId;
  if (typeof decisionId !== 'string' || !DECISION_ID_PATTERN.test(decisionId)) {
    throw sdkFail('decisionId', 'must match the dec-0..f decision identifier shape', decisionId);
  }
  /** @type {ValidatedFetchResponse} */
  const validated = { status, headers, body, decisionId };
  return /** @type {ValidatedFetchResponse} */ (deepFreeze(validated));
}

/**
 * Parse one approved `host:port` egress entry into its comparison parts. Approved
 * entries come from the validated manifest, so this only guards the comparison against
 * malformed caller data; it does not re-validate the manifest grammar. Entries that are
 * not strings in `host:port` form with a numeric port are never approved.
 *
 * @param {unknown} entry
 * @returns {{ host: string, port: number } | null}
 */
function readEgressEntryParts(entry) {
  if (typeof entry !== 'string') {
    return null;
  }
  try {
    validateSdkEgressTarget(entry, 'net.egress entry');
  } catch {
    return null;
  }
  const separator = entry.lastIndexOf(':');
  if (separator <= 0 || separator === entry.length - 1) {
    return null;
  }
  const port = Number(entry.slice(separator + 1));
  if (!Number.isInteger(port) || port < 1 || port > MAX_PORT) {
    return null;
  }
  return { host: entry.slice(0, separator), port };
}

/**
 * Match one fetch URL against the approved egress entries and return the matching
 * `host:port` entry text, or fail with a durable `E_CAP_DENIED` denial. The URL host is
 * compared after `new URL` normalization (lowercase host, port defaulted to 443 when
 * absent), so `https://api.example.com/x` matches the approved entry
 * `api.example.com:443`. An unparseable or non-https URL can never be approved. No IO.
 *
 * @param {unknown} urlValue
 * @param {unknown} egressEntries
 * @returns {string}
 */
export function assertEgressAllowed(urlValue, egressEntries) {
  if (typeof urlValue !== 'string' || urlValue.length === 0) {
    throw wireDenial('E_CAP_DENIED', 'net.egress', 'url must be a non-empty string', urlValue);
  }
  /** @type {URL | null} */
  let parsed = null;
  try {
    parsed = new URL(urlValue);
  } catch {
    // An unparseable URL can never be approved; the check below denies it.
  }
  if (parsed === null || parsed.protocol !== HTTPS_PROTOCOL) {
    throw wireDenial('E_CAP_DENIED', 'net.egress', 'url is not an absolute https URL', urlValue);
  }
  if (parsed.username !== '' || parsed.password !== '') {
    throw wireDenial('E_CAP_DENIED', 'net.egress', 'url must not embed user credentials', urlValue);
  }
  const port = parsed.port === '' ? HTTPS_DEFAULT_PORT : Number(parsed.port);
  if (!Number.isInteger(port) || port < 1 || port > MAX_PORT) {
    throw wireDenial('E_CAP_DENIED', 'net.egress', 'url port is not a numeric port', parsed.port);
  }
  if (!Array.isArray(egressEntries)) {
    throw wireDenial(
      'E_CAP_DENIED',
      'net.egress',
      'egress allowlist must be an array of approved host:port entries',
      egressEntries,
    );
  }
  for (const entry of egressEntries) {
    const parts = readEgressEntryParts(entry);
    if (parts !== null && parts.host === parsed.hostname && parts.port === port) {
      return /** @type {string} */ (entry);
    }
  }
  throw wireDenial(
    'E_CAP_DENIED',
    'net.egress',
    'attempted host:port is not in the approved egress allowlist',
    `${parsed.hostname}:${port}`,
  );
}
