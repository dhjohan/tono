/**
 * Guest SDK fetch payload schemas (`docs/guest-sdk-core.md` §4).
 *
 * This module also hosts the sdk-stage JSON-safety deep clone (`cloneSdkJsonValue`),
 * which the sibling schema modules in `src/membrane/sdk/` import from here; wire-code
 * denials and budget failures come from the shared `errors.mjs` module.
 *
 * Every validator takes plain data, returns a deeply frozen clone, never mutates or
 * freezes the caller's input, and fails with a structured `SchemaError` at stage `sdk`.
 * Allowlist matching, capability enforcement, secrets injection, and network IO stay
 * outside this module: `assertEgressAllowed` only compares an already-parsed URL against
 * caller-supplied approved entries and never performs IO.
 */

import { isIP } from 'node:net';

import { deepFreeze } from '../manifest/canonical-json.mjs';
import { sdkFail } from '../schema-error.mjs';
import { wireDenial } from './errors.mjs';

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
const HEADER_NAME_PATTERN = /^[A-Za-z0-9-]{1,64}$/;
const DECISION_ID_PATTERN = /^dec-[0-9a-f]{16}$/;
const DNS_HOST_PATTERN =
  /^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?)*$/;
const HTTPS_PROTOCOL = 'https:';
const HTTPS_DEFAULT_PORT = 443;
const MAX_PORT = 65535;
const MAX_HEADER_NAME_LENGTH = 64;
const MAX_HEADER_VALUE_LENGTH = 4096;
const MAX_REQUEST_BODY_LENGTH = 65536;
const MAX_RESPONSE_BODY_LENGTH = 1048576;
const MAX_TIMEOUT_MS = 60000;

const FORBIDDEN_JSON_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const MAX_JSON_DEPTH = 32;
// Valid array indices are 0 .. 2**32 - 2; 2**32 - 1 is the `length` sentinel, not an index.
const MAX_ARRAY_INDEX = 2 ** 32 - 1;

/**
 * @param {unknown} value
 * @returns {value is Record<string, unknown>}
 */
function isPlainObject(value) {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return false;
  }
  return Object.getPrototypeOf(value) === Object.prototype;
}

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
 * @param {string} key
 * @returns {boolean}
 */
function isCanonicalArrayIndex(key) {
  if (key.length === 0) {
    return false;
  }
  const index = Number(key);
  return Number.isInteger(index) && index >= 0 && index < MAX_ARRAY_INDEX && String(index) === key;
}

/**
 * @param {string} key
 * @returns {boolean}
 */
function hasC0ControlCharacter(key) {
  for (let index = 0; index < key.length; index += 1) {
    if (key.charCodeAt(index) <= 0x1f) {
      return true;
    }
  }
  return false;
}

/**
 * @param {unknown[]} value
 * @param {string} field
 * @param {number} depth
 */
function assertSdkJsonArray(value, field, depth) {
  if (Object.getPrototypeOf(value) !== Array.prototype) {
    throw sdkFail(field, 'must be a plain array with Array.prototype as its prototype', value);
  }
  let indexCount = 0;
  for (const key of Reflect.ownKeys(value)) {
    if (key === 'length') {
      continue;
    }
    if (typeof key === 'symbol') {
      throw sdkFail(field, 'must not contain symbol-keyed properties', key);
    }
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (descriptor === undefined) {
      throw sdkFail(field, 'own property must have a descriptor', key);
    }
    if (descriptor.get !== undefined || descriptor.set !== undefined) {
      throw sdkFail(
        field,
        `property ${JSON.stringify(key)} must be a data property, not an accessor`,
        key,
      );
    }
    if (!descriptor.enumerable) {
      throw sdkFail(field, `property ${JSON.stringify(key)} must be enumerable`, key);
    }
    if (!isCanonicalArrayIndex(key)) {
      throw sdkFail(field, `must not have the non-index own property ${JSON.stringify(key)}`, key);
    }
    indexCount += 1;
  }
  if (indexCount !== value.length) {
    throw sdkFail(
      field,
      `must be a dense array of ${value.length} elements`,
      `${indexCount} index properties present`,
    );
  }
  for (let index = 0; index < value.length; index += 1) {
    assertSdkJsonSafeValue(value[index], `${field}[${index}]`, depth + 1);
  }
}

/**
 * @param {Record<string, unknown>} record
 * @param {string} field
 * @param {number} depth
 */
function assertSdkJsonObject(record, field, depth) {
  for (const key of Reflect.ownKeys(record)) {
    if (typeof key === 'symbol') {
      throw sdkFail(field, 'must not contain symbol-keyed properties', key);
    }
    const descriptor = Object.getOwnPropertyDescriptor(record, key);
    if (descriptor === undefined) {
      throw sdkFail(field, 'own property must have a descriptor', key);
    }
    if (descriptor.get !== undefined || descriptor.set !== undefined) {
      throw sdkFail(
        field,
        `property ${JSON.stringify(key)} must be a data property, not an accessor`,
        key,
      );
    }
    if (!descriptor.enumerable) {
      throw sdkFail(field, `property ${JSON.stringify(key)} must be enumerable`, key);
    }
    if (FORBIDDEN_JSON_KEYS.has(key)) {
      throw sdkFail(field, `must not contain the key ${key}`, key);
    }
    if (hasC0ControlCharacter(key)) {
      throw sdkFail(
        field,
        `key ${JSON.stringify(key)} must not contain C0 control characters`,
        key,
      );
    }
  }
  for (const key of Object.keys(record)) {
    assertSdkJsonSafeValue(record[key], `${field}.${key}`, depth + 1);
  }
}

/**
 * @param {unknown} value
 * @param {string} field
 * @param {number} depth
 */
function assertSdkJsonSafeValue(value, field, depth) {
  if (depth > MAX_JSON_DEPTH) {
    throw sdkFail(
      field,
      `nesting depth must be <= ${MAX_JSON_DEPTH}`,
      `deeper than ${MAX_JSON_DEPTH}`,
    );
  }
  if (value === null) {
    return;
  }
  switch (typeof value) {
    case 'boolean':
    case 'string':
      return;
    case 'number': {
      if (!Number.isFinite(value)) {
        throw sdkFail(field, 'numbers must be finite', value);
      }
      return;
    }
    case 'undefined':
    case 'function':
    case 'symbol':
    case 'bigint': {
      throw sdkFail(field, 'must be a JSON-safe value', value);
    }
    default:
      break;
  }
  if (Array.isArray(value)) {
    assertSdkJsonArray(value, field, depth);
    return;
  }
  if (isPlainObject(value)) {
    assertSdkJsonObject(value, field, depth);
    return;
  }
  throw sdkFail(field, 'must be a plain object or array', value);
}

/**
 * @param {unknown} value
 * @returns {unknown}
 */
function cloneSdkValue(value) {
  if (Array.isArray(value)) {
    const copy = new Array(value.length);
    for (let index = 0; index < value.length; index += 1) {
      copy[index] = cloneSdkValue(value[index]);
    }
    return copy;
  }
  if (isPlainObject(value)) {
    const copy = {};
    for (const key of Object.keys(value)) {
      // defineProperty instead of raw assignment so a key can never trigger the
      // `__proto__` setter on the fresh object.
      Object.defineProperty(copy, key, {
        value: cloneSdkValue(value[key]),
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
    return copy;
  }
  return value;
}

/**
 * Deep clone one JSON-safe value into fresh plain objects and arrays, failing with
 * sdk-stage `E_SCHEMA_INVALID` for any value that cannot cross the boundary as plain
 * JSON data: functions, class instances, symbols, undefined, bigint, non-finite numbers,
 * forbidden prototype keys, sparse arrays, accessor properties, non-enumerable own
 * properties, and nesting deeper than 32 levels. Mutating the clone never changes the
 * source. Mirrors the canonical-JSON rules with the `sdk` stage, which the manifest
 * canonicalizer's stage parameter cannot express.
 *
 * @param {unknown} value
 * @param {string} field
 * @returns {unknown}
 */
export function cloneSdkJsonValue(value, field) {
  assertSdkJsonSafeValue(value, field, 1);
  return cloneSdkValue(value);
}

/**
 * Check whether every dot-separated label of a host consists only of ASCII decimal
 * digits. Such a host is an IP literal in malformed form (for example `256.1.1.1`) or a
 * malformed numeric DNS candidate (for example `999.999.999.999`) and is rejected
 * instead of being interpreted as a numeric-looking DNS name.
 *
 * @param {string} host
 * @returns {boolean}
 */
function isAllDecimalDigitLabels(host) {
  for (const label of host.split('.')) {
    if (label.length === 0) {
      return false;
    }
    for (let index = 0; index < label.length; index += 1) {
      const code = label.charCodeAt(index);
      if (code < 0x30 || code > 0x39) {
        return false;
      }
    }
  }
  return true;
}

/**
 * Validate one URL hostname against the manifest DNS host rules: lowercase labels, no IP
 * literals, no malformed numeric hosts, no trailing dot, and at least one dot. Mirrors
 * `validateDnsHost` from the manifest schema with the `sdk` stage; the manifest
 * validator's stage parameter cannot express sdk-stage failures. The source string is
 * checked, never rewritten.
 *
 * @param {string} host
 * @param {string} field
 * @returns {string}
 */
function readDnsUrlHost(host, field) {
  if (!DNS_HOST_PATTERN.test(host)) {
    throw sdkFail(field, 'must be a lowercase DNS host name', host);
  }
  if (isIP(host) !== 0) {
    throw sdkFail(field, 'must be a DNS host name, not an IP literal', host);
  }
  if (isAllDecimalDigitLabels(host)) {
    throw sdkFail(
      field,
      'must be a DNS host name, not a numeric IP literal in malformed form',
      host,
    );
  }
  if (!host.includes('.')) {
    throw sdkFail(field, 'must be a fully qualified host name containing a dot', host);
  }
  return host;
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
 * Validate one absolute `https://` URL for a fetch request. The host must be a fully
 * qualified DNS name under the manifest rules, credentials must not be embedded, and the
 * port must be an integer in [1, 65535], defaulting to 443 when the URL omits it. The
 * source string is preserved unchanged; no allowlist matching happens here.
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
  readDnsUrlHost(parsed.hostname, `${field} host`);
  const port = parsed.port === '' ? HTTPS_DEFAULT_PORT : Number(parsed.port);
  if (!Number.isInteger(port) || port < 1 || port > MAX_PORT) {
    throw sdkFail(`${field} port`, `must be an integer in [1, ${MAX_PORT}]`, parsed.port);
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
    if (key.length > MAX_HEADER_NAME_LENGTH || !HEADER_NAME_PATTERN.test(key)) {
      throw sdkFail(`${field}.${key}`, 'must be a header name of 1-64 header-name characters', key);
    }
    const headerValue = value[key];
    if (
      typeof headerValue !== 'string' ||
      headerValue.length < 1 ||
      headerValue.length > MAX_HEADER_VALUE_LENGTH ||
      headerValue.includes('\n') ||
      headerValue.includes('\r')
    ) {
      throw sdkFail(
        `${field}.${key}`,
        `must be a header value string of 1-${MAX_HEADER_VALUE_LENGTH} characters without line breaks`,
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
  if (!isPlainObject(value)) {
    throw sdkFail('fetch request', 'must be a plain object', value);
  }
  checkClosedKeys(value, FETCH_REQUEST_KEYS, 'fetch request');
  checkRequiredKeys(value, FETCH_REQUEST_REQUIRED_KEYS, 'fetch request');

  const url = readHttpsUrl(value.url, 'url');
  const method = readFetchMethod(value.method);
  /** @type {Record<string, unknown>} */
  const request = { url, method };
  if ('headers' in value) {
    request.headers = readHeaderRecord(value.headers, 'headers');
  }
  if ('body' in value) {
    const body = value.body;
    if (typeof body !== 'string' || body.length > MAX_REQUEST_BODY_LENGTH) {
      throw sdkFail(
        'body',
        `must be a string of at most ${MAX_REQUEST_BODY_LENGTH} characters`,
        body,
      );
    }
    request.body = body;
  }
  request.timeoutMs = readBoundedInteger(value.timeoutMs, 'timeoutMs', 1, MAX_TIMEOUT_MS);
  return /** @type {ValidatedFetchRequest} */ (deepFreeze(request));
}

/**
 * Validate one fetch response payload produced host-side for the guest. Returns a deeply
 * frozen clone in canonical field order.
 *
 * @param {unknown} value
 * @returns {ValidatedFetchResponse}
 */
export function validateFetchResponse(value) {
  if (!isPlainObject(value)) {
    throw sdkFail('fetch response', 'must be a plain object', value);
  }
  checkClosedKeys(value, FETCH_RESPONSE_KEYS, 'fetch response');
  checkRequiredKeys(value, FETCH_RESPONSE_KEYS, 'fetch response');

  const status = readBoundedInteger(value.status, 'status', 100, 599);
  const headers = readHeaderRecord(value.headers, 'headers');
  const body = value.body;
  if (typeof body !== 'string' || body.length > MAX_RESPONSE_BODY_LENGTH) {
    throw sdkFail(
      'body',
      `must be a string of at most ${MAX_RESPONSE_BODY_LENGTH} characters`,
      body,
    );
  }
  const decisionId = value.decisionId;
  if (typeof decisionId !== 'string' || !DECISION_ID_PATTERN.test(decisionId)) {
    throw sdkFail('decisionId', 'must match the dec-0..f decision identifier shape', decisionId);
  }
  /** @type {ValidatedFetchResponse} */
  const response = { status, headers, body, decisionId };
  return /** @type {ValidatedFetchResponse} */ (deepFreeze(response));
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
