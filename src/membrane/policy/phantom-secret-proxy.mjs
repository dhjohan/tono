/**
 * Host-side Phantom Secret Proxy (`docs/host-policy-spec.md` §8,
 * `INV-POL-007`).
 *
 * This pure layer never receives, resolves, caches, or returns secret material.
 * It binds the approved `secrets.proxyHeaders` entries to one plugin instance
 * and produces a frozen egress injection plan: safe guest headers plus symbolic
 * `header`/`secretRef`/placeholder entries. The future host egress adapter
 * resolves each plan entry exactly once inside the actual send call and never
 * returns the value to the guest.
 *
 * Approved injected headers are host-owned. A guest that supplies one for the
 * matching host is denied rather than silently overridden. Authority, framing,
 * and hop-by-hop request headers are transport-owned: a guest that supplies
 * one is denied with a durable decision record before any other header check.
 * Guest-visible projections contain only `$SECRET:<secretRef>` placeholders,
 * and any attempt to read a placeholder/referent through a guest-facing path
 * denies durably with `E_CAP_DENIED` at stage `policy`. No resolver, callback,
 * environment object, or secret store is accepted by this module.
 *
 * `containsReflectedSecret` is the response-side half of the same membrane: the
 * pure check used by both host egress consumers (the Tier 2 mediator and the
 * kernel harness) to fail closed before an injected secret reflected verbatim in
 * a response crosses back to the guest. Each consumer owns its failure
 * semantics; this module owns only the detection.
 */

import { Buffer } from 'node:buffer';

import { deepFreeze } from '../manifest/canonical-json.mjs';
import { findReservedRequestHeader } from '../reserved-http-headers.mjs';
import { policyFail, SchemaError, sdkFail } from '../schema-error.mjs';
import {
  parseSecretPlaceholder,
  SECRET_HEADER_NAME_PATTERN,
  SECRET_PLACEHOLDER_PREFIX,
  SECRET_REF_PATTERN,
  secretPlaceholder,
} from '../secret-reference.mjs';
import { wireDenial } from '../sdk/errors.mjs';
import { isPlainObject, readSdkPayloadObject, utf8ByteLength } from '../sdk/json-payload.mjs';
import { validateSdkDnsHost } from '../sdk/sdk-dns-host.mjs';
import { createPolicyDecisionRecord, POLICY_STAGE } from './decision.mjs';

/**
 * @typedef {import('./decision.mjs').PolicyDecisionRecord} PolicyDecisionRecord
 * @typedef {Object} SecretHeaderRule
 * @property {string} host
 * @property {string} header
 * @property {string} secretRef
 * @property {string} placeholder
 * @typedef {Object} SecretHeaderPlanEntry
 * @property {string} header
 * @property {string} secretRef
 * @property {string} placeholder
 * @typedef {Object} SecretInjectionPlan
 * @property {string} pluginId
 * @property {number} instanceEpoch
 * @property {string} host
 * @property {Record<string, string>} guestHeaders
 * @property {SecretHeaderPlanEntry[]} secretHeaders
 * @property {Record<string, string>} guestVisibleHeaders
 * @typedef {Object} PolicyDenialMetadata
 * @property {'E_CAP_DENIED'} code
 * @property {string} field
 * @property {string} expectation
 * @property {string} actual
 * @typedef {Object} SecretProxyEvaluation
 * @property {PolicyDecisionRecord} decision
 * @property {SecretInjectionPlan | null} plan
 * @property {PolicyDenialMetadata | null} denial
 * @typedef {Object} PhantomSecretProxyOptions
 * @property {string} pluginId
 * @property {number} instanceEpoch
 * @property {SecretHeaderRule[]} proxyHeaders
 * @typedef {Object} PhantomSecretProxy
 * @property {(host: unknown, headers: unknown) => SecretProxyEvaluation} evaluateEgressHeaders
 * @property {(host: unknown, headers: unknown) => SecretProxyEvaluation} assertEgressHeaders
 * @property {(value: unknown) => SecretProxyEvaluation} evaluateSecretReferenceRead
 */

const OPTION_KEYS = new Set(['pluginId', 'instanceEpoch', 'proxyHeaders']);
const RULE_KEYS = new Set(['host', 'header', 'secretRef']);
const IDENTIFIER_PATTERN = /^[a-z][a-z0-9-]{0,62}$/;
const MAX_HEADER_VALUE_LENGTH = 4096;

/**
 * Read one host-side plain-JSON payload, re-raising structural failures at
 * stage `policy`. The caller's value is never mutated or frozen.
 *
 * @param {unknown} value
 * @param {string} field
 * @returns {Record<string, unknown>}
 */
function readHostPayload(value, field) {
  if (!isPlainObject(value)) {
    throw policyFail(field, 'must be a plain object', value);
  }
  try {
    return readSdkPayloadObject(value, field);
  } catch (error) {
    if (error instanceof SchemaError) {
      throw policyFail(field, 'must contain only plain JSON data', value);
    }
    throw error;
  }
}

/**
 * @param {Record<string, unknown>} record
 * @param {Set<string>} allowedKeys
 * @param {string} field
 */
function checkClosedKeys(record, allowedKeys, field) {
  for (const key of Object.keys(record)) {
    if (!allowedKeys.has(key)) {
      throw policyFail(`${field}.${key}`, 'is not a permitted field', key);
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
    if (!Object.prototype.hasOwnProperty.call(record, key)) {
      throw policyFail(`${field}.${key}`, 'is required', undefined);
    }
  }
}

/**
 * @param {unknown} value
 * @param {string} field
 * @returns {string}
 */
function readPluginId(value, field) {
  if (typeof value !== 'string' || !IDENTIFIER_PATTERN.test(value) || value.endsWith('-')) {
    throw policyFail(field, 'must be a lowercase ASCII identifier of 1-63 characters', value);
  }
  return value;
}

/**
 * @param {unknown} value
 * @param {string} field
 * @returns {number}
 */
function readPositiveSafeInteger(value, field) {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 1) {
    throw policyFail(field, 'must be a positive safe integer', value);
  }
  return value;
}

/**
 * Validate one host-side DNS host. The SDK validator is stage-aware at `sdk`,
 * so its failure is re-raised at policy stage for trusted manifest input.
 *
 * @param {unknown} value
 * @param {string} field
 * @returns {string}
 */
function readSecretHost(value, field) {
  try {
    return validateSdkDnsHost(value, field);
  } catch (error) {
    if (error instanceof SchemaError) {
      throw policyFail(field, 'must be a fully qualified lowercase DNS host name', value);
    }
    throw error;
  }
}

/**
 * @param {unknown} value
 * @param {string} field
 * @param {RegExp} pattern
 * @param {string} expectation
 * @returns {string}
 */
function readPattern(value, field, pattern, expectation) {
  if (typeof value !== 'string' || !pattern.test(value)) {
    throw policyFail(field, expectation, value);
  }
  return value;
}

/**
 * @param {unknown} value
 * @returns {SecretHeaderRule[]}
 */
function readRules(value) {
  const field = 'phantom secret proxy options.proxyHeaders';
  if (!Array.isArray(value)) {
    throw policyFail(field, 'must be an array of proxy header entries', value);
  }
  /** @type {SecretHeaderRule[]} */
  const rules = [];
  const seen = new Set();
  for (let index = 0; index < value.length; index += 1) {
    const entryField = `${field}[${index}]`;
    const record = readHostPayload(value[index], entryField);
    checkClosedKeys(record, RULE_KEYS, entryField);
    checkRequiredKeys(record, RULE_KEYS, entryField);
    const host = readSecretHost(record.host, `${entryField}.host`);
    const header = readPattern(
      record.header,
      `${entryField}.header`,
      SECRET_HEADER_NAME_PATTERN,
      'must be a header name of 1-64 header-name characters',
    );
    const secretRef = readPattern(
      record.secretRef,
      `${entryField}.secretRef`,
      SECRET_REF_PATTERN,
      'must be an uppercase symbolic secret reference',
    );
    // HTTP header names are case-insensitive: two manifest entries that differ
    // only by case would target the same protected header.
    const pair = `${host}|${header.toLowerCase()}`;
    if (seen.has(pair)) {
      throw policyFail(
        entryField,
        'must not repeat a host and header pair, including header-name case variants',
        `${host} ${header}`,
      );
    }
    seen.add(pair);
    rules.push(
      /** @type {SecretHeaderRule} */ (
        Object.freeze({ host, header, secretRef, placeholder: secretPlaceholder(secretRef) })
      ),
    );
  }
  return rules;
}

/**
 * @param {unknown} value
 * @returns {PhantomSecretProxyOptions}
 */
function readOptions(value) {
  const field = 'phantom secret proxy options';
  const record = readHostPayload(value, field);
  checkClosedKeys(record, OPTION_KEYS, field);
  checkRequiredKeys(record, OPTION_KEYS, field);
  return {
    pluginId: readPluginId(record.pluginId, `${field}.pluginId`),
    instanceEpoch: readPositiveSafeInteger(record.instanceEpoch, `${field}.instanceEpoch`),
    proxyHeaders: readRules(record.proxyHeaders),
  };
}

/**
 * Read guest-supplied headers as plain JSON data. Header names follow the shared
 * HTTP header-name grammar; values are bounded single-line UTF-8 strings. A
 * malformed guest payload remains a stage-`sdk` validation failure.
 *
 * @param {unknown} value
 * @returns {Record<string, string>}
 */
function readGuestHeaders(value) {
  if (!isPlainObject(value)) {
    throw sdkFail('request headers', 'must be a plain object', value);
  }
  const record = readSdkPayloadObject(value, 'request headers');
  /** @type {Record<string, string>} */
  const headers = {};
  for (const name of Object.keys(record)) {
    if (!SECRET_HEADER_NAME_PATTERN.test(name)) {
      throw sdkFail(
        `request headers.${name}`,
        'must be a header name of 1-64 header-name characters',
        name,
      );
    }
    const headerValue = record[name];
    if (
      typeof headerValue !== 'string' ||
      headerValue.length < 1 ||
      utf8ByteLength(headerValue) > MAX_HEADER_VALUE_LENGTH ||
      /[\r\n]/.test(headerValue)
    ) {
      throw sdkFail(
        `request headers.${name}`,
        `must be a single-line string of 1-${MAX_HEADER_VALUE_LENGTH} UTF-8 bytes`,
        headerValue,
      );
    }
    Object.defineProperty(headers, name, {
      value: headerValue,
      enumerable: true,
      writable: true,
      configurable: true,
    });
  }
  return headers;
}

/**
 * @param {string} scopeTarget
 * @param {string} expectation
 * @param {string} actual
 * @returns {SecretProxyEvaluation}
 */
function denialEvaluation(scopeTarget, expectation, actual) {
  return /** @type {SecretProxyEvaluation} */ (
    Object.freeze({
      decision: createPolicyDecisionRecord('denied', `secrets.proxyHeaders ${scopeTarget}`),
      plan: null,
      denial: Object.freeze({
        code: 'E_CAP_DENIED',
        field: POLICY_STAGE,
        expectation,
        actual,
      }),
    })
  );
}

/**
 * Create one Phantom Secret Proxy bound to an exact plugin instance and the
 * approved manifest `secrets.proxyHeaders` entries.
 *
 * @param {unknown} options
 * @returns {PhantomSecretProxy}
 */
export function createPhantomSecretProxy(options) {
  const config = readOptions(options);
  const rules = config.proxyHeaders;

  /**
   * Evaluate one egress target host and the guest-supplied headers. The result
   * is either one granted policy decision with a frozen injection plan, or one
   * denied policy decision. No secret material enters any returned value.
   *
   * @param {unknown} hostValue
   * @param {unknown} headersValue
   * @returns {SecretProxyEvaluation}
   */
  function evaluateEgressHeaders(hostValue, headersValue) {
    const host = readSecretHost(hostValue, 'secret proxy egress host');
    const headers = readGuestHeaders(headersValue);
    const matchingRules = rules.filter((rule) => rule.host === host);
    const protectedHeaders = new Set(matchingRules.map((rule) => rule.header.toLowerCase()));

    // Authority, framing, and hop-by-hop headers are transport-owned: a guest
    // that supplies one is denied with a durable decision record before any
    // placeholder or protected-header check, so the denial is journalable.
    const reservedHeader = findReservedRequestHeader(headers);
    if (reservedHeader !== null) {
      return denialEvaluation(
        host,
        'authority, framing, and hop-by-hop headers are owned by the host transport',
        reservedHeader,
      );
    }
    for (const name of Object.keys(headers)) {
      if (protectedHeaders.has(name.toLowerCase())) {
        return denialEvaluation(
          host,
          'host-owned injected header must not be supplied or overridden by the guest',
          name,
        );
      }
      if (headers[name].startsWith(SECRET_PLACEHOLDER_PREFIX)) {
        return denialEvaluation(
          host,
          'guest payload must not contain a secret placeholder reference',
          name,
        );
      }
    }

    /** @type {SecretHeaderPlanEntry[]} */
    const secretHeaders = matchingRules.map((rule) =>
      Object.freeze({
        header: rule.header,
        secretRef: rule.secretRef,
        placeholder: rule.placeholder,
      }),
    );
    /** @type {Record<string, string>} */
    const guestVisibleHeaders = { ...headers };
    for (const entry of secretHeaders) {
      guestVisibleHeaders[entry.header] = entry.placeholder;
    }
    return /** @type {SecretProxyEvaluation} */ (
      Object.freeze({
        decision: createPolicyDecisionRecord('granted', `secrets.proxyHeaders ${host}`),
        plan: /** @type {SecretInjectionPlan} */ (
          deepFreeze({
            pluginId: config.pluginId,
            instanceEpoch: config.instanceEpoch,
            host,
            guestHeaders: headers,
            secretHeaders,
            guestVisibleHeaders,
          })
        ),
        denial: null,
      })
    );
  }

  /**
   * Fail-closed wrapper over `evaluateEgressHeaders`: throws the durable
   * `E_CAP_DENIED` denial at stage `policy` when the proxy denies.
   *
   * @param {unknown} host
   * @param {unknown} headers
   * @returns {SecretProxyEvaluation}
   */
  function assertEgressHeaders(host, headers) {
    const evaluated = evaluateEgressHeaders(host, headers);
    if (evaluated.denial !== null) {
      throw wireDenial(
        evaluated.denial.code,
        evaluated.denial.field,
        evaluated.denial.expectation,
        evaluated.denial.actual,
        POLICY_STAGE,
      );
    }
    return evaluated;
  }

  /**
   * Evaluate a guest-facing attempt to read a secret reference. No resolution
   * path exists: a valid placeholder or bare symbolic reference always denies
   * durably. A malformed guest field is a stage-`sdk` validation failure.
   *
   * @param {unknown} value
   * @returns {SecretProxyEvaluation}
   */
  function evaluateSecretReferenceRead(value) {
    if (typeof value !== 'string' || value.length === 0) {
      throw sdkFail('secret reference', 'must be a non-empty placeholder or reference', value);
    }
    const placeholderRef = parseSecretPlaceholder(value);
    const bareRef = SECRET_REF_PATTERN.test(value) ? value : null;
    const secretRef = placeholderRef ?? bareRef;
    if (secretRef === null) {
      throw sdkFail(
        'secret reference',
        'must be a $SECRET:<secretRef> placeholder or symbolic secret reference',
        value,
      );
    }
    const scopeValue = placeholderRef === null ? secretPlaceholder(secretRef) : value;
    return denialEvaluation(
      scopeValue,
      'secret material is never readable outside the host egress call',
      scopeValue,
    );
  }

  return Object.freeze({ evaluateEgressHeaders, assertEgressHeaders, evaluateSecretReferenceRead });
}

/**
 * Detect an injected secret reflected verbatim in a response: in a response
 * header name or value (case-insensitively), or in the literal response-body
 * bytes (UTF-8 or latin1, byte-wise; Node's latin1 wire representation of header
 * values is checked alongside UTF-8 so a non-ASCII value reflected into a body
 * is caught either way). An empty `secrets` list always returns false. Pure
 * comparison only: no resolver, IO, or allocation of host state is involved.
 *
 * @param {Record<string, string>} headers response headers with string values
 * @param {Uint8Array} body raw response-body bytes
 * @param {string[]} secrets injected secret values resolved for this send
 * @returns {boolean} true when a secret is reflected
 */
export function containsReflectedSecret(headers, body, secrets) {
  if (secrets.length === 0) {
    return false;
  }
  const utf8Secrets = secrets.map((secret) => Buffer.from(secret, 'utf8'));
  const latin1Secrets = secrets.map((secret) => Buffer.from(secret, 'latin1'));
  const loweredSecrets = secrets.map((secret) => secret.toLowerCase());
  const bodyBuffer = Buffer.from(body.buffer, body.byteOffset, body.byteLength);
  // Node lowercases incoming header names, so compare names and values
  // case-insensitively: a mixed-case reflection of a secret in a header name or
  // value must not pass.
  for (const [name, value] of Object.entries(headers)) {
    const loweredName = name.toLowerCase();
    const loweredValue = value.toLowerCase();
    for (let index = 0; index < secrets.length; index += 1) {
      if (
        loweredName.includes(loweredSecrets[index]) ||
        loweredValue.includes(loweredSecrets[index])
      ) {
        return true;
      }
    }
  }
  for (let index = 0; index < secrets.length; index += 1) {
    if (bodyBuffer.includes(utf8Secrets[index]) || bodyBuffer.includes(latin1Secrets[index])) {
      return true;
    }
  }
  return false;
}
