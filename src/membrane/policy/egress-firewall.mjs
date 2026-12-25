/**
 * Host-side Egress Firewall (`docs/host-policy-spec.md` §9, `INV-POL-008`).
 *
 * The pure layer has two evaluation phases. Target authorization compares one
 * already validated `host:port` target string against the approved `net.egress`
 * entries exactly, with no URL parsing, normalization, wildcard, suffix, or
 * subdomain widening. IP-literal targets deny before any resolver call. Only a
 * granted target produces a frozen resolution permit.
 *
 * The host adapter may then resolve that target. Resolved-address authorization
 * consumes the resulting plain strings and requires every candidate to be a
 * valid address outside the explicit IP deny table. An empty result or any
 * unsafe candidate denies the whole connection; a previous grant is never
 * reused across resolutions. No DNS, sockets, network IO, timers, or request
 * emission exists in this module.
 */

import { isIpHost } from '../dns-host.mjs';
import { classifyIpAddress } from '../ip-address.mjs';
import { deepFreeze } from '../manifest/canonical-json.mjs';
import { policyFail, SchemaError } from '../schema-error.mjs';
import { wireDenial } from '../sdk/errors.mjs';
import { cloneSdkJsonValue, isPlainObject, readSdkPayloadObject } from '../sdk/json-payload.mjs';
import { validateSdkEgressTarget } from '../sdk/sdk-dns-host.mjs';
import { createPolicyDecisionRecord, POLICY_STAGE } from './decision.mjs';

/**
 * @typedef {import('./decision.mjs').PolicyDecisionRecord} PolicyDecisionRecord
 * @typedef {Object} EgressFirewallOptions
 * @property {string} pluginId
 * @property {number} instanceEpoch
 * @property {string[]} egress
 * @property {boolean} [allowPrivateIps]
 * @typedef {Object} EgressResolutionPermit
 * @property {'egress-resolution-permit'} kind
 * @property {string} pluginId
 * @property {number} instanceEpoch
 * @property {string} target
 * @property {string} host
 * @property {string} targetDecisionId
 * @typedef {Object} PolicyDenialMetadata
 * @property {'E_CAP_DENIED'} code
 * @property {string} field
 * @property {string} expectation
 * @property {string} actual
 * @typedef {Object} EgressEvaluation
 * @property {PolicyDecisionRecord} decision
 * @property {EgressResolutionPermit | null} permit
 * @property {PolicyDenialMetadata | null} denial
 * @typedef {Object} EgressFirewall
 * @property {(target: unknown) => EgressEvaluation} authorizeTarget
 * @property {(target: unknown) => EgressEvaluation} assertTargetAllowed
 * @property {(permit: unknown, resolvedAddresses: unknown) => EgressEvaluation} authorizeResolved
 * @property {(permit: unknown, resolvedAddresses: unknown) => EgressEvaluation} assertResolvedAllowed
 */

const OPTION_KEYS = new Set(['pluginId', 'instanceEpoch', 'egress', 'allowPrivateIps']);
const PERMIT_KEYS = new Set([
  'kind',
  'pluginId',
  'instanceEpoch',
  'target',
  'host',
  'targetDecisionId',
]);
const PERMIT_KIND = 'egress-resolution-permit';
const IDENTIFIER_PATTERN = /^[a-z][a-z0-9-]{0,62}$/;
const DECISION_ID_PATTERN = /^dec-[0-9a-f]{16}$/;
const MAX_TARGET_LENGTH = 512;
const MAX_ADDRESS_LENGTH = 128;

/**
 * Read one host-side plain-JSON object, re-raising structural failures at stage
 * `policy`. The caller's value is never mutated or frozen.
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
 * Read any host-side JSON value as an owned clone, re-raising structural
 * failures at stage `policy`.
 *
 * @param {unknown} value
 * @param {string} field
 * @returns {unknown}
 */
function readHostJson(value, field) {
  try {
    return cloneSdkJsonValue(value, field);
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
 * @param {unknown} value
 * @param {string} field
 * @returns {string[]}
 */
function readEgressEntries(value, field) {
  const cloned = readHostJson(value, field);
  if (!Array.isArray(cloned)) {
    throw policyFail(field, 'must be an array of approved host:port entries', value);
  }
  /** @type {string[]} */
  const entries = [];
  const seen = new Set();
  for (const entry of cloned) {
    try {
      validateSdkEgressTarget(entry, field);
    } catch (error) {
      if (error instanceof SchemaError) {
        throw policyFail(field, 'must contain only approved host:port entries', entry);
      }
      throw error;
    }
    if (seen.has(entry)) {
      throw policyFail(field, 'must not repeat an approved host:port entry', entry);
    }
    seen.add(entry);
    entries.push(entry);
  }
  return entries;
}

/**
 * @param {unknown} value
 * @returns {EgressFirewallOptions}
 */
function readOptions(value) {
  const field = 'egress firewall options';
  const record = readHostPayload(value, field);
  checkClosedKeys(record, OPTION_KEYS, field);
  checkRequiredKeys(record, new Set(['pluginId', 'instanceEpoch', 'egress']), field);
  const options = /** @type {EgressFirewallOptions} */ ({
    pluginId: readPluginId(record.pluginId, `${field}.pluginId`),
    instanceEpoch: readPositiveSafeInteger(record.instanceEpoch, `${field}.instanceEpoch`),
    egress: readEgressEntries(record.egress, `${field}.egress`),
  });
  if (Object.prototype.hasOwnProperty.call(record, 'allowPrivateIps')) {
    if (record.allowPrivateIps !== false) {
      throw policyFail(
        `${field}.allowPrivateIps`,
        'must be exactly false in membrane.v1',
        record.allowPrivateIps,
      );
    }
    options.allowPrivateIps = false;
  }
  return options;
}

/**
 * Parse only enough of a requested target to recognize IP-literal backstops.
 * Canonical DNS targets are then validated by the shared SDK grammar. This
 * function never normalizes the target or inserts a port.
 *
 * @param {unknown} value
 * @returns {{ kind: 'ip' | 'dns', target: string, host: string | null }}
 */
function readTarget(value) {
  const field = 'egress target';
  if (
    typeof value !== 'string' ||
    value.length < 1 ||
    value.length > MAX_TARGET_LENGTH ||
    /[\r\n]/.test(value)
  ) {
    throw policyFail(
      field,
      `must be a single-line host:port string of 1-${MAX_TARGET_LENGTH} characters`,
      value,
    );
  }

  // A whole IPv6 literal, including one with no port, is denied without IO.
  if (isIpHost(value)) {
    return { kind: 'ip', target: value, host: value };
  }

  // Bracketed IPv6 is recognized before the DNS target grammar so the host-side
  // IP-literal backstop remains a denial rather than becoming an allowlist
  // mismatch or an adapter-side request.
  if (value.startsWith('[')) {
    const close = value.indexOf(']');
    if (close > 0) {
      const host = value.slice(1, close);
      if (isIpHost(host)) {
        return { kind: 'ip', target: value, host };
      }
    }
  }

  const separator = value.lastIndexOf(':');
  if (separator > 0) {
    const host = value.slice(0, separator);
    if (isIpHost(host)) {
      return { kind: 'ip', target: value, host };
    }
  }

  try {
    validateSdkEgressTarget(value, field);
  } catch (error) {
    if (error instanceof SchemaError) {
      throw policyFail(field, 'must use the canonical DNS host:port grammar', value);
    }
    throw error;
  }
  return { kind: 'dns', target: value, host: value.slice(0, value.lastIndexOf(':')) };
}

/**
 * @param {string} target
 * @param {string} expectation
 * @param {string} actual
 * @returns {EgressEvaluation}
 */
function deny(target, expectation, actual) {
  return /** @type {EgressEvaluation} */ (
    Object.freeze({
      decision: createPolicyDecisionRecord('denied', `net.egress ${target}`),
      permit: null,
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
 * @param {EgressFirewallOptions} config
 * @param {unknown} value
 * @returns {EgressResolutionPermit}
 */
function readPermit(config, value) {
  const field = 'egress resolution permit';
  const record = readHostPayload(value, field);
  checkClosedKeys(record, PERMIT_KEYS, field);
  checkRequiredKeys(record, PERMIT_KEYS, field);
  if (record.kind !== PERMIT_KIND) {
    throw policyFail(`${field}.kind`, `must be exactly ${PERMIT_KIND}`, record.kind);
  }
  const pluginId = readPluginId(record.pluginId, `${field}.pluginId`);
  const instanceEpoch = readPositiveSafeInteger(record.instanceEpoch, `${field}.instanceEpoch`);
  if (pluginId !== config.pluginId || instanceEpoch !== config.instanceEpoch) {
    throw policyFail(
      field,
      'belongs to a different plugin instance',
      `${pluginId}#${instanceEpoch}`,
    );
  }
  const targetDecisionId = record.targetDecisionId;
  if (typeof targetDecisionId !== 'string' || !DECISION_ID_PATTERN.test(targetDecisionId)) {
    throw policyFail(
      `${field}.targetDecisionId`,
      'must match the dec-0..f decision identifier shape',
      targetDecisionId,
    );
  }
  if (!config.egress.includes(/** @type {string} */ (record.target))) {
    throw policyFail(
      `${field}.target`,
      'must name a target approved by this firewall',
      record.target,
    );
  }
  const parsed = readTarget(record.target);
  if (parsed.kind !== 'dns' || parsed.host !== record.host) {
    throw policyFail(`${field}.host`, 'must match the permitted target host', record.host);
  }
  return /** @type {EgressResolutionPermit} */ (
    deepFreeze({
      kind: PERMIT_KIND,
      pluginId,
      instanceEpoch,
      target: record.target,
      host: record.host,
      targetDecisionId,
    })
  );
}

/**
 * Create one egress firewall bound to an exact plugin instance and approved
 * `net.egress` entries. `allowPrivateIps` is accepted only as `false` or absent.
 *
 * @param {unknown} options
 * @returns {EgressFirewall}
 */
export function createEgressFirewall(options) {
  const config = readOptions(options);
  /** @type {Map<string, { target: string, host: string }>} */
  const issuedPermits = new Map();

  /**
   * Authorize one target before any resolver or request operation. The result
   * contains a frozen permit only when the exact target is approved.
   *
   * @param {unknown} targetValue
   * @returns {EgressEvaluation}
   */
  function authorizeTarget(targetValue) {
    const parsed = readTarget(targetValue);
    const target = parsed.target;
    if (parsed.kind === 'ip') {
      return deny(target, 'requested host must not be an IP literal', target);
    }
    if (!config.egress.includes(target)) {
      return deny(
        target,
        'requested host:port must equal an approved net.egress entry exactly',
        target,
      );
    }
    const decision = createPolicyDecisionRecord('granted', `net.egress ${target}`);
    issuedPermits.set(decision.decisionId, {
      target,
      host: /** @type {string} */ (parsed.host),
    });
    const permit = /** @type {EgressResolutionPermit} */ (
      deepFreeze({
        kind: PERMIT_KIND,
        pluginId: config.pluginId,
        instanceEpoch: config.instanceEpoch,
        target,
        host: parsed.host,
        targetDecisionId: decision.decisionId,
      })
    );
    return Object.freeze({ decision, permit, denial: null });
  }

  /**
   * Fail-closed wrapper over `authorizeTarget`.
   *
   * @param {unknown} target
   * @returns {EgressEvaluation}
   */
  function assertTargetAllowed(target) {
    const evaluated = authorizeTarget(target);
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
   * Authorize one host-supplied resolution result. Every candidate must be a
   * well-formed, safe address. Empty results and any unsafe candidate deny the
   * entire target before connection. The permit is single-use: it is consumed
   * as soon as it matches an issued target, before the result is evaluated, so
   * a caller cannot retry a denied resolution with different addresses.
   *
   * @param {unknown} permitValue
   * @param {unknown} resolvedValue
   * @returns {EgressEvaluation}
   */
  function authorizeResolved(permitValue, resolvedValue) {
    const permit = readPermit(config, permitValue);
    const issued = issuedPermits.get(permit.targetDecisionId);
    if (issued === undefined || issued.target !== permit.target || issued.host !== permit.host) {
      throw policyFail(
        'egress resolution permit.targetDecisionId',
        'must have been issued by this firewall for the permitted target',
        permit.targetDecisionId,
      );
    }
    // Permits are single-use: consume it as soon as it matches an issued
    // target, before any resolution outcome is evaluated, so a denied
    // resolution (empty result or unsafe address) can never be retried with
    // different addresses under the same permit.
    issuedPermits.delete(permit.targetDecisionId);
    const addresses = readHostJson(resolvedValue, 'egress resolved addresses');
    if (!Array.isArray(addresses)) {
      throw policyFail(
        'egress resolved addresses',
        'must be an array of IP literals',
        resolvedValue,
      );
    }
    if (addresses.length === 0) {
      return deny(
        permit.target,
        'resolution yielded no approved public address',
        'empty resolution',
      );
    }
    for (const address of addresses) {
      if (
        typeof address !== 'string' ||
        address.length < 1 ||
        address.length > MAX_ADDRESS_LENGTH
      ) {
        throw policyFail(
          'egress resolved address',
          `must be a single-line IP literal of 1-${MAX_ADDRESS_LENGTH} characters`,
          address,
        );
      }
      const classification = classifyIpAddress(address);
      if (!classification.isIp) {
        throw policyFail('egress resolved address', 'must be a well-formed IP literal', address);
      }
      if (!classification.safe) {
        return deny(
          permit.target,
          `resolved address is denied as ${classification.reason}`,
          address,
        );
      }
    }
    return Object.freeze({
      decision: createPolicyDecisionRecord('granted', `net.egress ${permit.target}`),
      permit: null,
      denial: null,
    });
  }

  /**
   * Fail-closed wrapper over `authorizeResolved`.
   *
   * @param {unknown} permit
   * @param {unknown} resolvedAddresses
   * @returns {EgressEvaluation}
   */
  function assertResolvedAllowed(permit, resolvedAddresses) {
    const evaluated = authorizeResolved(permit, resolvedAddresses);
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

  return Object.freeze({
    authorizeTarget,
    assertTargetAllowed,
    authorizeResolved,
    assertResolvedAllowed,
  });
}
