/**
 * Guest SDK DNS and egress validation (`docs/guest-sdk-core.md` §2, §4).
 *
 * Stage-aware wrapper around the shared pure DNS predicates in
 * `src/membrane/dns-host.mjs`. Every failure is an `sdkFail` at stage `sdk`, and a
 * valid target is returned unchanged: no host is lowercased, trimmed, or otherwise
 * normalized.
 */

import {
  isAllDecimalDigitLabels,
  isIpHost,
  isNumericIpv4Host,
  matchesDnsHostPattern,
} from '../dns-host.mjs';
import { sdkFail } from '../schema-error.mjs';

const MAX_PORT = 65535;
// Canonical decimal port spellings only: no leading zero and no zero value.
const PORT_PATTERN = /^[1-9][0-9]{0,4}$/;

/**
 * Validate one fully qualified lowercase DNS host. IPv4 and IPv6 literals,
 * malformed numeric hosts, empty labels, and trailing dots are rejected.
 *
 * @param {unknown} value
 * @param {string} field
 * @returns {string}
 */
export function validateSdkDnsHost(value, field) {
  if (typeof value !== 'string' || !matchesDnsHostPattern(value)) {
    throw sdkFail(field, 'must be a lowercase DNS host name', value);
  }
  if (isIpHost(value)) {
    throw sdkFail(field, 'must be a DNS host name, not an IP literal', value);
  }
  if (isNumericIpv4Host(value)) {
    throw sdkFail(
      field,
      'must be a DNS host name, not a numeric IPv4 literal in any URL spelling',
      value,
    );
  }
  if (isAllDecimalDigitLabels(value)) {
    throw sdkFail(
      field,
      'must be a DNS host name, not a numeric IP literal in malformed form',
      value,
    );
  }
  if (!value.includes('.')) {
    throw sdkFail(field, 'must be a fully qualified host name containing a dot', value);
  }
  return value;
}

/**
 * Validate one `host:port` egress target with the same manifest grammar. The
 * source text is returned unchanged; noncanonical ports are rejected, never
 * repaired.
 *
 * @param {unknown} value
 * @param {string} field
 * @returns {string}
 */
export function validateSdkEgressTarget(value, field) {
  if (typeof value !== 'string') {
    throw sdkFail(field, 'must be a host:port string', value);
  }
  const separator = value.lastIndexOf(':');
  if (separator <= 0 || separator === value.length - 1) {
    throw sdkFail(field, 'must be in host:port form', value);
  }

  validateSdkDnsHost(value.slice(0, separator), `${field} host`);

  const portText = value.slice(separator + 1);
  if (!PORT_PATTERN.test(portText)) {
    throw sdkFail(field, `port must be an integer in [1, ${MAX_PORT}]`, value);
  }
  const port = Number(portText);
  if (port < 1 || port > MAX_PORT) {
    throw sdkFail(field, `port must be an integer in [1, ${MAX_PORT}]`, value);
  }
  return value;
}
