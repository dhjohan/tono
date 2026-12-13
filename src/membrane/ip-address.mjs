/**
 * Pure IP-address classification for the host egress policy.
 *
 * The deny table is an explicit, conservative Phase D v1 compatibility choice:
 * only well-formed addresses outside these ranges are admitted. It includes
 * private, loopback, link-local, reserved, documentation, benchmarking,
 * multicast, broadcast, special-purpose, and IPv4/IPv6 transition forms. This
 * is intentional over-denial, not a claim that every listed range is private or
 * that the table covers every allocation in the IANA registries.
 *
 * Primary references for the range families:
 * - IANA IPv4 Special-Purpose Address Registry
 *   https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry.xhtml
 * - IANA IPv6 Special-Purpose Address Registry
 *   https://www.iana.org/assignments/iana-ipv6-special-registry/iana-ipv6-special-registry.xhtml
 * - RFC 6890
 *
 * No sockets, DNS, network IO, timers, or process state are used. `isIpHost`
 * supplies only lexical IP detection; this module performs its own numeric
 * range parsing and rejects zone-bearing or noncanonical forms.
 */

import { isIpHost } from './dns-host.mjs';

/**
 * @typedef {Object} IpAddressRange
 * @property {4 | 6} family
 * @property {string} network
 * @property {number} prefix
 * @property {string} reason
 * @property {string} first the first address in the range, in expanded form
 * @property {string} last the last address in the range, in expanded form
 * @typedef {Object} IpAddressClassification
 * @property {boolean} isIp whether the input is a well-formed IP literal
 * @property {boolean} safe whether the address is outside the reviewed deny table
 * @property {4 | 6 | null} family
 * @property {string | null} reason the deny reason class, or null when safe
 */

/**
 * @param {unknown} value
 * @returns {number | null}
 */
function parseIpv4(value) {
  if (typeof value !== 'string' || value.includes(':') || !isIpHost(value)) {
    return null;
  }
  const parts = value.split('.');
  if (parts.length !== 4) {
    return null;
  }
  let parsed = 0;
  for (const part of parts) {
    if (!/^[0-9]{1,3}$/.test(part) || (part.length > 1 && part.startsWith('0'))) {
      return null;
    }
    const octet = Number(part);
    if (!Number.isInteger(octet) || octet < 0 || octet > 255) {
      return null;
    }
    parsed = parsed * 256 + octet;
  }
  return parsed;
}

/**
 * @param {unknown} value
 * @returns {bigint | null}
 */
function parseIpv6(value) {
  if (
    typeof value !== 'string' ||
    value.includes('%') ||
    !value.includes(':') ||
    !isIpHost(value)
  ) {
    return null;
  }
  let text = value;
  if (text.includes('.')) {
    const lastColon = text.lastIndexOf(':');
    const suffix = text.slice(lastColon + 1);
    const ipv4 = parseIpv4(suffix);
    if (ipv4 === null) {
      return null;
    }
    const high = (ipv4 >>> 16).toString(16);
    const low = (ipv4 & 0xffff).toString(16);
    text = `${text.slice(0, lastColon + 1)}${high}:${low}`;
  }

  const halves = text.split('::');
  if (halves.length > 2) {
    return null;
  }
  const left = halves[0] === '' ? [] : halves[0].split(':');
  const right = halves.length === 1 || halves[1] === '' ? [] : halves[1].split(':');
  if (halves.length === 1 && left.length + right.length !== 8) {
    return null;
  }
  if (halves.length === 2 && left.length + right.length >= 8) {
    return null;
  }
  const missing = 8 - left.length - right.length;
  const groups = [...left, ...Array.from({ length: missing }, () => '0'), ...right];
  if (groups.length !== 8) {
    return null;
  }

  let parsed = 0n;
  for (const group of groups) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(group)) {
      return null;
    }
    parsed = (parsed << 16n) | BigInt(Number.parseInt(group, 16));
  }
  return parsed;
}

/**
 * @param {bigint} value
 * @returns {string}
 */
function formatIpv4(value) {
  const octets = [];
  for (let shift = 24n; shift >= 0n; shift -= 8n) {
    octets.push(Number((value >> shift) & 0xffn));
  }
  return octets.join('.');
}

/**
 * @param {bigint} value
 * @returns {string}
 */
function formatIpv6(value) {
  const groups = [];
  for (let index = 0; index < 8; index += 1) {
    const shift = BigInt(16 * (7 - index));
    groups.push(((value >> shift) & 0xffffn).toString(16));
  }
  return groups.join(':');
}

/**
 * @param {4 | 6} family
 * @param {string} network
 * @param {number} prefix
 * @param {string} reason
 * @returns {{ family: 4 | 6, base: bigint, prefix: number, reason: string }}
 */
function rangeDefinition(family, network, prefix, reason) {
  const base = family === 4 ? BigInt(parseIpv4(network) ?? -1) : parseIpv6(network);
  if (base === null || base < 0n) {
    throw new TypeError(`invalid IP range network: ${network}`);
  }
  return { family, base, prefix, reason };
}

/**
 * @param {4 | 6} family
 * @param {bigint} address
 * @param {bigint} base
 * @param {number} prefix
 * @returns {boolean}
 */
function inRange(family, address, base, prefix) {
  const bits = family === 4 ? 32 : 128;
  if (prefix === 0) {
    return true;
  }
  const shift = BigInt(bits - prefix);
  return address >> shift === base >> shift;
}

/**
 * @param {{ family: 4 | 6, base: bigint, prefix: number, reason: string }} range
 * @returns {IpAddressRange}
 */
function publicRange(range) {
  const bits = range.family === 4 ? 32 : 128;
  const size = 1n << BigInt(bits - range.prefix);
  const network = range.family === 4 ? formatIpv4(range.base) : formatIpv6(range.base);
  const last = range.base + size - 1n;
  return Object.freeze({
    family: range.family,
    network,
    prefix: range.prefix,
    reason: range.reason,
    first: network,
    last: range.family === 4 ? formatIpv4(last) : formatIpv6(last),
  });
}

const RANGE_DEFINITIONS = [
  // IPv4 special-purpose, private, reserved, and non-unicast ranges.
  rangeDefinition(4, '0.0.0.0', 8, 'unspecified'),
  rangeDefinition(4, '10.0.0.0', 8, 'private'),
  rangeDefinition(4, '100.64.0.0', 10, 'shared'),
  rangeDefinition(4, '127.0.0.0', 8, 'loopback'),
  rangeDefinition(4, '169.254.0.0', 16, 'link-local'),
  rangeDefinition(4, '172.16.0.0', 12, 'private'),
  rangeDefinition(4, '192.0.0.0', 24, 'special-purpose'),
  rangeDefinition(4, '192.0.2.0', 24, 'documentation'),
  rangeDefinition(4, '192.31.196.0', 24, 'special-purpose'),
  rangeDefinition(4, '192.52.193.0', 24, 'special-purpose'),
  rangeDefinition(4, '192.88.99.0', 24, 'transitional'),
  rangeDefinition(4, '192.168.0.0', 16, 'private'),
  rangeDefinition(4, '192.175.48.0', 24, 'special-purpose'),
  rangeDefinition(4, '198.18.0.0', 15, 'benchmarking'),
  rangeDefinition(4, '198.51.100.0', 24, 'documentation'),
  rangeDefinition(4, '203.0.113.0', 24, 'documentation'),
  rangeDefinition(4, '224.0.0.0', 4, 'multicast'),
  rangeDefinition(4, '240.0.0.0', 4, 'reserved'),

  // IPv6 special-purpose, transition, reserved, and non-unicast ranges.
  rangeDefinition(6, '::', 128, 'unspecified'),
  rangeDefinition(6, '::1', 128, 'loopback'),
  rangeDefinition(6, '::', 96, 'transitional'),
  rangeDefinition(6, '::ffff:0:0', 96, 'transitional'),
  rangeDefinition(6, '64:ff9b::', 96, 'transitional'),
  rangeDefinition(6, '64:ff9b:1::', 48, 'transitional'),
  rangeDefinition(6, '100::', 64, 'reserved'),
  rangeDefinition(6, '2001::', 32, 'transitional'),
  rangeDefinition(6, '2001::', 23, 'special-purpose'),
  rangeDefinition(6, '2001:2::', 48, 'benchmarking'),
  rangeDefinition(6, '2001:10::', 28, 'special-purpose'),
  rangeDefinition(6, '2001:20::', 28, 'special-purpose'),
  rangeDefinition(6, '2001:db8::', 32, 'documentation'),
  rangeDefinition(6, '2002::', 16, 'transitional'),
  rangeDefinition(6, '3fff::', 20, 'documentation'),
  rangeDefinition(6, 'fc00::', 7, 'private'),
  rangeDefinition(6, 'fe80::', 10, 'link-local'),
  rangeDefinition(6, 'fec0::', 10, 'reserved'),
  rangeDefinition(6, 'ff00::', 8, 'multicast'),
];

/** The explicit reviewed deny table, including first/last boundary vectors. */
export const IP_ADDRESS_DENY_RANGES = Object.freeze(RANGE_DEFINITIONS.map(publicRange));

/**
 * @param {unknown} value
 * @returns {{ family: 4 | 6, address: bigint } | null}
 */
function parseAddress(value) {
  if (typeof value !== 'string' || value.includes('%')) {
    return null;
  }
  if (!isIpHost(value)) {
    return null;
  }
  if (value.includes(':')) {
    const ipv6 = parseIpv6(value);
    return ipv6 === null ? null : { family: 6, address: ipv6 };
  }
  const ipv4 = parseIpv4(value);
  return ipv4 === null ? null : { family: 4, address: BigInt(ipv4) };
}

/**
 * Classify one IP literal against the reviewed deny table. A malformed or
 * zone-bearing value is not an IP input for policy purposes. A valid address
 * outside every deny range is safe; no global-reachability or routability claim
 * is made beyond this explicit table.
 *
 * @param {unknown} value
 * @returns {IpAddressClassification}
 */
export function classifyIpAddress(value) {
  const parsed = parseAddress(value);
  if (parsed === null) {
    return Object.freeze({ isIp: false, safe: false, family: null, reason: 'malformed' });
  }
  for (const range of RANGE_DEFINITIONS) {
    if (
      range.family === parsed.family &&
      inRange(range.family, parsed.address, range.base, range.prefix)
    ) {
      return Object.freeze({
        isIp: true,
        safe: false,
        family: parsed.family,
        reason: range.reason,
      });
    }
  }
  return Object.freeze({ isIp: true, safe: true, family: parsed.family, reason: null });
}
