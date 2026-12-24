/**
 * Shared, pure DNS-host classification for the membrane schema layer.
 *
 * This module is a dependency leaf: it performs one lexical job and never fails,
 * never validates a payload, and never knows a validation stage. Stage-aware
 * wrappers decide which `SchemaError` builder to use.
 */

import { isIP } from 'node:net';

/** Lowercase DNS-host grammar shared by the manifest and guest SDK validators. */
export const DNS_HOST_PATTERN =
  /^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?)*$/;

/**
 * @param {string} host
 * @returns {boolean}
 */
export function isIpHost(host) {
  return isIP(host) !== 0;
}

/**
 * @param {string} host
 * @returns {boolean}
 */
export function isAllDecimalDigitLabels(host) {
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
 * Recognize IPv4 spellings that WHATWG URL parsing interprets numerically,
 * including hexadecimal/octal labels and one-to-three-part shorthand forms.
 * This is intentionally lexical classification only; it performs no resolution.
 *
 * @param {string} host
 * @returns {boolean}
 */
export function isNumericIpv4Host(host) {
  if (typeof host !== 'string' || host.length === 0 || host.includes(':')) {
    return false;
  }
  const parts = host.split('.');
  if (parts.length > 4) {
    return false;
  }
  /** @type {number[]} */
  const values = [];
  for (const part of parts) {
    if (part.length === 0) {
      return false;
    }
    let radix = 10;
    let digits = part;
    if (/^0x$/i.test(part)) {
      values.push(0);
      continue;
    }
    if (/^0x/i.test(part)) {
      radix = 16;
      digits = part.slice(2);
      if (!/^[0-9a-fA-F]+$/.test(digits)) return false;
    } else if (part.length > 1 && part.startsWith('0')) {
      radix = 8;
      digits = part.slice(1);
      if (!/^[0-7]+$/.test(digits)) return false;
    } else if (!/^[0-9]+$/.test(digits)) {
      return false;
    }
    const value = Number.parseInt(digits, radix);
    if (!Number.isSafeInteger(value) || value < 0) {
      return false;
    }
    values.push(value);
  }
  if (values.slice(0, -1).some((value) => value > 255)) {
    return false;
  }
  const last = values[values.length - 1];
  return last !== undefined && last < 256 ** (5 - values.length);
}

/** The RFC 1035 maximum total length of a domain name, excluding the root dot. */
export const DNS_HOST_MAX_LENGTH = 253;

/**
 * @param {string} host
 * @returns {boolean}
 */
export function matchesDnsHostPattern(host) {
  return host.length <= DNS_HOST_MAX_LENGTH && DNS_HOST_PATTERN.test(host);
}
