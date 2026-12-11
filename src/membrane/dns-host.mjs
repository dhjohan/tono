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
 * @param {string} host
 * @returns {boolean}
 */
export function matchesDnsHostPattern(host) {
  return DNS_HOST_PATTERN.test(host);
}
