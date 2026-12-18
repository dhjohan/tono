/**
 * Shared reserved HTTP request-header grammar for the host egress mediator,
 * its pinned transport, and the host policy Phantom Secret Proxy.
 *
 * This module is a dependency leaf: it imports nothing, performs no IO, and
 * knows no validation stage. Authority, framing, and hop-by-hop request
 * headers are owned by the host transport; a guest that supplies one for an
 * egress request is denied rather than silently overridden. HTTP header names
 * are case-insensitive, so membership is compared on the lower-cased name.
 */

/**
 * Authority, framing, and hop-by-hop request headers owned by the host
 * transport (`docs/host-policy-spec.md` §9). All names are lower case; compare
 * with `findReservedRequestHeader`, which normalizes the candidate name.
 */
export const RESERVED_REQUEST_HEADERS = Object.freeze([
  'connection',
  'content-length',
  'expect',
  'host',
  'keep-alive',
  'proxy-connection',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
]);

const RESERVED_REQUEST_HEADER_SET = new Set(RESERVED_REQUEST_HEADERS);

/**
 * @param {string} name
 * @returns {boolean}
 */
export function isReservedRequestHeader(name) {
  return RESERVED_REQUEST_HEADER_SET.has(name.toLowerCase());
}

/**
 * Return the first reserved header name present in `headers`, or `null`. The
 * original (un-normalized) name is returned so a denial can report exactly
 * what the guest supplied.
 *
 * @param {Record<string, unknown>} headers
 * @returns {string | null}
 */
export function findReservedRequestHeader(headers) {
  for (const name of Object.keys(headers)) {
    if (RESERVED_REQUEST_HEADER_SET.has(name.toLowerCase())) {
      return name;
    }
  }
  return null;
}
