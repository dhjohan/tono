/**
 * Shared symbolic secret-reference grammar for the manifest schema, guest SDK
 * fetch headers, and the host policy Phantom Secret Proxy.
 *
 * This module is a dependency leaf: it imports nothing, performs no IO, and
 * knows no validation stage. Stage-aware callers decide which `SchemaError`
 * builder a malformed value receives. A placeholder names a symbolic reference
 * only; it never carries secret material.
 */

/** The manifest grammar for one symbolic secret reference (`docs/capability-manifest-spec.md` §5.6). */
export const SECRET_REF_PATTERN = /^[A-Z][A-Z0-9_]{0,63}$/;

/** The closed HTTP header-name grammar shared with fetch responses and proxy headers. */
export const SECRET_HEADER_NAME_PATTERN = /^[A-Za-z0-9-]{1,64}$/;

/** The guest-visible placeholder prefix (`docs/host-policy-spec.md` §8). */
export const SECRET_PLACEHOLDER_PREFIX = '$SECRET:';

/**
 * Build the placeholder for one symbolic secret reference. This is a
 * programmer-error guard, not payload validation: it never accepts a value that
 * could contain secret material, and it throws a `TypeError` for malformed
 * references so a caller cannot silently produce an off-grammar placeholder.
 *
 * @param {unknown} secretRef
 * @returns {string}
 */
export function secretPlaceholder(secretRef) {
  if (typeof secretRef !== 'string' || !SECRET_REF_PATTERN.test(secretRef)) {
    throw new TypeError('secretRef must be an uppercase symbolic secret reference');
  }
  return `${SECRET_PLACEHOLDER_PREFIX}${secretRef}`;
}

/**
 * Parse one guest-visible placeholder into its symbolic reference. A value that
 * is not exactly a placeholder with a valid reference returns `null`; this
 * function never resolves and never returns secret material.
 *
 * @param {unknown} value
 * @returns {string | null}
 */
export function parseSecretPlaceholder(value) {
  if (typeof value !== 'string' || !value.startsWith(SECRET_PLACEHOLDER_PREFIX)) {
    return null;
  }
  const secretRef = value.slice(SECRET_PLACEHOLDER_PREFIX.length);
  return SECRET_REF_PATTERN.test(secretRef) ? secretRef : null;
}

/**
 * @param {unknown} value
 * @returns {boolean}
 */
export function isSecretPlaceholder(value) {
  return parseSecretPlaceholder(value) !== null;
}
