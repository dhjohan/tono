/**
 * Shared text-safety predicates for diagnostic, console, and UI text.
 *
 * These predicates are deliberately dependency free so both the RPC diagnostic
 * sanitizer and the SDK layers can enforce the same boundaries: no absolute
 * host paths in free-form text, and no C0/C1/DEL control, bidi, or
 * default-ignorable characters in guest-visible strings. Failing closed is the
 * contract: when in doubt, the text is rejected; nothing is normalized away.
 *
 * This module performs no IO and holds no state.
 */

const LEADING_PUNCTUATION = new Set(['"', "'", '(', '[', '{', '`', ',', ';', ':', '=', '<']);

// Explicit defense-in-depth set on top of the Unicode property check below:
// it additionally rejects U+2028/U+2029 (line/paragraph separators, which are
// not default-ignorable) and pins the historical boundary against runtime
// table drift.
const BIDI_OR_INVISIBLE_CODE_POINTS = new Set([
  0x00ad, 0x034f, 0x180e, 0x200b, 0x200c, 0x200d, 0x200e, 0x200f, 0x2028, 0x2029, 0x2060, 0x2061,
  0x2062, 0x2063, 0x2064, 0x206a, 0x206b, 0x206c, 0x206d, 0x206e, 0x206f, 0xfeff,
]);

// Unicode's Default_Ignorable_Code_Point property: the complete default-ignorable
// direction/format control set, including U+061C ARABIC LETTER MARK and the
// invisible format, tag, and musical controls used for text spoofing. Ordinary
// whitespace is not default-ignorable and stays admissible.
const DEFAULT_IGNORABLE_TEXT = /\p{Default_Ignorable_Code_Point}/u;

/**
 * @param {number} codePoint
 * @returns {boolean}
 */
function isBidiControl(codePoint) {
  return (
    (codePoint >= 0x202a && codePoint <= 0x202e) || (codePoint >= 0x2066 && codePoint <= 0x2069)
  );
}

/**
 * True when the text contains a C0/C1 control, DEL, an explicit bidi control,
 * a line/paragraph separator, or a Unicode default-ignorable code point. The
 * caller decides how to report rejection; this predicate never mutates.
 *
 * @param {string} text
 * @returns {boolean}
 */
export function hasUnsafeTextChars(text) {
  if (DEFAULT_IGNORABLE_TEXT.test(text)) {
    return true;
  }
  for (const character of text) {
    const codePoint = character.codePointAt(0);
    if (
      codePoint === undefined ||
      codePoint <= 0x1f ||
      (codePoint >= 0x7f && codePoint <= 0x9f) ||
      isBidiControl(codePoint) ||
      BIDI_OR_INVISIBLE_CODE_POINTS.has(codePoint)
    ) {
      return true;
    }
  }
  return false;
}

/**
 * @param {string} token
 * @returns {string}
 */
function stripLeadingPunctuation(token) {
  let index = 0;
  while (index < token.length && LEADING_PUNCTUATION.has(token[index])) {
    index += 1;
  }
  return token.slice(index);
}

/**
 * @param {string} token
 * @returns {boolean}
 */
function isPosixAbsolutePath(token) {
  const candidate = stripLeadingPunctuation(token);
  return candidate.length > 1 && candidate.startsWith('/');
}

/**
 * @param {string} token
 * @returns {boolean}
 */
function isUncPath(token) {
  const candidate = stripLeadingPunctuation(token);
  return candidate.startsWith('\\\\') && candidate.length > 2;
}

/**
 * @param {string} token
 * @returns {boolean}
 */
function isWindowsAbsolutePath(token) {
  const candidate = stripLeadingPunctuation(token);
  if (candidate.length < 4) {
    return false;
  }
  const driveLetter = candidate[0];
  const isDriveLetter =
    (driveLetter >= 'A' && driveLetter <= 'Z') || (driveLetter >= 'a' && driveLetter <= 'z');
  if (!isDriveLetter || candidate[1] !== ':') {
    return false;
  }
  const separator = candidate[2];
  return separator === '\\' || separator === '/';
}

/**
 * Inspect one whitespace-delimited token (and the sub-expressions an assignment
 * or scheme prefix can hide) for an absolute host path.
 *
 * @param {string} rawToken
 * @returns {boolean}
 */
function tokenHasAbsolutePath(rawToken) {
  /** @type {string[]} */
  const candidates = [rawToken];
  for (let index = 0; index < rawToken.length; index += 1) {
    const delimiter = rawToken[index];
    if (delimiter !== '=' && delimiter !== ':') {
      continue;
    }
    if (
      delimiter === ':' &&
      /^[A-Za-z][A-Za-z0-9+.-]*$/.test(rawToken.slice(0, index)) &&
      rawToken.startsWith('://', index)
    ) {
      // An absolute file URL names a host path; diagnostics never legitimately
      // carry one. Other schemes carry no host path and are ignored.
      if (rawToken.slice(0, index).toLowerCase() === 'file') {
        return true;
      }
      continue;
    }
    candidates.push(rawToken.slice(index + 1));
  }
  for (const candidate of candidates) {
    const token = stripLeadingPunctuation(candidate);
    if (isPosixAbsolutePath(token) || isWindowsAbsolutePath(token) || isUncPath(token)) {
      return true;
    }
  }
  return false;
}

/**
 * True when the value contains an absolute host path: a POSIX path, a Windows
 * drive path, a UNC share, or a `file:` absolute-file URL (percent-encoded
 * separators included). Tokens are split on whitespace; a `key=value` or
 * `scheme://...` prefix cannot hide an absolute path from inspection.
 *
 * @param {string} value
 * @returns {boolean}
 */
export function containsAbsolutePath(value) {
  for (const rawToken of value.split(/\s+/)) {
    if (tokenHasAbsolutePath(rawToken)) {
      return true;
    }
    // Percent-encoded path separators can smuggle a path past the checks
    // above (for example `path=%2Fetc%2Fpasswd`); decode and re-inspect. A
    // malformed encoding fails closed.
    if (/%(?:2f|5c)/i.test(rawToken)) {
      let decoded;
      try {
        decoded = decodeURIComponent(rawToken);
      } catch {
        return true;
      }
      if (decoded !== rawToken && tokenHasAbsolutePath(decoded)) {
        return true;
      }
    }
  }
  return false;
}
