/**
 * Guest static audit entry point (`docs/static-audit-spec.md`).
 *
 * The audit is analysis only. It verifies entry integrity, scans the entry bytes
 * with the conservative scanner, and classifies the declared tier against the
 * findings. It never executes, imports, links, or transforms audited bytes, and
 * it proves nothing about runtime safety.
 */

import { createHash } from 'node:crypto';

import { auditFail, auditIntegrityFail } from '../schema-error.mjs';
import { detectForbiddenSignals, findingIds } from './forbidden-signals.mjs';
import { scanJavaScriptSource, ScanAmbiguityError } from './js-scan.mjs';
import { assertTierMatches, classifyTier } from './tier-classify.mjs';

/** @typedef {import('./forbidden-signals.mjs').AuditFinding} AuditFinding */
/** @typedef {import('./tier-classify.mjs').TierClassification} TierClassification */

/** The only tier-gated signal class; all other classes are block severity. */
const NATIVE_SIGNAL_ID = 'SA-NATIVE-ADDON';

/**
 * Decode UTF-8 bytes without executing them. Invalid, overlong, surrogate, and
 * out-of-range sequences fail closed as a lex failure rather than being
 * approximated with replacement characters. TextDecoder is not referenced
 * because the strict lint environment does not declare it.
 */
class TextDecoderLite {
  /**
   * @param {Uint8Array} bytes
   * @returns {string}
   */
  decode(bytes) {
    return decodeUtf8Replacing(bytes);
  }
}

/**
 * Classify one UTF-8 lead byte into its payload bits and expected length.
 *
 * @param {number} first
 * @returns {{ codePoint: number, length: number } | null} null for invalid lead bytes
 */
function classifyLeadByte(first) {
  if (first < 0x80) {
    return { codePoint: first, length: 1 };
  }
  if (first >= 0xc2 && first <= 0xdf) {
    return { codePoint: first & 0x1f, length: 2 };
  }
  if (first >= 0xe0 && first <= 0xef) {
    return { codePoint: first & 0x0f, length: 3 };
  }
  if (first >= 0xf0 && first <= 0xf4) {
    return { codePoint: first & 0x07, length: 4 };
  }
  return null;
}

/**
 * @param {Uint8Array} bytes
 * @param {number} index
 * @returns {ScanAmbiguityError}
 */
function invalidUtf8Error(bytes, index) {
  let line = 1;
  let lastNewline = -1;
  for (let cursor = 0; cursor < index; cursor += 1) {
    if (bytes[cursor] === 0x0a) {
      line += 1;
      lastNewline = cursor;
    }
  }
  return new ScanAmbiguityError('invalid UTF-8 byte sequence', line, index - lastNewline);
}

/**
 * @param {Uint8Array} bytes
 * @returns {string}
 */
function decodeUtf8Replacing(bytes) {
  let out = '';
  let index = 0;
  while (index < bytes.length) {
    const lead = classifyLeadByte(bytes[index]);
    if (lead === null) {
      throw invalidUtf8Error(bytes, index);
    }
    let codePoint = lead.codePoint;
    let valid = true;
    for (let offset = 1; offset < lead.length; offset += 1) {
      const next = bytes[index + offset];
      if (next === undefined || (next & 0xc0) !== 0x80) {
        valid = false;
        break;
      }
      codePoint = (codePoint << 6) | (next & 0x3f);
    }
    const minimum =
      lead.length === 2 ? 0x80 : lead.length === 3 ? 0x800 : lead.length === 4 ? 0x10000 : 0;
    if (
      codePoint < minimum ||
      (codePoint >= 0xd800 && codePoint <= 0xdfff) ||
      codePoint > 0x10ffff
    ) {
      valid = false;
    }
    if (!valid || index + lead.length > bytes.length) {
      throw invalidUtf8Error(bytes, index);
    }
    try {
      out += String.fromCodePoint(codePoint);
    } catch {
      throw invalidUtf8Error(bytes, index);
    }
    index += lead.length;
  }
  return out;
}

/**
 * @typedef {Object} AuditResult
 * @property {'pass'} status
 * @property {readonly AuditFinding[]} findings
 * @property {readonly string[]} findingIds
 * @property {Readonly<TierClassification>} tier
 * @property {string} entrySha256 digest of the audited bytes
 */

/**
 * Audit one declared guest bundle.
 *
 * Order is fixed: entry integrity, lexical scan, tier classification.
 *
 * @param {{ manifest: Record<string, unknown>, entryBytes: Uint8Array }} input
 * @returns {AuditResult}
 * @throws {SchemaError} `E_INTEGRITY_MISMATCH`, `E_AUDIT_BLOCKED`, or
 *   `E_TIER_MISMATCH` at stage `static-audit`
 */
export function auditGuestBundle(input) {
  const manifest = input.manifest;
  const expectedDigest = manifest.entrySha256;
  const declaredTier = manifest.tier;

  if (typeof expectedDigest !== 'string' || typeof declaredTier !== 'number') {
    throw auditFail(
      'audit inputs',
      'validated manifest fields entrySha256 and tier',
      'missing or malformed manifest fields',
    );
  }

  const actualDigest = createHash('sha256').update(input.entryBytes).digest('hex');
  if (actualDigest !== expectedDigest) {
    throw auditIntegrityFail(
      'entry bytes',
      'bytes hashing to the manifest entrySha256',
      `digest ${actualDigest}`,
    );
  }

  /** @type {string[]} */
  let sourceLines;
  let tokens;
  try {
    const text = new TextDecoderLite().decode(input.entryBytes);
    sourceLines = text.split('\n');
    tokens = scanJavaScriptSource(text);
  } catch (error) {
    if (error instanceof ScanAmbiguityError) {
      throw auditFindingsFailure([
        {
          id: 'SA-LEX-FAILED',
          line: error.line,
          column: error.column,
          evidence: `line ${error.line} column ${error.column}`,
        },
      ]);
    }
    throw error;
  }

  const findings = detectForbiddenSignals(tokens, sourceLines);

  // Block-severity findings close the audit before any tier decision. The
  // tier-gated native class is handled by classification instead: native code
  // with a weak declared tier is a mismatch, not a pass.
  const blocked = findings.filter((entry) => entry.id !== NATIVE_SIGNAL_ID);
  if (blocked.length > 0) {
    throw auditFindingsFailure(blocked);
  }

  const classification = classifyTier({ tier: declaredTier, findings });
  assertTierMatches(classification);

  return Object.freeze({
    status: /** @type {'pass'} */ ('pass'),
    findings: Object.freeze(findings.map((entry) => Object.freeze(entry))),
    findingIds: Object.freeze(findingIds(findings)),
    tier: Object.freeze(classification),
    entrySha256: actualDigest,
  });
}

/**
 * @param {AuditFinding[]} findings
 * @returns {never}
 */
function auditFindingsFailure(findings) {
  throw auditFail(
    'guest source text',
    'no forbidden signal class from the static audit taxonomy',
    findingIds(findings).join(', '),
  );
}
