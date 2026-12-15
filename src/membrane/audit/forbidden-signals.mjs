/**
 * Forbidden signal detection for the guest static audit.
 *
 * Detection consumes the conservative token stream from
 * `./js-scan.mjs` and never the raw source text, so signals inside string
 * literals, template literal text, or comments cannot raise code-position
 * findings. The only string-borne class is the documented native-addon
 * artifact exception in `docs/static-audit-spec.md` §4, because an addon file
 * path is only expressible as a string.
 *
 * Every finding is block severity. `membrane.v1` has no warning-only signal:
 * a signal that does not close the audit is indistinguishable from a miss.
 */

/** @typedef {import('./js-scan.mjs').ScanToken} ScanToken */

/**
 * @typedef {Object} AuditFinding
 * @property {string} id stable finding ID from the taxonomy table
 * @property {number} line 1-based source line
 * @property {number} column 1-based source column
 * @property {string} evidence sanitized single-line evidence, at most 200 bytes
 */

const FINDING_IDS = Object.freeze([
  'SA-IMPORT-BUILTIN',
  'SA-DYNAMIC-EVAL',
  'SA-DYNAMIC-IMPORT',
  'SA-PROCESS-GLOBAL',
  'SA-NATIVE-ADDON',
  'SA-NETWORK-DIRECT',
  'SA-WORKER-THREAD',
  'SA-LEX-FAILED',
]);

const MAX_EVIDENCE_BYTES = 200;

const NATIVE_ARTIFACT_PATTERN = /(^|[/\\])[\w.-]+\.node($|[/\\"'])/;
// Template literal chunks carry their delimiters and escaped interpolation
// braces, so the acceptable boundary characters differ from string literals.
const TEMPLATE_NATIVE_PATTERN = /(^|[`\s"'({,=:/\\])[\w.-]+\.node($|[`\s"')\]}<>,;:?\\])/;

/** Global-object aliases through which host globals remain reachable. */
const GLOBAL_OBJECT_NAMES = new Set(['globalThis', 'window']);

/**
 * A global alias still reaches the host globals, so `globalThis.fetch` and
 * `window["fetch"]` are class members rather than ordinary property access.
 */
const GLOBAL_PROPERTY_FINDING_IDS = new Map([
  ['eval', 'SA-DYNAMIC-EVAL'],
  ['Function', 'SA-DYNAMIC-EVAL'],
  ['process', 'SA-PROCESS-GLOBAL'],
  ['fetch', 'SA-NETWORK-DIRECT'],
  ['XMLHttpRequest', 'SA-NETWORK-DIRECT'],
  ['WebSocket', 'SA-NETWORK-DIRECT'],
  ['Worker', 'SA-WORKER-THREAD'],
  ['MessageChannel', 'SA-WORKER-THREAD'],
]);

/**
 * Sorted unique finding IDs for a taxonomy set.
 *
 * @param {Iterable<string>} ids
 * @returns {string[]}
 */
function uniqueSorted(ids) {
  return [...new Set(ids)].sort();
}

/**
 * Sanitize one evidence line: cap length and redetect absolute host paths.
 *
 * @param {string} line
 * @returns {string}
 */
export function sanitizeEvidenceLine(line) {
  const collapsed = line.replace(/[\r\n\t]+/g, ' ').trim();
  const redacted = collapsed
    .replace(/(?:[A-Za-z]:)?[/\\]+[A-Za-z0-9._-]+(?:[/\\]+[A-Za-z0-9._-]+)+/g, '[path]')
    .replace(/(^|[\s"'(=])~(?=$|[/\\\s"')])/g, '$1[path]');
  const capped =
    redacted.length > MAX_EVIDENCE_BYTES
      ? `${redacted.slice(0, MAX_EVIDENCE_BYTES - 3)}...`
      : redacted;
  return capped.length === 0 ? '(empty line)' : capped;
}

/**
 * Decode one escape sequence without throwing. `String.fromCodePoint` throws for
 * out-of-range code points, and a guest string literal must not be able to crash
 * the audit with an unstructured `RangeError`: an undecodable escape decodes to
 * the replacement character instead.
 *
 * @param {string} codePointText
 * @returns {string}
 */
function decodeCodePointEscape(codePointText) {
  try {
    return String.fromCodePoint(Number.parseInt(codePointText, 16));
  } catch {
    return '\uFFFD';
  }
}

/**
 * Extract the decoded value of a string literal token, without its quotes.
 *
 * @param {ScanToken} token
 * @returns {string}
 */
function stringValue(token) {
  const body = token.value.slice(1, -1);
  return body.replace(
    /\\(u\{[0-9a-fA-F]+\}|u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}|[\s\S])/g,
    (_match, escape) => {
      if (escape.startsWith('u{')) {
        return decodeCodePointEscape(escape.slice(2, -1));
      }
      if (escape.startsWith('u')) {
        return decodeCodePointEscape(escape.slice(1));
      }
      if (escape.startsWith('x')) {
        return decodeCodePointEscape(escape.slice(1));
      }
      const named = /** @type {Record<string, string>} */ ({
        n: '\n',
        r: '\r',
        t: '\t',
        b: '\b',
        f: '\f',
        v: '\v',
        0: '\0',
      });
      return named[escape] ?? escape;
    },
  );
}

/**
 * @param {string} id
 * @param {ScanToken} token
 * @param {string} evidenceLine
 * @returns {AuditFinding}
 */
function finding(id, token, evidenceLine) {
  return {
    id,
    line: token.line,
    column: token.column,
    evidence: sanitizeEvidenceLine(evidenceLine),
  };
}

/**
 * Detect a native addon artifact reference inside template literal text. A path
 * is only expressible as text, and template chunks are not string literals, so
 * the documented exception in `docs/static-audit-spec.md` §4 covers both token
 * kinds.
 *
 * @param {ScanToken} token
 * @returns {boolean}
 */
function templateNativeArtifact(token) {
  const text = token.value.replace(/\\/g, '');
  return TEMPLATE_NATIVE_PATTERN.test(text);
}

/**
 * Detect forbidden signals in a conservative token stream.
 *
 * @param {ScanToken[]} tokens tokens from `scanJavaScriptSource`
 * @param {string[]} sourceLines source text split on newlines, for evidence lines
 * @returns {AuditFinding[]} findings in source order
 */
export function detectForbiddenSignals(tokens, sourceLines) {
  /** @type {AuditFinding[]} */
  const findings = [];
  // Comments are lexical separators, never grammatical adjacency. Detection
  // therefore runs over significant tokens while retaining original positions.
  const significantTokens = tokens.filter((token) => token.type !== 'comment');

  /**
   * @param {number} index
   * @returns {ScanToken | null}
   */
  function at(index) {
    return index >= 0 && index < significantTokens.length ? significantTokens[index] : null;
  }

  for (let index = 0; index < significantTokens.length; index += 1) {
    const token = significantTokens[index];
    const evidenceLine = sourceLines[token.line - 1] ?? '';

    if (token.type === 'string') {
      const value = stringValue(token);
      if (value.startsWith('node:')) {
        findings.push(finding('SA-IMPORT-BUILTIN', token, evidenceLine));
        continue;
      }
      if (NATIVE_ARTIFACT_PATTERN.test(value)) {
        findings.push(finding('SA-NATIVE-ADDON', token, evidenceLine));
        continue;
      }
      continue;
    }

    if (token.type === 'template-chunk') {
      if (templateNativeArtifact(token)) {
        findings.push(finding('SA-NATIVE-ADDON', token, evidenceLine));
      }
      continue;
    }

    if (token.type !== 'identifier') {
      continue;
    }

    const previous = at(index - 1);
    const next = at(index + 1);
    const afterNext = at(index + 2);

    /**
     * @returns {boolean}
     */
    function precededByDot() {
      return previous !== null && previous.type === 'punct' && previous.value === '.';
    }

    /**
     * @param {ScanToken | null} token
     * @returns {boolean}
     */
    function isGlobalObject(token) {
      return token !== null && token.type === 'identifier' && GLOBAL_OBJECT_NAMES.has(token.value);
    }

    /**
     * True when this identifier is the right-hand side of a known global
     * object's property access, for example `globalThis.fetch`,
     * `window.eval`, `globalThis?.fetch`, or `window?.process`. Optional
     * chaining lexes as `?` and `.`, so the global object may sit after the
     * optional-chain punctuation.
     *
     * @returns {boolean}
     */
    function aliasedFromGlobal() {
      if (!precededByDot()) {
        return false;
      }
      const beforeDot = at(index - 2);
      if (isGlobalObject(beforeDot)) {
        return true;
      }
      if (beforeDot !== null && beforeDot.type === 'punct' && beforeDot.value === '?') {
        return isGlobalObject(at(index - 3));
      }
      return false;
    }

    /**
     * True when this `Function` identifier is the constructor operand of `new`,
     * including `new globalThis.Function` and `new window?.Function`.
     *
     * @returns {boolean}
     */
    function constructsFromGlobalAlias() {
      if (!precededByDot()) {
        return false;
      }
      const beforeDot = at(index - 2);
      const globalIndex =
        beforeDot !== null && beforeDot.type === 'punct' && beforeDot.value === '?'
          ? index - 3
          : index - 2;
      if (!isGlobalObject(at(globalIndex))) {
        return false;
      }
      let newIndex = globalIndex - 1;
      while (at(newIndex)?.type === 'punct' && at(newIndex)?.value === '(') {
        newIndex -= 1;
      }
      const newToken = at(newIndex);
      return newToken !== null && newToken.type === 'identifier' && newToken.value === 'new';
    }

    /**
     * Decode the property name of one global-alias computed property access,
     * including optional computed access. A non-forbidden property returns null.
     *
     * @param {number} tokenIndex
     * @returns {string | null}
     */
    function computedGlobalProperty(tokenIndex) {
      const globalToken = at(tokenIndex);
      if (!isGlobalObject(globalToken)) {
        return null;
      }

      let bracketIndex = tokenIndex + 1;
      const optionalToken = at(bracketIndex);
      if (optionalToken !== null && optionalToken.type === 'punct' && optionalToken.value === '?') {
        bracketIndex += 1;
        const dotToken = at(bracketIndex);
        if (dotToken !== null && dotToken.type === 'punct' && dotToken.value === '.') {
          bracketIndex += 1;
        }
      }

      const bracket = at(bracketIndex);
      const property = at(bracketIndex + 1);
      const close = at(bracketIndex + 2);
      if (
        bracket === null ||
        bracket.type !== 'punct' ||
        bracket.value !== '[' ||
        property === null ||
        property.type !== 'string' ||
        close === null ||
        close.type !== 'punct' ||
        close.value !== ']'
      ) {
        return null;
      }

      return stringValue(property);
    }

    /**
     * True when a computed `Function` access is the operand of `new`.
     *
     * @param {number} tokenIndex
     * @returns {boolean}
     */
    function constructsComputedFromGlobal(tokenIndex) {
      const globalToken = at(tokenIndex);
      if (!isGlobalObject(globalToken)) {
        return false;
      }
      let newIndex = tokenIndex - 1;
      while (at(newIndex)?.type === 'punct' && at(newIndex)?.value === '(') {
        newIndex -= 1;
      }
      const newToken = at(newIndex);
      return newToken !== null && newToken.type === 'identifier' && newToken.value === 'new';
    }

    /**
     * Class finding for a `globalThis[...]` or `window?.[...]` access. Findings
     * are raised on the global-object token so the rule never raises a finding
     * on string-literal content.
     *
     * @param {number} tokenIndex
     * @returns {string | null}
     */
    function computedGlobalPropertyFinding(tokenIndex) {
      const property = computedGlobalProperty(tokenIndex);
      if (property === null) {
        return null;
      }
      if (property === 'Function' && !constructsComputedFromGlobal(tokenIndex)) {
        return null;
      }
      return GLOBAL_PROPERTY_FINDING_IDS.get(property) ?? null;
    }

    const globalPropertyFinding = computedGlobalPropertyFinding(index);
    if (globalPropertyFinding !== null) {
      findings.push(finding(globalPropertyFinding, token, evidenceLine));
      continue;
    }

    switch (token.value) {
      case 'eval':
        if (!precededByDot() || aliasedFromGlobal()) {
          findings.push(finding('SA-DYNAMIC-EVAL', token, evidenceLine));
        }
        break;
      case 'Function': {
        let newIndex = index - 1;
        while (at(newIndex)?.type === 'punct' && at(newIndex)?.value === '(') {
          newIndex -= 1;
        }
        const newToken = at(newIndex);
        const directNew =
          newToken !== null && newToken.type === 'identifier' && newToken.value === 'new';
        if (directNew || constructsFromGlobalAlias()) {
          findings.push(finding('SA-DYNAMIC-EVAL', token, evidenceLine));
        }
        break;
      }
      case 'process': {
        // `process.dlopen(...)` is the native-addon class, not the process-global
        // class: the Tier 2 positive fixture must classify, not fail globally.
        const dlopenCall =
          next !== null &&
          next.type === 'punct' &&
          next.value === '.' &&
          afterNext !== null &&
          afterNext.type === 'identifier' &&
          afterNext.value === 'dlopen';
        if (dlopenCall) {
          findings.push(finding('SA-NATIVE-ADDON', token, evidenceLine));
          break;
        }
        if (precededByDot()) {
          if (aliasedFromGlobal()) {
            findings.push(finding('SA-PROCESS-GLOBAL', token, evidenceLine));
          }
          break;
        }
        findings.push(finding('SA-PROCESS-GLOBAL', token, evidenceLine));
        break;
      }
      case 'dlopen':
        if (
          previous !== null &&
          previous.type === 'punct' &&
          previous.value === '.' &&
          at(index - 2)?.type === 'identifier' &&
          at(index - 2)?.value === 'process'
        ) {
          findings.push(finding('SA-NATIVE-ADDON', token, evidenceLine));
        }
        break;
      case 'fetch':
      case 'XMLHttpRequest':
      case 'WebSocket':
        if (!precededByDot() || aliasedFromGlobal()) {
          findings.push(finding('SA-NETWORK-DIRECT', token, evidenceLine));
        }
        break;
      case 'Worker':
      case 'MessageChannel':
        if (!precededByDot() || aliasedFromGlobal()) {
          findings.push(finding('SA-WORKER-THREAD', token, evidenceLine));
        }
        break;
      case 'import':
        if (next !== null && next.type === 'punct' && next.value === '(') {
          const specifier = afterNext;
          const afterSpecifier = at(index + 3);
          const literalSpecifier =
            specifier !== null &&
            specifier.type === 'string' &&
            afterSpecifier !== null &&
            afterSpecifier.type === 'punct' &&
            (afterSpecifier.value === ')' || afterSpecifier.value === ',');
          if (!literalSpecifier) {
            findings.push(finding('SA-DYNAMIC-IMPORT', token, evidenceLine));
          }
        }
        break;
      default:
        break;
    }
  }

  return findings;
}

/**
 * The taxonomy this version can emit. A finding outside this set is a defect.
 *
 * @returns {readonly string[]}
 */
export function forbiddenSignalIds() {
  return FINDING_IDS;
}

/**
 * Sorted unique finding IDs present in a finding list.
 *
 * @param {AuditFinding[]} findings
 * @returns {string[]}
 */
export function findingIds(findings) {
  return uniqueSorted(findings.map((entry) => entry.id));
}
