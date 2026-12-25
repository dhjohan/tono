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
const GLOBAL_OBJECT_NAMES = new Set(['globalThis', 'window', 'self', 'global']);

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
    /\\(\r\n|u\{[0-9a-fA-F]+\}|u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}|[\s\S])/g,
    (_match, escape) => {
      // ECMAScript line continuations: a backslash immediately before a line
      // terminator (CRLF, LF, CR, U+2028, U+2029) contributes nothing to the
      // string value.
      if (
        escape === '\n' ||
        escape === '\r' ||
        escape === '\r\n' ||
        escape === '\u2028' ||
        escape === '\u2029'
      ) {
        return '';
      }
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
 * Decode the static member name of a computed-access property token: a string
 * literal or an interpolation-free template literal. Returns null for anything
 * else (a dynamic expression or a missing token), which is never guessed.
 *
 * @param {ScanToken | null} token
 * @returns {string | null}
 */
function staticMemberName(token) {
  if (token === null) {
    return null;
  }
  if (token.type === 'string') {
    return stringValue(token);
  }
  // An interpolation-free template literal decodes to a plain member name; a
  // multi-chunk template with expressions is not statically known.
  if (
    token.type === 'template-chunk' &&
    token.value.length >= 2 &&
    token.value.startsWith('`') &&
    token.value.endsWith('`')
  ) {
    return stringValue(token);
  }
  return null;
}

/**
 * True when the token is an opening-parenthesis punctuation token.
 *
 * @param {ScanToken | null} token
 * @returns {boolean}
 */
function isCallToken(token) {
  return token !== null && token.type === 'punct' && token.value === '(';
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

  // Collect identifiers that are directly assigned a bare `require` reference
  // (`const r = require`, `r = require`), so a later call through the alias is
  // flagged like a direct `require` call. This is a bounded single-assignment
  // heuristic: it does not track reassignment, scope, or `require` reaching a
  // variable as a property value (for example `Reflect.apply(require, ...)`),
  // which a token scanner cannot resolve without data-flow analysis.
  const requireAliases = new Set();
  for (let cursor = 1; cursor + 1 < significantTokens.length; cursor += 1) {
    const equals = significantTokens[cursor];
    if (equals.type !== 'punct' || equals.value !== '=') {
      continue;
    }
    const target = significantTokens[cursor - 1];
    const source = significantTokens[cursor + 1];
    const afterSource = significantTokens[cursor + 2];
    if (
      target.type === 'identifier' &&
      source.type === 'identifier' &&
      source.value === 'require' &&
      // `require.resolve` and friends are property reads, not a bare reference.
      !(afterSource !== undefined && afterSource.type === 'punct' && afterSource.value === '.')
    ) {
      requireAliases.add(target.value);
    }
  }

  /**
   * @param {number} index
   * @returns {ScanToken | null}
   */
  function at(index) {
    return index >= 0 && index < significantTokens.length ? significantTokens[index] : null;
  }

  /**
   * Step back over closing parentheses. `(globalThis).fetch` lexes with a
   * `)` immediately before the `.`; the base expression for alias purposes
   * is the token before that closing paren chain.
   *
   * @param {number} index
   * @returns {number}
   */
  function skipCloseParensBack(index) {
    let cursor = index;
    while (cursor >= 0) {
      const token = at(cursor);
      if (token !== null && token.type === 'punct' && token.value === ')') {
        cursor -= 1;
        continue;
      }
      return cursor;
    }
    return -1;
  }

  /**
   * Step forward over closing parentheses. `(globalThis)['fetch']` lexes with
   * a `)` where `[` is expected; skip it (and any nested closes) before the
   * computed-access check.
   *
   * @param {number} index
   * @returns {number}
   */
  function skipCloseParensForward(index) {
    let cursor = index;
    for (;;) {
      const token = at(cursor);
      if (token !== null && token.type === 'punct' && token.value === ')') {
        cursor += 1;
        continue;
      }
      return cursor;
    }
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
      if (isGlobalObject(at(skipCloseParensBack(index - 2)))) {
        return true;
      }
      if (beforeDot !== null && beforeDot.type === 'punct' && beforeDot.value === '?') {
        return isGlobalObject(at(skipCloseParensBack(index - 3)));
      }
      return false;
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

      let bracketIndex = skipCloseParensForward(tokenIndex + 1);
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
        close === null ||
        close.type !== 'punct' ||
        close.value !== ']'
      ) {
        return null;
      }
      if (property.type === 'string') {
        return stringValue(property);
      }
      // An interpolation-free template literal decodes to a plain property
      // name (for example `globalThis[`fetch`]`); multi-chunk templates with
      // expressions are not statically known and yield no property.
      if (
        property.type === 'template-chunk' &&
        property.value.length >= 2 &&
        property.value.startsWith('`') &&
        property.value.endsWith('`')
      ) {
        return stringValue(property);
      }
      return null;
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
      return GLOBAL_PROPERTY_FINDING_IDS.get(property) ?? null;
    }

    /**
     * True when the current identifier — a `require` reference or a known direct
     * alias of it — is invoked in a form whose module specifier is not statically
     * a plain non-`node:` string literal, or through `.call`/`.apply` indirection
     * that hides the specifier. A plain `require("./local")` call and an inert
     * property access are not flagged.
     *
     * @returns {boolean}
     */
    function requireReferenceObscured() {
      // An inert property access on a non-global receiver (`obj.require`) is not a
      // sandbox escape; a global-object receiver (`globalThis.require`) still is.
      if (precededByDot() && !aliasedFromGlobal()) {
        return false;
      }
      let cursor = index + 1;
      let optional = false;
      const question = at(cursor);
      if (question !== null && question.type === 'punct' && question.value === '?') {
        const dot = at(cursor + 1);
        if (dot !== null && dot.type === 'punct' && dot.value === '.') {
          optional = true;
          cursor += 2;
        }
      }
      const access = at(cursor);
      if (access === null) {
        return false;
      }
      // Direct or optional call: `require(` / `require?.(`. Only a plain string
      // argument is acceptable; a `node:` string is already caught by the string
      // scan, and a template or expression argument can resolve to a builtin.
      if (access.type === 'punct' && access.value === '(') {
        const argument = at(cursor + 1);
        return !(argument !== null && argument.type === 'string');
      }
      // Non-optional member access `.call` / `.apply` immediately invoked: the
      // specifier travels through the function-invocation methods, so it is not a
      // plain literal argument.
      if (access.type === 'punct' && access.value === '.') {
        const member = at(cursor + 1);
        return (
          member !== null &&
          member.type === 'identifier' &&
          (member.value === 'call' || member.value === 'apply') &&
          isCallToken(at(cursor + 2))
        );
      }
      // Computed `["call"]` / `["apply"]` immediately invoked, direct or optional,
      // with a statically known member name. A dynamic computed member is not
      // decoded and stays silent.
      if (access.type === 'punct' && access.value === '[') {
        const close = at(cursor + 2);
        if (close === null || close.type !== 'punct' || close.value !== ']') {
          return false;
        }
        if (!isCallToken(at(cursor + 3))) {
          return false;
        }
        const name = staticMemberName(at(cursor + 1));
        return name === 'call' || name === 'apply';
      }
      // Optional member access `?.call` / `?.apply` immediately invoked.
      if (optional && access.type === 'identifier') {
        return (access.value === 'call' || access.value === 'apply') && isCallToken(at(cursor + 1));
      }
      return false;
    }

    // A direct alias of `require` (`const r = require`) is invoked like require
    // itself, but only when used as a free variable: a dot-preceded name is a
    // property access, never the alias binding. This adds a finding without
    // skipping the ordinary checks below, so an alias that also shadows a
    // forbidden global name is still classified there (fail-closed).
    if (requireAliases.has(token.value) && !precededByDot() && requireReferenceObscured()) {
      findings.push(finding('SA-IMPORT-BUILTIN', token, evidenceLine));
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
      case 'Function':
        // In JavaScript, `Function(...)`, `window.Function(...)`, and
        // `new Function(...)` are all code creation. Only an ordinary
        // property access on a non-global receiver (`obj.Function`) is inert.
        if (!precededByDot() || aliasedFromGlobal()) {
          findings.push(finding('SA-DYNAMIC-EVAL', token, evidenceLine));
        }
        break;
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
      case 'require': {
        // `obj.require(...)` on a non-global receiver is not the sandbox
        // escape. Anything other than a plain non-`node:` string literal is
        // fail-closed: only a plain local string is accepted — `node:` strings
        // are already caught by the string scan, and a template, computed, or
        // `.call`/`.apply`-obscured argument can resolve to a builtin at
        // evaluation time. Optional calls (`require?.(x)`) are the same invocation
        // as `require(x)` and are covered by the same rule.
        if (requireReferenceObscured()) {
          findings.push(finding('SA-IMPORT-BUILTIN', token, evidenceLine));
        }
        break;
      }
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
