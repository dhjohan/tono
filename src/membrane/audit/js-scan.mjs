/**
 * Conservative JavaScript scanner for the guest static audit
 * (`docs/static-audit-spec.md`, `docs/adr/0003-static-audit-and-tier-classification.md`).
 *
 * This is a lexer, not a parser, and it is not a JavaScript parser of record: the
 * repository hardening rules treat a parser dependency as an execution boundary
 * decision. The scanner is deliberately conservative. It fails closed — raising
 * {@link ScanAmbiguityError} — on anything it cannot confidently lex, because a
 * miss is fail-open and a false flag is fail-closed.
 *
 * The scanner never evaluates, imports, or transforms the scanned text. It returns
 * a token stream in which every token records whether it was source code, a
 * string literal, a number, a regex, a comment, or template literal content.
 */

/**
 * @typedef {'identifier' | 'punct' | 'string' | 'number' | 'template-chunk' | 'comment' | 'regex'} TokenType
 */

/**
 * @typedef {Object} ScanToken
 * @property {TokenType} type
 * @property {string} value
 * @property {number} line 1-based line of the token start
 * @property {number} column 1-based column of the token start
 */

/** Raised when the scanner cannot confidently lex the input. */
export class ScanAmbiguityError extends Error {
  /**
   * @param {string} reason
   * @param {number} line
   * @param {number} column
   */
  constructor(reason, line, column) {
    super(`scan failed at line ${line} column ${column}: ${reason}`);
    this.name = 'ScanAmbiguityError';
    this.line = line;
    this.column = column;
  }
}

/** Delimiter frames tracked for balance checking and interpolation nesting. */
const FRAME = Object.freeze({
  PAREN: 'paren',
  BRACKET: 'bracket',
  BRACE: 'brace',
  INTERPOLATION: 'interpolation',
});

const REGEX_FOLLOWING_KEYWORDS = new Set([
  'return',
  'typeof',
  'instanceof',
  'in',
  'of',
  'new',
  'delete',
  'void',
  'do',
  'else',
  'yield',
  'await',
  'case',
  'throw',
]);

const DIVISION_AFTER = new Set([')', ']', '}']);

const NUMBER_PATTERN =
  /^(?:0[xX][0-9a-fA-F_]+|0[oO][0-7_]+|0[bB][01_]+|(?:[0-9][0-9_]*)?(?:\.[0-9][0-9_]*)?(?:[eE][+-]?[0-9_]+)?)[nN]?$/;

/**
 * ECMAScript line terminators: LF (U+000A), CR (U+000D), LINE SEPARATOR
 * (U+2028), and PARAGRAPH SEPARATOR (U+2029). A CRLF sequence counts as a
 * single line break.
 *
 * @param {string} char
 * @returns {boolean}
 */
function isLineTerminator(char) {
  if (char === undefined) {
    return false;
  }
  const code = char.charCodeAt(0);
  return code === 10 || code === 13 || code === 0x2028 || code === 0x2029;
}

/**
 * @param {string} text
 * @returns {number[]} offsets at which each line starts; index 0 is line 1
 */
function computeLineStarts(text) {
  /** @type {number[]} */
  const starts = [0];
  for (let index = 0; index < text.length; index += 1) {
    const code = text.charCodeAt(index);
    if (code === 13 && text.charCodeAt(index + 1) === 10) {
      starts.push(index + 2);
      index += 1;
      continue;
    }
    if (code === 10 || code === 13 || code === 0x2028 || code === 0x2029) {
      starts.push(index + 1);
    }
  }
  return starts;
}

/**
 * @param {number[]} lineStarts
 * @param {number} offset
 * @returns {{ line: number, column: number }}
 */
function positionAt(lineStarts, offset) {
  let low = 0;
  let high = lineStarts.length - 1;
  while (low < high) {
    const mid = (low + high + 1) >> 1;
    if (lineStarts[mid] <= offset) {
      low = mid;
    } else {
      high = mid - 1;
    }
  }
  return { line: low + 1, column: offset - lineStarts[low] + 1 };
}

/**
 * @param {string} char
 * @returns {boolean}
 */
function isIdentifierStart(char) {
  return (
    (char >= 'a' && char <= 'z') ||
    (char >= 'A' && char <= 'Z') ||
    char === '_' ||
    char === '$' ||
    char.charCodeAt(0) > 127
  );
}

/**
 * @param {string} char
 * @returns {boolean}
 */
function isIdentifierPart(char) {
  return isIdentifierStart(char) || (char >= '0' && char <= '9');
}

/**
 * @param {string} char
 * @returns {boolean}
 */
function isDigit(char) {
  return char >= '0' && char <= '9';
}

/**
 * @param {string} char
 * @returns {boolean}
 */
function isWhitespace(char) {
  if (
    char === ' ' ||
    char === '\t' ||
    char === '\n' ||
    char === '\r' ||
    char.charCodeAt(0) === 0xfeff
  ) {
    return true;
  }
  return char.charCodeAt(0) > 127 && /\s/.test(char);
}

/**
 * Scan JavaScript source text into a conservative token stream.
 *
 * @param {string} text UTF-8 decoded source text
 * @returns {ScanToken[]} tokens in source order
 * @throws {ScanAmbiguityError} when the input cannot be confidently lexed
 */
export function scanJavaScriptSource(text) {
  const lineStarts = computeLineStarts(text);
  /** @type {ScanToken[]} */
  const tokens = [];
  /** @type {Array<string>} */
  const stack = [];
  /** @type {ScanToken | null} */
  let previous = null;

  /**
   * @param {number} offset
   * @returns {{ line: number, column: number }}
   */
  function locate(offset) {
    return positionAt(lineStarts, offset);
  }

  /**
   * @param {ScanToken} token
   */
  function push(token) {
    tokens.push(token);
    previous = token;
  }

  /**
   * @param {number} offset
   * @returns {number} new offset
   */
  function skipLineComment(offset) {
    let cursor = offset;
    while (cursor < text.length && !isLineTerminator(text[cursor])) {
      cursor += 1;
    }
    const start = locate(offset);
    tokens.push({
      type: 'comment',
      value: text.slice(offset, cursor),
      line: start.line,
      column: start.column,
    });
    return cursor;
  }

  /**
   * @param {number} offset
   * @returns {number} new offset
   */
  function skipBlockComment(offset) {
    let cursor = offset + 2;
    while (cursor < text.length) {
      if (text[cursor] === '*' && text[cursor + 1] === '/') {
        cursor += 2;
        const start = locate(offset);
        tokens.push({
          type: 'comment',
          value: text.slice(offset, cursor),
          line: start.line,
          column: start.column,
        });
        return cursor;
      }
      cursor += 1;
    }
    const start = locate(offset);
    throw new ScanAmbiguityError('unterminated block comment', start.line, start.column);
  }

  /**
   * @param {number} offset
   * @returns {number} new offset
   */
  function scanString(offset) {
    const quote = text[offset];
    let cursor = offset + 1;
    while (cursor < text.length) {
      const char = text[cursor];
      if (char === '\\') {
        // A backslash followed by a line terminator is a line continuation,
        // not an unterminated string: CRLF counts as one terminator.
        if (text[cursor + 1] === '\r' && text[cursor + 2] === '\n') {
          cursor += 3;
        } else {
          cursor += 2;
        }
        continue;
      }
      if (char === quote) {
        cursor += 1;
        const start = locate(offset);
        push({
          type: 'string',
          value: text.slice(offset, cursor),
          line: start.line,
          column: start.column,
        });
        return cursor;
      }
      if (isLineTerminator(char)) {
        const start = locate(cursor);
        throw new ScanAmbiguityError('unterminated string literal', start.line, start.column);
      }
      cursor += 1;
    }
    const start = locate(offset);
    throw new ScanAmbiguityError('unterminated string literal', start.line, start.column);
  }

  /**
   * @param {number} offset
   * @returns {number} new offset
   */
  function scanTemplate(offset) {
    const start = locate(offset);
    let cursor = offset + 1;
    while (cursor < text.length) {
      const char = text[cursor];
      if (char === '\\') {
        if (text[cursor + 1] === '\r' && text[cursor + 2] === '\n') {
          cursor += 3;
        } else {
          cursor += 2;
        }
        continue;
      }
      if (char === '`') {
        cursor += 1;
        push({
          type: 'template-chunk',
          value: text.slice(offset, cursor),
          line: start.line,
          column: start.column,
        });
        return cursor;
      }
      if (char === '$' && text[cursor + 1] === '{') {
        push({ type: 'punct', value: '${', line: start.line, column: start.column });
        stack.push(FRAME.INTERPOLATION);
        cursor = scanTokens(cursor + 2, true);
        continue;
      }
      cursor += 1;
    }
    throw new ScanAmbiguityError('unterminated template literal', start.line, start.column);
  }

  /**
   * @param {number} offset
   * @returns {number} new offset
   */
  function scanRegex(offset) {
    const start = locate(offset);
    let cursor = offset + 1;
    let inCharClass = false;
    while (cursor < text.length) {
      const char = text[cursor];
      if (char === '\\') {
        cursor += 2;
        continue;
      }
      if (isLineTerminator(char)) {
        throw new ScanAmbiguityError('unterminated regular expression', start.line, start.column);
      }
      if (char === '[') {
        inCharClass = true;
        cursor += 1;
        continue;
      }
      if (char === ']') {
        inCharClass = false;
        cursor += 1;
        continue;
      }
      if (char === '/' && !inCharClass) {
        cursor += 1;
        while (cursor < text.length && isIdentifierPart(text[cursor])) {
          cursor += 1;
        }
        push({
          type: 'regex',
          value: text.slice(offset, cursor),
          line: start.line,
          column: start.column,
        });
        return cursor;
      }
      cursor += 1;
    }
    throw new ScanAmbiguityError('unterminated regular expression', start.line, start.column);
  }

  /**
   * @param {number} offset
   * @returns {number} new offset
   */
  function scanNumber(offset) {
    const start = locate(offset);
    let cursor = offset;
    if (text[cursor] === '0' && /[xXoObB]/.test(text[cursor + 1] ?? '')) {
      cursor += 2;
      while (cursor < text.length && /[0-9a-fA-F_]/.test(text[cursor])) {
        cursor += 1;
      }
      if (text[cursor] === 'n') {
        cursor += 1;
      }
    } else {
      while (cursor < text.length && /[0-9_]/.test(text[cursor])) {
        cursor += 1;
      }
      if (text[cursor] === 'n') {
        cursor += 1;
      } else {
        if (text[cursor] === '.') {
          cursor += 1;
          while (cursor < text.length && /[0-9_]/.test(text[cursor])) {
            cursor += 1;
          }
        }
        if (text[cursor] === 'e' || text[cursor] === 'E') {
          let probe = cursor + 1;
          if (text[probe] === '+' || text[probe] === '-') {
            probe += 1;
          }
          if (isDigit(text[probe] ?? '')) {
            cursor = probe;
            while (cursor < text.length && /[0-9_]/.test(text[cursor])) {
              cursor += 1;
            }
          }
        }
      }
    }
    const value = text.slice(offset, cursor);
    if (!NUMBER_PATTERN.test(value) || !/[0-9]/.test(value)) {
      throw new ScanAmbiguityError('unrecognized numeric form', start.line, start.column);
    }
    if (cursor < text.length && isIdentifierStart(text[cursor])) {
      throw new ScanAmbiguityError(
        'digit followed by identifier characters',
        start.line,
        start.column,
      );
    }
    push({ type: 'number', value, line: start.line, column: start.column });
    return cursor;
  }

  /**
   * @param {number} offset
   * @returns {number} new offset
   */
  function scanIdentifier(offset) {
    const start = locate(offset);
    let cursor = offset;
    while (cursor < text.length && isIdentifierPart(text[cursor])) {
      cursor += 1;
    }
    push({
      type: 'identifier',
      value: text.slice(offset, cursor),
      line: start.line,
      column: start.column,
    });
    return cursor;
  }

  function isRegexStart() {
    if (previous === null) {
      return true;
    }
    if (previous.type === 'identifier') {
      return REGEX_FOLLOWING_KEYWORDS.has(previous.value);
    }
    if (previous.type === 'punct') {
      return !DIVISION_AFTER.has(previous.value);
    }
    return false;
  }

  /**
   * Scan code tokens starting at `offset`.
   *
   * @param {number} offset
   * @param {boolean} insideInterpolation true while scanning a template `${ }` body,
   *   where an unmatched interpolation frame closes the body instead of failing
   * @returns {number} new offset
   */
  function scanTokens(offset, insideInterpolation) {
    let cursor = offset;
    while (cursor < text.length) {
      const char = text[cursor];
      if (insideInterpolation && char === '}' && stack[stack.length - 1] === FRAME.INTERPOLATION) {
        stack.pop();
        const closeAt = locate(cursor);
        push({ type: 'punct', value: '}', line: closeAt.line, column: closeAt.column });
        return cursor + 1;
      }
      if (isWhitespace(char)) {
        cursor += 1;
        continue;
      }
      if (char === '/' && text[cursor + 1] === '/') {
        cursor = skipLineComment(cursor);
        continue;
      }
      if (char === '/' && text[cursor + 1] === '*') {
        cursor = skipBlockComment(cursor);
        continue;
      }
      if (char === '"' || char === "'") {
        cursor = scanString(cursor);
        continue;
      }
      if (char === '`') {
        cursor = scanTemplate(cursor);
        continue;
      }
      if (char === '/') {
        if (isRegexStart()) {
          cursor = scanRegex(cursor);
        } else {
          const start = locate(cursor);
          push({ type: 'punct', value: '/', line: start.line, column: start.column });
          cursor += 1;
        }
        continue;
      }
      if (isDigit(char) || (char === '.' && isDigit(text[cursor + 1] ?? ''))) {
        cursor = scanNumber(cursor);
        continue;
      }
      if (isIdentifierStart(char)) {
        cursor = scanIdentifier(cursor);
        continue;
      }
      if (char === '\\') {
        const start = locate(cursor);
        throw new ScanAmbiguityError('escape outside a literal', start.line, start.column);
      }
      if (char === '(' || char === '[' || char === '{') {
        stack.push(char === '(' ? FRAME.PAREN : char === '[' ? FRAME.BRACKET : FRAME.BRACE);
        const start = locate(cursor);
        push({ type: 'punct', value: char, line: start.line, column: start.column });
        cursor += 1;
        continue;
      }
      if (char === ')' || char === ']' || char === '}') {
        // The interpolation-close case is handled at the top of this loop; every
        // other close brace must balance a code brace.
        const expected = char === ')' ? FRAME.PAREN : char === ']' ? FRAME.BRACKET : FRAME.BRACE;
        const start = locate(cursor);
        if (stack[stack.length - 1] !== expected) {
          throw new ScanAmbiguityError(`unbalanced '${char}'`, start.line, start.column);
        }
        stack.pop();
        push({ type: 'punct', value: char, line: start.line, column: start.column });
        cursor += 1;
        continue;
      }
      const start = locate(cursor);
      push({ type: 'punct', value: char, line: start.line, column: start.column });
      cursor += 1;
    }
    if (!insideInterpolation && stack.length > 0) {
      const start = locate(cursor);
      throw new ScanAmbiguityError(
        `unclosed '${stack[stack.length - 1]}'`,
        start.line,
        start.column,
      );
    }
    return cursor;
  }

  scanTokens(0, false);
  return tokens;
}
