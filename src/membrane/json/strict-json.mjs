import { schemaFail } from '../schema-error.mjs';

/**
 * @typedef {null | boolean | number | string | StrictJsonObject | StrictJsonArray} StrictJsonValue
 * @typedef {{ [key: string]: StrictJsonValue }} StrictJsonObject
 * @typedef {StrictJsonValue[]} StrictJsonArray
 * @typedef {'manifest' | 'lockfile' | 'rpc'} StrictJsonStage
 */

const STAGES = new Set(['manifest', 'lockfile', 'rpc']);
const MAX_DEPTH = 128;
const SNIPPET_LENGTH = 24;
// JSON number grammar: -?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?
const NUMBER_PATTERN = /-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/y;

/**
 * Hand-written recursive-descent parser for strict JSON ingestion. It never calls
 * `JSON.parse`, `eval`, or `Function`, rejects duplicate object keys after decoding the
 * key string, rejects unpaired surrogate escapes and raw C0 control characters in
 * strings, enforces the exact JSON number grammar, and builds objects with
 * `Object.defineProperty` so `__proto__` stays ordinary own data. Every parse failure
 * is reported as a structured `schemaFail(stage, 'json', ...)`.
 */
class StrictJsonParser {
  /** @type {string} */
  text;
  /** @type {StrictJsonStage} */
  stage;
  /** @type {number} */
  pos = 0;

  /**
   * @param {string} text
   * @param {StrictJsonStage} stage
   */
  constructor(text, stage) {
    this.text = text;
    this.stage = stage;
  }

  /**
   * @param {string} expected
   * @param {unknown} actual
   * @returns {never}
   */
  fail(expected, actual) {
    throw schemaFail(this.stage, 'json', expected, actual);
  }

  /**
   * Short single-line description of the current parse position for error `actual`.
   *
   * @returns {string}
   */
  describePosition() {
    if (this.pos >= this.text.length) {
      return 'end of input';
    }
    return this.text.slice(this.pos, this.pos + SNIPPET_LENGTH);
  }

  skipWhitespace() {
    while (this.pos < this.text.length) {
      const code = this.text.charCodeAt(this.pos);
      if (code === 0x20 || code === 0x09 || code === 0x0a || code === 0x0d) {
        this.pos += 1;
      } else {
        return;
      }
    }
  }

  /**
   * @param {number} depth
   * @returns {StrictJsonValue}
   */
  parseValue(depth) {
    if (depth > MAX_DEPTH) {
      this.fail(`nesting depth must be <= ${MAX_DEPTH}`, `depth ${depth}`);
    }
    this.skipWhitespace();
    if (this.pos >= this.text.length) {
      this.fail('must contain exactly one JSON value', 'end of input');
    }
    const ch = this.text[this.pos];
    if (ch === '{') {
      return this.parseObject(depth);
    }
    if (ch === '[') {
      return this.parseArray(depth);
    }
    if (ch === '"') {
      return this.parseString();
    }
    if (ch === 't') {
      return this.parseLiteral('true', true);
    }
    if (ch === 'f') {
      return this.parseLiteral('false', false);
    }
    if (ch === 'n') {
      return this.parseLiteral('null', null);
    }
    if (ch === '-' || (ch >= '0' && ch <= '9')) {
      return this.parseNumber();
    }
    this.fail(
      'must be a JSON value (object, array, string, number, true, false, or null)',
      this.describePosition(),
    );
  }

  /**
   * @param {string} literal
   * @param {boolean | null} value
   * @returns {boolean | null}
   */
  parseLiteral(literal, value) {
    if (!this.text.startsWith(literal, this.pos)) {
      this.fail(`must be the literal ${literal}`, this.describePosition());
    }
    this.pos += literal.length;
    return value;
  }

  /**
   * @returns {number}
   */
  parseNumber() {
    NUMBER_PATTERN.lastIndex = this.pos;
    const match = NUMBER_PATTERN.exec(this.text);
    const token = match === null ? '' : match[0];
    if (token.length === 0) {
      this.fail(
        'number must match -?(0|[1-9][0-9]*)(\\.[0-9]+)?([eE][+-]?[0-9]+)?',
        this.describePosition(),
      );
    }
    this.pos += token.length;
    const number = Number(token);
    if (!Number.isFinite(number)) {
      this.fail('number must be representable as a finite JSON number', token);
    }
    return number;
  }

  /**
   * Parses a double-quoted string starting at the opening quote.
   *
   * @returns {string}
   */
  parseString() {
    this.pos += 1;
    /** @type {string[]} */
    const parts = [];
    while (this.pos < this.text.length) {
      const code = this.text.charCodeAt(this.pos);
      if (code === 0x22) {
        this.pos += 1;
        return parts.join('');
      }
      if (code === 0x5c) {
        this.pos += 1;
        this.parseEscape(parts);
        continue;
      }
      if (code <= 0x1f) {
        this.fail('string must not contain unescaped control characters', this.describePosition());
      }
      if (code >= 0xd800 && code <= 0xdbff) {
        const next = this.text.charCodeAt(this.pos + 1);
        if (!(next >= 0xdc00 && next <= 0xdfff)) {
          this.fail('string must not contain unpaired surrogates', this.describePosition());
        }
        parts.push(this.text.slice(this.pos, this.pos + 2));
        this.pos += 2;
        continue;
      }
      if (code >= 0xdc00 && code <= 0xdfff) {
        this.fail('string must not contain unpaired surrogates', this.describePosition());
      }
      parts.push(this.text[this.pos]);
      this.pos += 1;
    }
    this.fail('string must be terminated by a double quote', 'end of input');
  }

  /**
   * @param {string[]} parts
   */
  parseEscape(parts) {
    if (this.pos >= this.text.length) {
      this.fail('escape sequence must be complete', 'end of input');
    }
    const esc = this.text[this.pos];
    this.pos += 1;
    switch (esc) {
      case '"':
        parts.push('"');
        return;
      case '\\':
        parts.push('\\');
        return;
      case '/':
        parts.push('/');
        return;
      case 'b':
        parts.push('\b');
        return;
      case 'f':
        parts.push('\f');
        return;
      case 'n':
        parts.push('\n');
        return;
      case 'r':
        parts.push('\r');
        return;
      case 't':
        parts.push('\t');
        return;
      case 'u':
        parts.push(this.parseUnicodeEscape());
        return;
      default:
        this.fail('escape must be one of " \\ / b f n r t u', this.describePosition());
    }
  }

  /**
   * @returns {string}
   */
  parseUnicodeEscape() {
    const high = this.readHex4();
    if (high >= 0xdc00 && high <= 0xdfff) {
      this.fail(
        'string must not contain an unpaired low surrogate escape',
        `\\u${high.toString(16).padStart(4, '0')}`,
      );
    }
    if (high >= 0xd800 && high <= 0xdbff) {
      if (
        this.pos + 1 >= this.text.length ||
        this.text[this.pos] !== '\\' ||
        this.text[this.pos + 1] !== 'u'
      ) {
        this.fail(
          'high surrogate escape must be followed by a low surrogate escape',
          `\\u${high.toString(16).padStart(4, '0')}`,
        );
      }
      this.pos += 2;
      const low = this.readHex4();
      if (low < 0xdc00 || low > 0xdfff) {
        this.fail(
          'high surrogate escape must be followed by a low surrogate escape',
          `\\u${high.toString(16).padStart(4, '0')} then \\u${low.toString(16).padStart(4, '0')}`,
        );
      }
      return String.fromCodePoint(0x10000 + ((high - 0xd800) << 10) + (low - 0xdc00));
    }
    return String.fromCharCode(high);
  }

  /**
   * @returns {number}
   */
  readHex4() {
    if (this.pos + 4 > this.text.length) {
      this.fail('unicode escape must have four hexadecimal digits', 'end of input');
    }
    let value = 0;
    for (let index = 0; index < 4; index += 1) {
      const code = this.text.charCodeAt(this.pos + index);
      let digit = -1;
      if (code >= 0x30 && code <= 0x39) {
        digit = code - 0x30;
      } else if (code >= 0x41 && code <= 0x46) {
        digit = code - 0x37;
      } else if (code >= 0x61 && code <= 0x66) {
        digit = code - 0x57;
      }
      if (digit < 0) {
        this.fail('unicode escape must have four hexadecimal digits', this.describePosition());
      }
      value = value * 16 + digit;
    }
    this.pos += 4;
    return value;
  }

  /**
   * @param {number} depth
   * @returns {StrictJsonObject}
   */
  parseObject(depth) {
    this.pos += 1;
    /** @type {StrictJsonObject} */
    const object = {};
    /** @type {Set<string>} */
    const seenKeys = new Set();
    this.skipWhitespace();
    if (this.text[this.pos] === '}') {
      this.pos += 1;
      return object;
    }
    while (true) {
      this.skipWhitespace();
      if (this.text[this.pos] !== '"') {
        this.fail('object key must be a double-quoted string', this.describePosition());
      }
      const key = this.parseString();
      if (seenKeys.has(key)) {
        this.fail('object keys must be unique after string decoding', key);
      }
      seenKeys.add(key);
      this.skipWhitespace();
      if (this.text[this.pos] !== ':') {
        this.fail("expected ':' after object key", this.describePosition());
      }
      this.pos += 1;
      const value = this.parseValue(depth + 1);
      // defineProperty instead of raw assignment so "__proto__" remains ordinary own
      // data and never mutates the object prototype.
      Object.defineProperty(object, key, {
        value,
        enumerable: true,
        writable: true,
        configurable: true,
      });
      this.skipWhitespace();
      const next = this.text[this.pos];
      if (next === ',') {
        this.pos += 1;
        continue;
      }
      if (next === '}') {
        this.pos += 1;
        return object;
      }
      this.fail("expected ',' or '}' after object member", this.describePosition());
    }
  }

  /**
   * @param {number} depth
   * @returns {StrictJsonArray}
   */
  parseArray(depth) {
    this.pos += 1;
    /** @type {StrictJsonArray} */
    const array = [];
    this.skipWhitespace();
    if (this.text[this.pos] === ']') {
      this.pos += 1;
      return array;
    }
    while (true) {
      array.push(this.parseValue(depth + 1));
      this.skipWhitespace();
      const next = this.text[this.pos];
      if (next === ',') {
        this.pos += 1;
        continue;
      }
      if (next === ']') {
        this.pos += 1;
        return array;
      }
      this.fail("expected ',' or ']' after array element", this.describePosition());
    }
  }
}

/**
 * Parse exactly one strict JSON value from `text` for the given ingestion `stage`
 * ('manifest', 'lockfile', or 'rpc'). Trailing non-whitespace, a BOM prefix, comments,
 * duplicate object keys at any depth, unescaped C0 control characters in strings,
 * invalid escapes, unpaired surrogate escapes, and malformed numbers are all rejected
 * with a structured `SchemaError` (code `E_SCHEMA_INVALID`, stage `stage`). The result
 * is plain JSON data on `Object.prototype`-based ordinary objects; `__proto__`,
 * `constructor`, and `prototype` keys are ordinary own data. No `JSON.parse`, `eval`,
 * `Function`, or dynamic import is used.
 *
 * @param {string} text
 * @param {StrictJsonStage} stage
 * @returns {StrictJsonValue}
 */
export function parseStrictJson(text, stage) {
  if (!STAGES.has(stage)) {
    throw new TypeError(`unsupported strict JSON stage: ${String(stage)}`);
  }
  if (typeof text !== 'string') {
    throw schemaFail(stage, 'json', 'input must be a string', text);
  }
  if (text.charCodeAt(0) === 0xfeff) {
    throw schemaFail(
      stage,
      'json',
      'input must not begin with a byte order mark (U+FEFF)',
      '\uFEFF',
    );
  }
  const parser = new StrictJsonParser(text, stage);
  const value = parser.parseValue(1);
  parser.skipWhitespace();
  if (parser.pos !== text.length) {
    throw schemaFail(
      stage,
      'json',
      'input must contain exactly one JSON value with no trailing data',
      parser.describePosition(),
    );
  }
  return value;
}
