/**
 * Guest SDK declarative UI frame payload schema (`docs/guest-sdk-core.md` §9,
 * `docs/declarative-ui-spec.md` §3-§4).
 *
 * The guest emits validated declarative frames and never receives a raw terminal writer,
 * terminal handle, host DOM object, or ref. Only the closed node kinds, styles, and slots
 * are representable: unknown kinds, keys, or styles fail closed, control characters and
 * escapes are rejected before rendering, and nothing is normalized, stripped, or
 * repaired. Every validator takes plain data, returns a deeply frozen clone, never
 * mutates or freezes the caller's input. Guest SDK validation fails with a structured
 * `SchemaError` at stage `sdk`; the host render path uses the same closed grammar and
 * fails at stage `ui` without echoing raw frame text. Quota violations drop the frame
 * with the frozen wire code instead.
 */

import { deepFreeze } from '../manifest/canonical-json.mjs';
import { SchemaError, sdkFail, uiFail } from '../schema-error.mjs';
import { wireDenial } from './errors.mjs';
import {
  cloneSdkJsonValue,
  isPlainObject,
  jsonUtf8ByteLength,
  jsonValueUtf8ByteLength,
  readSdkPayloadObject,
  stringifySdkKey,
  utf8ByteLength,
} from './json-payload.mjs';

/**
 * @typedef {Object} ValidatedUiFrame
 * @property {string} slot
 * @property {number} revision
 * @property {Record<string, unknown>[]} nodes
 * @typedef {typeof sdkFail} UiFrameFail
 */

export const UI_SLOTS = Object.freeze(['statusline', 'widget', 'panel', 'notification']);
export const UI_NODE_KINDS = Object.freeze(['text', 'label', 'list', 'group', 'spacer']);
export const UI_STYLES = Object.freeze([
  'bold',
  'dim',
  'italic',
  'underline',
  'inverse',
  'warn',
  'ok',
  'bad',
]);

const UI_SLOT_SET = new Set(UI_SLOTS);
const UI_NODE_KIND_SET = new Set(UI_NODE_KINDS);
const UI_STYLE_SET = new Set(UI_STYLES);
const GROUP_DIRECTIONS = new Set(['row', 'column']);
const UI_FRAME_KEYS = new Set(['slot', 'revision', 'nodes']);
const TEXT_NODE_KEYS = new Set(['kind', 'text', 'style']);
const LABEL_NODE_KEYS = new Set(['kind', 'labelKey', 'values']);
const LIST_NODE_KEYS = new Set(['kind', 'items', 'maxItems']);
const GROUP_NODE_KEYS = new Set(['kind', 'children', 'direction']);
const SPACER_NODE_KEYS = new Set(['kind', 'size']);
const QUOTA_KEYS = new Set(['maxFrameBytes', 'maxHz', 'lastRevision', 'recentCommitTimestamps']);
const LABEL_KEY_PATTERN = /^[a-z][a-z0-9-]*(?:\.[a-z][a-z0-9-]*)*$/;
const MAX_TEXT_LENGTH = 4096;
const MAX_LIST_ITEMS = 64;
const MAX_SPACER_SIZE = 64;
const MAX_LABEL_KEY_LENGTH = 64;
const MAX_GROUP_DEPTH = 8;
const MAX_INPUT_DEPTH = 32;
const MAX_INPUT_ARRAY_ITEMS = 256;
const MAX_INPUT_VALUES = 2048;
const MAX_INPUT_STRING_BYTES = 65536;
// Explicit defense-in-depth set on top of the Unicode property check below:
// it additionally rejects U+2028/U+2029 (line/paragraph separators, which are
// not default-ignorable) and pins the historical boundary against runtime
// table drift.
const BIDI_OR_INVISIBLE_CODE_POINTS = new Set([
  0x00ad, 0x034f, 0x180e, 0x200b, 0x200c, 0x200d, 0x200e, 0x200f, 0x2028, 0x2029, 0x2060, 0x2061,
  0x2062, 0x2063, 0x2064, 0x206a, 0x206b, 0x206c, 0x206d, 0x206e, 0x206f, 0xfeff,
]);

// Unicode's Default_Ignorable_Code_Point property (the runtime's current
// Unicode tables): the complete default-ignorable direction/format control
// set, including U+061C ARABIC LETTER MARK and the invisible format, tag, and
// musical controls used for text spoofing. Ordinary whitespace is not
// default-ignorable and stays admissible.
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
 * Validate text that may reach a terminal or an interpolated label. C0/C1
 * controls include ESC, OSC, and DCS; explicit bidi controls and invisible
 * formatting characters are rejected rather than stripped or normalized. The
 * Unicode default-ignorable property rejects the full default-ignorable
 * direction/format control set (including U+061C ARABIC LETTER MARK).
 *
 * @param {string} text
 * @param {string} field
 * @param {UiFrameFail} fail
 */
function assertSafeUiText(text, field, fail) {
  if (DEFAULT_IGNORABLE_TEXT.test(text)) {
    throw fail(
      field,
      'must not contain control, escape, bidi, or invisible-formatting characters',
      text,
    );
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
      throw fail(
        field,
        'must not contain control, escape, bidi, or invisible-formatting characters',
        text,
      );
    }
  }
}

/**
 * Recursively apply the UI text boundary to every label value and record key.
 *
 * @param {unknown} value
 * @param {string} field
 * @param {UiFrameFail} fail
 */
function assertSafeLabelValues(value, field, fail) {
  if (typeof value === 'string') {
    assertSafeUiText(value, field, fail);
    return;
  }
  if (Array.isArray(value)) {
    for (let index = 0; index < value.length; index += 1) {
      assertSafeLabelValues(value[index], `${field}[${index}]`, fail);
    }
    return;
  }
  if (isPlainObject(value)) {
    for (const key of Object.keys(value)) {
      assertSafeUiText(key, `${field} key`, fail);
      assertSafeLabelValues(value[key], `${field}.${key}`, fail);
    }
  }
}

/**
 * Bound raw input structure before the first deep clone and measure the exact
 * serialized UTF-8 byte length of the input. This traversal uses property
 * descriptors only, never invokes accessors, and rejects oversized arrays,
 * excessive value counts, deep nesting, and large aggregate strings. Object
 * key bytes count toward the aggregate string resource budget: keys are part
 * of the serialized frame and were previously uncounted, which under-counted
 * the preflight. It is a resource preflight; the full closed JSON and node
 * validators still run afterward.
 *
 * The returned byte length is exactly the length `JSON.stringify` would
 * produce for the value in compact form (verified against the SDK serializer
 * by the test corpus), so a host guard can apply its frame byte quota before
 * cloning an over-limit frame.
 *
 * @param {unknown} value
 * @param {UiFrameFail} fail
 * @returns {number} exact serialized UTF-8 byte length of `value`
 */
function assertUiFrameInputBounded(value, fail) {
  const budget = { values: 0, stringBytes: 0 };
  /**
   * Visit one value under the structural budget and return its exact
   * serialized UTF-8 byte length.
   *
   * @param {unknown} item
   * @param {string} field
   * @param {number} depth
   * @returns {number}
   */
  function visit(item, field, depth) {
    if (depth > MAX_INPUT_DEPTH) {
      throw fail(field, `must nest at most ${MAX_INPUT_DEPTH} levels`, 'depth exceeded');
    }
    budget.values += 1;
    if (budget.values > MAX_INPUT_VALUES) {
      throw fail(field, `must contain at most ${MAX_INPUT_VALUES} JSON values`, 'value budget');
    }
    if (typeof item === 'string') {
      // The resource budget charges raw string bytes; the exact measurement
      // charges the JSON-escaped form the serializer would emit.
      budget.stringBytes += utf8ByteLength(item);
      if (budget.stringBytes > MAX_INPUT_STRING_BYTES) {
        throw fail(
          field,
          `must contain at most ${MAX_INPUT_STRING_BYTES} aggregate UTF-8 string bytes`,
          'string budget',
        );
      }
      return jsonValueUtf8ByteLength(item);
    }
    if (item === null || typeof item === 'boolean' || typeof item === 'number') {
      return jsonValueUtf8ByteLength(item);
    }
    if (Array.isArray(item)) {
      assertDenseCanonicalArray(item, field, fail);
      if (item.length > MAX_INPUT_ARRAY_ITEMS) {
        throw fail(field, `must contain at most ${MAX_INPUT_ARRAY_ITEMS} items`, item.length);
      }
      let bytes = 2; // '[' and ']'
      let first = true;
      for (let index = 0; index < item.length; index += 1) {
        if (!first) {
          bytes += 1; // ','
        }
        first = false;
        bytes += visit(item[index], `${field}[${index}]`, depth + 1);
      }
      return bytes;
    }
    if (!isPlainObject(item)) {
      throw fail(field, 'must contain only plain JSON data', item);
    }
    let bytes = 2; // '{' and '}'
    let first = true;
    for (const key of Reflect.ownKeys(item)) {
      if (typeof key === 'symbol') {
        throw fail(field, 'must not contain symbol-keyed properties', key);
      }
      const descriptor = Object.getOwnPropertyDescriptor(item, key);
      if (
        descriptor === undefined ||
        descriptor.get !== undefined ||
        descriptor.set !== undefined ||
        !descriptor.enumerable
      ) {
        throw fail(field, 'must contain only enumerable data properties', key);
      }
      // Key bytes count toward the aggregate string resource budget.
      budget.stringBytes += utf8ByteLength(key);
      if (budget.stringBytes > MAX_INPUT_STRING_BYTES) {
        throw fail(
          field,
          `must contain at most ${MAX_INPUT_STRING_BYTES} aggregate UTF-8 string bytes (keys included)`,
          'string budget',
        );
      }
      if (!first) {
        bytes += 1; // ','
      }
      first = false;
      bytes += jsonValueUtf8ByteLength(key) + 1; // '"key"' + ':'
      bytes += visit(descriptor.value, `${field}.${key}`, depth + 1);
    }
    return bytes;
  }
  return visit(value, 'ui frame', 1);
}

/**
 * @param {Record<string, unknown>} record
 * @param {Set<string>} allowedKeys
 * @param {string} field
 * @param {UiFrameFail} fail
 */
function checkClosedKeys(record, allowedKeys, field, fail) {
  for (const key of Object.keys(record)) {
    if (!allowedKeys.has(key)) {
      throw fail(`${field}.${key}`, 'is not a permitted field', key);
    }
  }
}

/**
 * @param {Record<string, unknown>} record
 * @param {Set<string>} requiredKeys
 * @param {string} field
 * @param {UiFrameFail} fail
 */
function checkRequiredKeys(record, requiredKeys, field, fail) {
  for (const key of requiredKeys) {
    if (!(key in record)) {
      throw fail(`${field}.${key}`, 'is required', undefined);
    }
  }
}

/**
 * @param {unknown} value
 * @param {string} field
 * @param {UiFrameFail} fail
 * @returns {number}
 */
function readPositiveInteger(value, field, fail) {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < 1) {
    throw fail(field, 'must be a positive integer', value);
  }
  return value;
}

/**
 * @param {unknown} value
 * @param {string} field
 * @param {number} min
 * @param {number} max
 * @param {UiFrameFail} fail
 * @returns {number}
 */
function readBoundedInteger(value, field, min, max, fail) {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < min || value > max) {
    throw fail(field, `must be an integer in [${min}, ${max}]`, value);
  }
  return value;
}

/**
 * @param {string} key
 * @returns {boolean}
 */
function isCanonicalArrayIndex(key) {
  if (key.length === 0) {
    return false;
  }
  const index = Number(key);
  return Number.isInteger(index) && index >= 0 && index < 2 ** 32 - 1 && String(index) === key;
}

/**
 * Reject sparse arrays, non-index own properties, symbol keys, accessors, and
 * non-enumerable properties so the rebuilt node arrays never silently drop part of the
 * caller's data. Mirrors the canonical array rules with the `sdk` stage.
 *
 * @param {unknown[]} value
 * @param {string} field
 * @param {UiFrameFail} fail
 * @returns {void}
 */
function assertDenseCanonicalArray(value, field, fail) {
  if (Object.getPrototypeOf(value) !== Array.prototype) {
    throw fail(field, 'must be a plain array with Array.prototype as its prototype', value);
  }
  let indexCount = 0;
  for (const key of Reflect.ownKeys(value)) {
    if (key === 'length') {
      continue;
    }
    if (typeof key === 'symbol') {
      throw fail(field, 'must not contain symbol-keyed properties', key);
    }
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (descriptor === undefined) {
      throw fail(field, 'own property must have a descriptor', key);
    }
    if (descriptor.get !== undefined || descriptor.set !== undefined) {
      throw fail(
        field,
        `property ${stringifySdkKey(key)} must be a data property, not an accessor`,
        key,
      );
    }
    if (!descriptor.enumerable) {
      throw fail(field, `property ${stringifySdkKey(key)} must be enumerable`, key);
    }
    if (!isCanonicalArrayIndex(key)) {
      throw fail(field, `must not have the non-index own property ${stringifySdkKey(key)}`, key);
    }
    indexCount += 1;
  }
  if (indexCount !== value.length) {
    throw fail(
      field,
      `must be a dense array of ${value.length} elements`,
      `${indexCount} index properties present`,
    );
  }
}

/**
 * Validate one dense array of nodes at the given group nesting depth. Returns a fresh
 * array of freshly built nodes; the caller's array is neither mutated nor frozen.
 *
 * @param {unknown} value
 * @param {string} field
 * @param {number} groupDepth
 * @param {UiFrameFail} fail
 * @returns {Record<string, unknown>[]}
 */
function readNodeArray(value, field, groupDepth, fail) {
  if (!Array.isArray(value)) {
    throw fail(field, 'must be a dense array of nodes', value);
  }
  assertDenseCanonicalArray(value, field, fail);
  return value.map((node, index) => readNode(node, `${field}[${index}]`, groupDepth, fail));
}

/**
 * Validate one optional style list: unique members of the closed style enum.
 *
 * @param {unknown} value
 * @param {string} field
 * @param {UiFrameFail} fail
 * @returns {string[]}
 */
function readStyleList(value, field, fail) {
  if (!Array.isArray(value)) {
    throw fail(field, 'must be an array of style names', value);
  }
  assertDenseCanonicalArray(value, field, fail);
  /** @type {string[]} */
  const styles = [];
  const seen = new Set();
  for (const style of value) {
    if (typeof style !== 'string' || !UI_STYLE_SET.has(style)) {
      throw fail(`${field} entry`, `must be one of: ${UI_STYLES.join(', ')}`, style);
    }
    if (seen.has(style)) {
      throw fail(`${field} entry`, 'must not repeat a style', style);
    }
    seen.add(style);
    styles.push(style);
  }
  return styles;
}

/**
 * Validate one `text` node: bounded text with no C0 control characters, carriage
 * returns, line feeds, or escape characters.
 *
 * @param {Record<string, unknown>} value
 * @param {string} field
 * @param {UiFrameFail} fail
 * @returns {Record<string, unknown>}
 */
function readTextNode(value, field, fail) {
  checkClosedKeys(value, TEXT_NODE_KEYS, field, fail);
  checkRequiredKeys(value, new Set(['kind', 'text']), field, fail);
  const text = value.text;
  if (typeof text !== 'string' || text.length < 1 || utf8ByteLength(text) > MAX_TEXT_LENGTH) {
    throw fail(`${field}.text`, `must be a string of 1-${MAX_TEXT_LENGTH} UTF-8 bytes`, text);
  }
  assertSafeUiText(text, `${field}.text`, fail);
  /** @type {Record<string, unknown>} */
  const node = { kind: 'text', text };
  if ('style' in value) {
    node.style = readStyleList(value.style, `${field}.style`, fail);
  }
  return node;
}

/**
 * Validate one `label` node: a translation key of lowercase dot-separated identifier
 * segments and a plain JSON record of values. The values record is cloned and frozen so
 * the frame owns its data.
 *
 * @param {Record<string, unknown>} value
 * @param {string} field
 * @param {UiFrameFail} fail
 * @returns {Record<string, unknown>}
 */
function readLabelNode(value, field, fail) {
  checkClosedKeys(value, LABEL_NODE_KEYS, field, fail);
  checkRequiredKeys(value, LABEL_NODE_KEYS, field, fail);
  const labelKey = value.labelKey;
  if (
    typeof labelKey !== 'string' ||
    labelKey.length < 1 ||
    labelKey.length > MAX_LABEL_KEY_LENGTH ||
    !LABEL_KEY_PATTERN.test(labelKey)
  ) {
    throw fail(
      `${field}.labelKey`,
      `must be 1-${MAX_LABEL_KEY_LENGTH} lowercase dot-separated identifier segments`,
      labelKey,
    );
  }
  const values = value.values;
  if (!isPlainObject(values)) {
    throw fail(`${field}.values`, 'must be a plain JSON record', values);
  }
  assertSafeLabelValues(values, `${field}.values`, fail);
  return {
    kind: 'label',
    labelKey,
    values: /** @type {Record<string, unknown>} */ (
      deepFreeze(cloneSdkJsonValue(values, `${field}.values`))
    ),
  };
}

/**
 * Validate one `list` node: a dense array of `text` nodes bounded by `maxItems`. An
 * `items` array longer than `maxItems` is rejected, never truncated.
 *
 * @param {Record<string, unknown>} value
 * @param {string} field
 * @param {number} groupDepth
 * @param {UiFrameFail} fail
 * @returns {Record<string, unknown>}
 */
function readListNode(value, field, groupDepth, fail) {
  checkClosedKeys(value, LIST_NODE_KEYS, field, fail);
  checkRequiredKeys(value, LIST_NODE_KEYS, field, fail);
  const maxItems = readBoundedInteger(value.maxItems, `${field}.maxItems`, 1, MAX_LIST_ITEMS, fail);
  const nodes = readNodeArray(value.items, `${field}.items`, groupDepth, fail);
  for (const node of nodes) {
    if (node.kind !== 'text') {
      throw fail(`${field}.items`, 'must contain only text nodes', node.kind);
    }
  }
  if (nodes.length > maxItems) {
    throw fail(`${field}.items`, `must contain at most ${maxItems} items`, `${nodes.length} items`);
  }
  return { kind: 'list', items: nodes, maxItems };
}

/**
 * Validate one `group` node: a dense children array with a fixed direction. Nested
 * groups are allowed up to depth 8.
 *
 * @param {Record<string, unknown>} value
 * @param {string} field
 * @param {number} groupDepth
 * @param {UiFrameFail} fail
 * @returns {Record<string, unknown>}
 */
function readGroupNode(value, field, groupDepth, fail) {
  const nextDepth = groupDepth + 1;
  if (nextDepth > MAX_GROUP_DEPTH) {
    throw fail(
      `${field}.kind`,
      `must nest groups at most ${MAX_GROUP_DEPTH} deep`,
      `group at depth ${nextDepth}`,
    );
  }
  checkClosedKeys(value, GROUP_NODE_KEYS, field, fail);
  checkRequiredKeys(value, GROUP_NODE_KEYS, field, fail);
  const direction = value.direction;
  if (typeof direction !== 'string' || !GROUP_DIRECTIONS.has(direction)) {
    throw fail(`${field}.direction`, 'must be one of: row, column', direction);
  }
  const children = readNodeArray(value.children, `${field}.children`, nextDepth, fail);
  return { kind: 'group', children, direction };
}

/**
 * Validate one `spacer` node.
 *
 * @param {Record<string, unknown>} value
 * @param {string} field
 * @param {UiFrameFail} fail
 * @returns {Record<string, unknown>}
 */
function readSpacerNode(value, field, fail) {
  checkClosedKeys(value, SPACER_NODE_KEYS, field, fail);
  checkRequiredKeys(value, SPACER_NODE_KEYS, field, fail);
  const size = readBoundedInteger(value.size, `${field}.size`, 1, MAX_SPACER_SIZE, fail);
  return { kind: 'spacer', size };
}

/**
 * Validate one UI node of the closed kind set. Unknown kinds and unknown per-kind keys
 * fail closed; each node object is rebuilt fresh in canonical field order.
 *
 * @param {unknown} value
 * @param {string} field
 * @param {number} groupDepth
 * @param {UiFrameFail} fail
 * @returns {Record<string, unknown>}
 */
function readNode(value, field, groupDepth, fail) {
  if (!isPlainObject(value)) {
    throw fail(field, 'must be a plain node object', value);
  }
  const kind = value.kind;
  if (typeof kind !== 'string' || !UI_NODE_KIND_SET.has(kind)) {
    throw fail(`${field}.kind`, `must be one of: ${UI_NODE_KINDS.join(', ')}`, kind);
  }
  switch (kind) {
    case 'text':
      return readTextNode(value, field, fail);
    case 'label':
      return readLabelNode(value, field, fail);
    case 'list':
      return readListNode(value, field, groupDepth, fail);
    case 'group':
      return readGroupNode(value, field, groupDepth, fail);
    case 'spacer':
      return readSpacerNode(value, field, fail);
    default:
      throw fail(`${field}.kind`, `must be one of: ${UI_NODE_KINDS.join(', ')}`, kind);
  }
}

/**
 * Host-stage failure builder. The UI stage is a validator stage, not a wire
 * denial. Host diagnostics deliberately name the field and expectation only and
 * never echo frame text, so a rejected frame cannot leak raw node content into
 * an error record.
 *
 * @param {string} field
 * @param {string} expectation
 * @param {unknown} _actual
 * @returns {SchemaError}
 */
function hostUiFrameFail(field, expectation, _actual) {
  void _actual;
  return uiFail(field, expectation, 'invalid frame content');
}

/**
 * Validate one UI frame commit payload at the requested layer stage: a closed
 * slot, a positive per-slot revision, and a dense node tree of closed node
 * kinds. Strictly increasing revisions are the caller's job. Returns a deeply
 * frozen clone in canonical field order; the frame is never repaired.
 *
 * @param {unknown} value
 * @param {'sdk' | 'ui'} stage
 * @returns {ValidatedUiFrame}
 */
function validateUiFrameAtStage(value, stage) {
  const fail = stage === 'ui' ? hostUiFrameFail : sdkFail;
  assertUiFrameInputBounded(value, fail);
  /** @type {Record<string, unknown>} */
  let frame;
  try {
    frame = readSdkPayloadObject(value, 'ui frame');
  } catch (error) {
    if (stage === 'ui' && error instanceof SchemaError) {
      throw hostUiFrameFail('ui frame', 'must contain only plain JSON data', 'invalid payload');
    }
    throw error;
  }
  checkClosedKeys(frame, UI_FRAME_KEYS, 'ui frame', fail);
  checkRequiredKeys(frame, UI_FRAME_KEYS, 'ui frame', fail);

  const slot = frame.slot;
  if (typeof slot !== 'string' || !UI_SLOT_SET.has(slot)) {
    throw fail('slot', `must be one of: ${UI_SLOTS.join(', ')}`, slot);
  }
  const revision = readPositiveInteger(frame.revision, 'revision', fail);
  const nodes = readNodeArray(frame.nodes, 'nodes', 0, fail);

  /** @type {ValidatedUiFrame} */
  const validated = { slot, revision, nodes };
  return /** @type {ValidatedUiFrame} */ (deepFreeze(validated));
}

/**
 * Validate one guest SDK UI frame commit payload. Every failure is a
 * structured `SchemaError` at stage `sdk`.
 *
 * @param {unknown} value
 * @returns {ValidatedUiFrame}
 */
export function validateUiFrame(value) {
  return validateUiFrameAtStage(value, 'sdk');
}

/**
 * Validate one frame on the host render path. Every structural failure is a
 * structured `SchemaError` at stage `ui` and carries no raw frame text.
 *
 * @param {unknown} value
 * @returns {ValidatedUiFrame}
 */
export function validateUiFrameForHost(value) {
  return validateUiFrameAtStage(value, 'ui');
}

/**
 * Measure the exact serialized UTF-8 byte length of one UI frame input on the
 * host render path, after the bounded structural preflight (object keys
 * included) and before any deep clone or grammar validation. Structural
 * violations are stage-`ui` schema failures that carry no raw frame text.
 * This lets the host guard apply its frame byte quota before it clones an
 * over-limit frame.
 *
 * @param {unknown} value
 * @returns {number} exact serialized UTF-8 byte length of `value`
 */
export function measureUiFrameInputBytesForHost(value) {
  return assertUiFrameInputBounded(value, hostUiFrameFail);
}

/**
 * Apply the frame quotas of `docs/declarative-ui-spec.md` §4. A serialized frame larger
 * than `maxFrameBytes`, a revision not strictly above `lastRevision`, and commits
 * reaching `maxHz` are each an `E_RATE_LIMITED` quota failure at stage `sdk`: the frame
 * is dropped, never repaired, and quota accounting stays with the caller (the
 * recent-commit list is read, never mutated). Malformed frames or quota parameters are
 * validator failures instead of quota drops.
 *
 * @param {unknown} frame
 * @param {unknown} quotas
 * @returns {void}
 */
export function assertUiFrameQuotas(frame, quotas) {
  assertUiFrameInputBounded(frame, sdkFail);
  const validatedFrame = readSdkPayloadObject(frame, 'frame');
  const validatedQuotas = readSdkPayloadObject(quotas, 'quotas');
  checkClosedKeys(validatedQuotas, QUOTA_KEYS, 'quotas', sdkFail);
  checkRequiredKeys(validatedQuotas, QUOTA_KEYS, 'quotas', sdkFail);
  const maxFrameBytes = readPositiveInteger(
    validatedQuotas.maxFrameBytes,
    'quotas.maxFrameBytes',
    sdkFail,
  );
  const maxHz = readPositiveInteger(validatedQuotas.maxHz, 'quotas.maxHz', sdkFail);
  const lastRevision = validatedQuotas.lastRevision;
  if (typeof lastRevision !== 'number' || !Number.isInteger(lastRevision) || lastRevision < 0) {
    throw sdkFail('quotas.lastRevision', 'must be a non-negative integer revision', lastRevision);
  }
  const recentCommitTimestamps = validatedQuotas.recentCommitTimestamps;
  if (!Array.isArray(recentCommitTimestamps)) {
    throw sdkFail(
      'quotas.recentCommitTimestamps',
      'must be an array of recent commit timestamps',
      recentCommitTimestamps,
    );
  }

  // Serialized size in UTF-8 bytes, matching the kv budget measure of this phase.
  const serializedSize = jsonUtf8ByteLength(validatedFrame, 'frame');
  if (serializedSize > maxFrameBytes) {
    throw wireDenial(
      'E_RATE_LIMITED',
      'ui.maxFrameBytes',
      'serialized frame is over the byte bound',
      `${serializedSize} UTF-8 bytes against a ${maxFrameBytes} bound`,
    );
  }
  const revision = validatedFrame.revision;
  if (typeof revision !== 'number' || !Number.isInteger(revision) || revision < 1) {
    throw sdkFail('frame.revision', 'must be a positive integer', revision);
  }
  if (revision <= lastRevision) {
    throw wireDenial(
      'E_RATE_LIMITED',
      'ui.revision',
      'revision is not strictly above the last committed revision',
      `revision ${revision} against last committed ${lastRevision}`,
    );
  }
  if (recentCommitTimestamps.length >= maxHz) {
    throw wireDenial(
      'E_RATE_LIMITED',
      'ui.maxHz',
      'commit rate reached for the current window',
      `${recentCommitTimestamps.length} recent commits against a rate of ${maxHz}`,
    );
  }
}
