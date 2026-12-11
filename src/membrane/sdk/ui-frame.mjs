/**
 * Guest SDK declarative UI frame payload schema (`docs/guest-sdk-core.md` §9,
 * `docs/declarative-ui-spec.md` §3-§4).
 *
 * The guest emits validated declarative frames and never receives a raw terminal writer,
 * terminal handle, host DOM object, or ref. Only the closed node kinds, styles, and slots
 * are representable: unknown kinds, keys, or styles fail closed, control characters and
 * escapes are rejected before rendering, and nothing is normalized, stripped, or
 * repaired. Every validator takes plain data, returns a deeply frozen clone, never
 * mutates or freezes the caller's input, and fails with a structured `SchemaError` at
 * stage `sdk`. Quota violations drop the frame with the frozen wire code instead.
 */

import { deepFreeze } from '../manifest/canonical-json.mjs';
import { sdkFail } from '../schema-error.mjs';
import { cloneSdkJsonValue } from './fetch-proxy.mjs';
import { wireDenial } from './errors.mjs';

/**
 * @typedef {Object} ValidatedUiFrame
 * @property {string} slot
 * @property {number} revision
 * @property {Record<string, unknown>[]} nodes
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

/**
 * @param {unknown} value
 * @returns {value is Record<string, unknown>}
 */
function isPlainObject(value) {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return false;
  }
  return Object.getPrototypeOf(value) === Object.prototype;
}

/**
 * @param {Record<string, unknown>} record
 * @param {Set<string>} allowedKeys
 * @param {string} field
 */
function checkClosedKeys(record, allowedKeys, field) {
  for (const key of Object.keys(record)) {
    if (!allowedKeys.has(key)) {
      throw sdkFail(`${field}.${key}`, 'is not a permitted field', key);
    }
  }
}

/**
 * @param {Record<string, unknown>} record
 * @param {Set<string>} requiredKeys
 * @param {string} field
 */
function checkRequiredKeys(record, requiredKeys, field) {
  for (const key of requiredKeys) {
    if (!(key in record)) {
      throw sdkFail(`${field}.${key}`, 'is required', undefined);
    }
  }
}

/**
 * @param {unknown} value
 * @param {string} field
 * @returns {number}
 */
function readPositiveInteger(value, field) {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < 1) {
    throw sdkFail(field, 'must be a positive integer', value);
  }
  return value;
}

/**
 * @param {unknown} value
 * @param {string} field
 * @param {number} min
 * @param {number} max
 * @returns {number}
 */
function readBoundedInteger(value, field, min, max) {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < min || value > max) {
    throw sdkFail(field, `must be an integer in [${min}, ${max}]`, value);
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
 * @returns {void}
 */
function assertDenseCanonicalArray(value, field) {
  if (Object.getPrototypeOf(value) !== Array.prototype) {
    throw sdkFail(field, 'must be a plain array with Array.prototype as its prototype', value);
  }
  let indexCount = 0;
  for (const key of Reflect.ownKeys(value)) {
    if (key === 'length') {
      continue;
    }
    if (typeof key === 'symbol') {
      throw sdkFail(field, 'must not contain symbol-keyed properties', key);
    }
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (descriptor === undefined) {
      throw sdkFail(field, 'own property must have a descriptor', key);
    }
    if (descriptor.get !== undefined || descriptor.set !== undefined) {
      throw sdkFail(
        field,
        `property ${JSON.stringify(key)} must be a data property, not an accessor`,
        key,
      );
    }
    if (!descriptor.enumerable) {
      throw sdkFail(field, `property ${JSON.stringify(key)} must be enumerable`, key);
    }
    if (!isCanonicalArrayIndex(key)) {
      throw sdkFail(field, `must not have the non-index own property ${JSON.stringify(key)}`, key);
    }
    indexCount += 1;
  }
  if (indexCount !== value.length) {
    throw sdkFail(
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
 * @returns {Record<string, unknown>[]}
 */
function readNodeArray(value, field, groupDepth) {
  if (!Array.isArray(value)) {
    throw sdkFail(field, 'must be a dense array of nodes', value);
  }
  assertDenseCanonicalArray(value, field);
  return value.map((node, index) => readNode(node, `${field}[${index}]`, groupDepth));
}

/**
 * Validate one optional style list: unique members of the closed style enum.
 *
 * @param {unknown} value
 * @param {string} field
 * @returns {string[]}
 */
function readStyleList(value, field) {
  if (!Array.isArray(value)) {
    throw sdkFail(field, 'must be an array of style names', value);
  }
  assertDenseCanonicalArray(value, field);
  /** @type {string[]} */
  const styles = [];
  const seen = new Set();
  for (const style of value) {
    if (typeof style !== 'string' || !UI_STYLE_SET.has(style)) {
      throw sdkFail(`${field} entry`, `must be one of: ${UI_STYLES.join(', ')}`, style);
    }
    if (seen.has(style)) {
      throw sdkFail(`${field} entry`, 'must not repeat a style', style);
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
 * @returns {Record<string, unknown>}
 */
function readTextNode(value, field) {
  checkClosedKeys(value, TEXT_NODE_KEYS, field);
  checkRequiredKeys(value, new Set(['kind', 'text']), field);
  const text = value.text;
  if (typeof text !== 'string' || text.length < 1 || text.length > MAX_TEXT_LENGTH) {
    throw sdkFail(`${field}.text`, `must be a string of 1-${MAX_TEXT_LENGTH} characters`, text);
  }
  for (let index = 0; index < text.length; index += 1) {
    if (text.charCodeAt(index) <= 0x1f) {
      throw sdkFail(
        `${field}.text`,
        'must not contain control characters, line breaks, or escape characters',
        text,
      );
    }
  }
  /** @type {Record<string, unknown>} */
  const node = { kind: 'text', text };
  if ('style' in value) {
    node.style = readStyleList(value.style, `${field}.style`);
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
 * @returns {Record<string, unknown>}
 */
function readLabelNode(value, field) {
  checkClosedKeys(value, LABEL_NODE_KEYS, field);
  checkRequiredKeys(value, LABEL_NODE_KEYS, field);
  const labelKey = value.labelKey;
  if (
    typeof labelKey !== 'string' ||
    labelKey.length < 1 ||
    labelKey.length > MAX_LABEL_KEY_LENGTH ||
    !LABEL_KEY_PATTERN.test(labelKey)
  ) {
    throw sdkFail(
      `${field}.labelKey`,
      `must be 1-${MAX_LABEL_KEY_LENGTH} lowercase dot-separated identifier segments`,
      labelKey,
    );
  }
  const values = value.values;
  if (!isPlainObject(values)) {
    throw sdkFail(`${field}.values`, 'must be a plain JSON record', values);
  }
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
 * @returns {Record<string, unknown>}
 */
function readListNode(value, field, groupDepth) {
  checkClosedKeys(value, LIST_NODE_KEYS, field);
  checkRequiredKeys(value, LIST_NODE_KEYS, field);
  const maxItems = readBoundedInteger(value.maxItems, `${field}.maxItems`, 1, MAX_LIST_ITEMS);
  const nodes = readNodeArray(value.items, `${field}.items`, groupDepth);
  for (const node of nodes) {
    if (node.kind !== 'text') {
      throw sdkFail(`${field}.items`, 'must contain only text nodes', node.kind);
    }
  }
  if (nodes.length > maxItems) {
    throw sdkFail(
      `${field}.items`,
      `must contain at most ${maxItems} items`,
      `${nodes.length} items`,
    );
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
 * @returns {Record<string, unknown>}
 */
function readGroupNode(value, field, groupDepth) {
  const nextDepth = groupDepth + 1;
  if (nextDepth > MAX_GROUP_DEPTH) {
    throw sdkFail(
      `${field}.kind`,
      `must nest groups at most ${MAX_GROUP_DEPTH} deep`,
      `group at depth ${nextDepth}`,
    );
  }
  checkClosedKeys(value, GROUP_NODE_KEYS, field);
  checkRequiredKeys(value, GROUP_NODE_KEYS, field);
  const direction = value.direction;
  if (typeof direction !== 'string' || !GROUP_DIRECTIONS.has(direction)) {
    throw sdkFail(`${field}.direction`, 'must be one of: row, column', direction);
  }
  const children = readNodeArray(value.children, `${field}.children`, nextDepth);
  return { kind: 'group', children, direction };
}

/**
 * Validate one `spacer` node.
 *
 * @param {Record<string, unknown>} value
 * @param {string} field
 * @returns {Record<string, unknown>}
 */
function readSpacerNode(value, field) {
  checkClosedKeys(value, SPACER_NODE_KEYS, field);
  checkRequiredKeys(value, SPACER_NODE_KEYS, field);
  const size = readBoundedInteger(value.size, `${field}.size`, 1, MAX_SPACER_SIZE);
  return { kind: 'spacer', size };
}

/**
 * Validate one UI node of the closed kind set. Unknown kinds and unknown per-kind keys
 * fail closed; each node object is rebuilt fresh in canonical field order.
 *
 * @param {unknown} value
 * @param {string} field
 * @param {number} groupDepth
 * @returns {Record<string, unknown>}
 */
function readNode(value, field, groupDepth) {
  if (!isPlainObject(value)) {
    throw sdkFail(field, 'must be a plain node object', value);
  }
  const kind = value.kind;
  if (typeof kind !== 'string' || !UI_NODE_KIND_SET.has(kind)) {
    throw sdkFail(`${field}.kind`, `must be one of: ${UI_NODE_KINDS.join(', ')}`, kind);
  }
  switch (kind) {
    case 'text':
      return readTextNode(value, field);
    case 'label':
      return readLabelNode(value, field);
    case 'list':
      return readListNode(value, field, groupDepth);
    case 'group':
      return readGroupNode(value, field, groupDepth);
    case 'spacer':
      return readSpacerNode(value, field);
    default:
      throw sdkFail(`${field}.kind`, `must be one of: ${UI_NODE_KINDS.join(', ')}`, kind);
  }
}

/**
 * Validate one UI frame commit payload: a closed slot, a positive per-slot revision, and
 * a dense node tree of closed node kinds. Strictly increasing revisions are the
 * caller's job. Returns a deeply frozen clone in canonical field order; the frame is
 * never repaired.
 *
 * @param {unknown} value
 * @returns {ValidatedUiFrame}
 */
export function validateUiFrame(value) {
  if (!isPlainObject(value)) {
    throw sdkFail('ui frame', 'must be a plain object', value);
  }
  checkClosedKeys(value, UI_FRAME_KEYS, 'ui frame');
  checkRequiredKeys(value, UI_FRAME_KEYS, 'ui frame');

  const slot = value.slot;
  if (typeof slot !== 'string' || !UI_SLOT_SET.has(slot)) {
    throw sdkFail('slot', `must be one of: ${UI_SLOTS.join(', ')}`, slot);
  }
  const revision = readPositiveInteger(value.revision, 'revision');
  const nodes = readNodeArray(value.nodes, 'nodes', 0);

  /** @type {ValidatedUiFrame} */
  const frame = { slot, revision, nodes };
  return /** @type {ValidatedUiFrame} */ (deepFreeze(frame));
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
  if (!isPlainObject(frame)) {
    throw sdkFail('frame', 'must be a validated ui frame object', frame);
  }
  if (!isPlainObject(quotas)) {
    throw sdkFail('quotas', 'must be a plain quota record', quotas);
  }
  checkClosedKeys(quotas, QUOTA_KEYS, 'quotas');
  checkRequiredKeys(quotas, QUOTA_KEYS, 'quotas');
  const maxFrameBytes = readPositiveInteger(quotas.maxFrameBytes, 'quotas.maxFrameBytes');
  const maxHz = readPositiveInteger(quotas.maxHz, 'quotas.maxHz');
  const lastRevision = quotas.lastRevision;
  if (typeof lastRevision !== 'number' || !Number.isInteger(lastRevision) || lastRevision < 0) {
    throw sdkFail('quotas.lastRevision', 'must be a non-negative integer revision', lastRevision);
  }
  const recentCommitTimestamps = quotas.recentCommitTimestamps;
  if (!Array.isArray(recentCommitTimestamps)) {
    throw sdkFail(
      'quotas.recentCommitTimestamps',
      'must be an array of recent commit timestamps',
      recentCommitTimestamps,
    );
  }

  // Serialized size in UTF-16 code units, matching the kv budget measure of this phase.
  const serializedSize = JSON.stringify(frame).length;
  if (serializedSize > maxFrameBytes) {
    throw wireDenial(
      'E_RATE_LIMITED',
      'ui.maxFrameBytes',
      'serialized frame is over the byte bound',
      `${serializedSize} code units against a ${maxFrameBytes} bound`,
    );
  }
  const revision = frame.revision;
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
