/**
 * Pure quarantine store schema and content-identity operations for
 * `membrane.quarantine.v1` (`docs/trace-quarantine-cli-spec.md` §3,
 * ADR 0007).
 *
 * This module has no IO: text/objects in, frozen canonical values or text out.
 * File access, the replacement mutex, and the atomic replacement recipe live in
 * `quarantine-io.mjs`; the CLI adapter lives in `scripts/cli/membrane.mjs`.
 *
 * The store is wrapper-owned trusted configuration. Its identity is the approved
 * content identity shared with the lockfile: `pluginId`, `version`, `tier`, the
 * three digests, and `hostContracts`. `approvalId` is deliberately not stored
 * and not part of the match, so re-approving identical content cannot silently
 * clear an operator quarantine. Entries are ordered by `pluginId@version` using
 * the lockfile key grammar; duplicate content identities are rejected. A
 * different content identity under the same `pluginId@version` is a separate
 * quarantine entry and is never collapsed.
 */

import { parseStrictJson } from '../json/strict-json.mjs';
import {
  canonicalJsonStringify,
  cloneJsonValue,
  deepFreeze,
  isPlainObject,
} from '../manifest/canonical-json.mjs';
import {
  validateHostContracts,
  validateIdentifier,
  validateSha256Literal,
  validateStrictSemver,
  validateTier,
} from '../manifest/manifest-schema.mjs';
import { schemaFail, SchemaError } from '../schema-error.mjs';

/** The frozen quarantine store schema literal. */
export const QUARANTINE_STORE_SCHEMA = 'membrane.quarantine.v1';

/** @typedef {number} QuarantineTier */

/**
 * @typedef {Object} QuarantineEntry
 * @property {string} pluginId
 * @property {string} version
 * @property {QuarantineTier} tier
 * @property {string} entrySha256
 * @property {string} manifestSha256
 * @property {string} capabilitiesSha256
 * @property {Record<string, string>} hostContracts
 * @property {string} reason
 * @property {string} quarantinedAtUtc
 */

/**
 * @typedef {Object} QuarantineStore
 * @property {'membrane.quarantine.v1'} schema
 * @property {readonly QuarantineEntry[]} entries
 */

/**
 * The seven identity fields compared exactly by admission and release. Reason
 * and `quarantinedAtUtc` are operator metadata, not identity: refreshing a
 * quarantine replaces the metadata while preserving the identity, and release
 * matches on the identity alone.
 *
 * @typedef {Object} QuarantineIdentity
 * @property {string} pluginId
 * @property {string} version
 * @property {QuarantineTier} tier
 * @property {string} entrySha256
 * @property {string} manifestSha256
 * @property {string} capabilitiesSha256
 * @property {Record<string, string>} hostContracts
 */

const QUARANTINE_TOP_LEVEL_KEYS = new Set(['schema', 'entries']);
const QUARANTINE_ENTRY_KEYS = new Set([
  'pluginId',
  'version',
  'tier',
  'entrySha256',
  'manifestSha256',
  'capabilitiesSha256',
  'hostContracts',
  'reason',
  'quarantinedAtUtc',
]);
const REASON_MIN_LENGTH = 1;
const REASON_MAX_LENGTH = 256;
const ISO_DATE_TIME_FULL_PATTERN =
  /^(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?([Zz]|[+-]\d{2}:\d{2})$/;
const MONTH_DAYS = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];

/**
 * @param {number} year
 * @param {number} month
 * @returns {number}
 */
function daysInMonth(year, month) {
  if (month === 2) {
    const leap = (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
    return leap ? 29 : 28;
  }
  return MONTH_DAYS[month - 1];
}

/**
 * Validate a reason: 1–256 characters, no line breaks or control characters,
 * stored verbatim. Unicode line separators are rejected as line breaks.
 *
 * @param {unknown} value
 * @returns {string}
 */
function validateReason(value) {
  if (
    typeof value !== 'string' ||
    value.length < REASON_MIN_LENGTH ||
    value.length > REASON_MAX_LENGTH
  ) {
    throw schemaFail(
      'lockfile',
      'entry.reason',
      `must be a single-line string of ${REASON_MIN_LENGTH}-${REASON_MAX_LENGTH} characters`,
      value,
    );
  }
  if (hasControlCharacters(value)) {
    throw schemaFail(
      'lockfile',
      'entry.reason',
      'must not contain control characters or line breaks',
      value,
    );
  }
  return value;
}

/**
 * C0/C1 controls, DEL, and the Unicode line separators are rejected in reasons.
 *
 * @param {string} value
 * @returns {boolean}
 */
function hasControlCharacters(value) {
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index);
    if (code <= 0x1f || (code >= 0x7f && code <= 0x9f) || code === 0x2028 || code === 0x2029) {
      return true;
    }
  }
  return false;
}

/**
 * Validate a wrapper-clock ISO-8601 date-time with an explicit UTC offset.
 * Calendar fields are checked against the real month lengths (including leap
 * years) and the offset against a real day, so rolled-over dates such as
 * 2026-02-30 are rejected rather than normalized.
 *
 * @param {unknown} value
 * @returns {string}
 */
function validateQuarantinedAtUtc(value) {
  if (typeof value !== 'string') {
    throw schemaFail(
      'lockfile',
      'entry.quarantinedAtUtc',
      'must be an ISO-8601 date-time string',
      value,
    );
  }
  const match = ISO_DATE_TIME_FULL_PATTERN.exec(value);
  if (match === null) {
    throw schemaFail(
      'lockfile',
      'entry.quarantinedAtUtc',
      'must be a valid ISO-8601 date-time with a Z or ±hh:mm offset',
      value,
    );
  }
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  const second = Number(match[6]);
  const fraction = match[7] ?? '';
  const offset = match[8];

  if (month < 1 || month > 12) {
    throw schemaFail('lockfile', 'entry.quarantinedAtUtc', 'month must be 01-12', value);
  }
  if (day < 1 || day > daysInMonth(year, month)) {
    throw schemaFail('lockfile', 'entry.quarantinedAtUtc', 'day is not valid for the month', value);
  }
  if (hour > 23 || minute > 59 || second > 59) {
    throw schemaFail(
      'lockfile',
      'entry.quarantinedAtUtc',
      'time fields must be 00-23, 00-59, 00-59',
      value,
    );
  }

  let offsetMinutes = 0;
  if (offset !== 'Z' && offset !== 'z') {
    const offsetMatch = /^([+-])(\d{2}):(\d{2})$/.exec(offset);
    if (offsetMatch === null) {
      throw schemaFail('lockfile', 'entry.quarantinedAtUtc', 'offset must be Z or ±hh:mm', value);
    }
    const offsetHours = Number(offsetMatch[2]);
    const offsetMins = Number(offsetMatch[3]);
    if (offsetHours > 23 || offsetMins > 59) {
      throw schemaFail('lockfile', 'entry.quarantinedAtUtc', 'offset must be within ±23:59', value);
    }
    offsetMinutes = (offsetHours * 60 + offsetMins) * (offsetMatch[1] === '-' ? -1 : 1);
  }

  // Build the wall-clock instant without Date.UTC's 0-99 year remapping and
  // without trusting Date.parse to normalize an invalid calendar date.
  const wallClock = new Date(0);
  wallClock.setUTCFullYear(year, month - 1, day);
  wallClock.setUTCHours(hour, minute, second, Number(fraction.padEnd(3, '0').slice(0, 3)));
  if (
    wallClock.getUTCFullYear() !== year ||
    wallClock.getUTCMonth() !== month - 1 ||
    wallClock.getUTCDate() !== day ||
    wallClock.getUTCHours() !== hour ||
    wallClock.getUTCMinutes() !== minute ||
    wallClock.getUTCSeconds() !== second
  ) {
    throw schemaFail(
      'lockfile',
      'entry.quarantinedAtUtc',
      'date-time is not a real instant',
      value,
    );
  }
  if (!Number.isFinite(wallClock.getTime() - offsetMinutes * 60_000)) {
    throw schemaFail(
      'lockfile',
      'entry.quarantinedAtUtc',
      'date-time is outside the representable range',
      value,
    );
  }
  return value;
}

/**
 * Clone a value through the shared canonical JSON boundary, re-raising shape
 * failures at stage `lockfile`. The strict parser has already rejected duplicate
 * keys and non-standard JSON; this rejects host objects and forbidden keys.
 *
 * @param {unknown} value
 * @param {string} field
 * @returns {Record<string, unknown>}
 */
function readStrictRecord(value, field) {
  if (!isPlainObject(value)) {
    throw schemaFail('lockfile', field, 'must be a plain object', value);
  }
  try {
    return /** @type {Record<string, unknown>} */ (cloneJsonValue(value, 'lockfile'));
  } catch (error) {
    if (error instanceof SchemaError) {
      throw schemaFail('lockfile', field, 'must contain only strict plain JSON data', error.actual);
    }
    throw error;
  }
}

/**
 * Read one quarantine entry and validate its closed nine-key shape and every
 * field grammar. Returns a deeply frozen clone; the input is never mutated.
 *
 * @param {unknown} value
 * @returns {QuarantineEntry}
 */
export function validateQuarantineEntry(value) {
  const record = readStrictRecord(value, 'entry');
  for (const key of Object.keys(record)) {
    if (!QUARANTINE_ENTRY_KEYS.has(key)) {
      throw schemaFail('lockfile', `entry.${key}`, 'is not a permitted field', key);
    }
  }
  for (const key of QUARANTINE_ENTRY_KEYS) {
    if (!Object.prototype.hasOwnProperty.call(record, key)) {
      throw schemaFail('lockfile', `entry.${key}`, 'is required', undefined);
    }
  }

  /** @type {QuarantineEntry} */
  const entry = {
    pluginId: validateIdentifier(record.pluginId, 'entry.pluginId', 'lockfile'),
    version: validateStrictSemver(record.version, 'entry.version', 'lockfile'),
    tier: validateTier(record.tier, 'entry.tier', 'lockfile'),
    entrySha256: validateSha256Literal(record.entrySha256, 'entry.entrySha256', 'lockfile'),
    manifestSha256: validateSha256Literal(
      record.manifestSha256,
      'entry.manifestSha256',
      'lockfile',
    ),
    capabilitiesSha256: validateSha256Literal(
      record.capabilitiesSha256,
      'entry.capabilitiesSha256',
      'lockfile',
    ),
    hostContracts: validateHostContracts(record.hostContracts, 'lockfile'),
    reason: validateReason(record.reason),
    quarantinedAtUtc: validateQuarantinedAtUtc(record.quarantinedAtUtc),
  };
  return /** @type {QuarantineEntry} */ (deepFreeze(entry));
}

/**
 * Validate a complete quarantine store. Rejects unknown/missing top-level keys,
 * a non-literal schema, a non-array entry list, duplicate content identities,
 * and entries not ordered by `pluginId@version`.
 *
 * @param {unknown} value
 * @returns {QuarantineStore}
 */
export function validateQuarantineStore(value) {
  const record = readStrictRecord(value, 'quarantine store');
  for (const key of Object.keys(record)) {
    if (!QUARANTINE_TOP_LEVEL_KEYS.has(key)) {
      throw schemaFail('lockfile', `quarantine store.${key}`, 'is not a permitted field', key);
    }
  }
  for (const key of QUARANTINE_TOP_LEVEL_KEYS) {
    if (!Object.prototype.hasOwnProperty.call(record, key)) {
      throw schemaFail('lockfile', `quarantine store.${key}`, 'is required', undefined);
    }
  }
  if (record.schema !== QUARANTINE_STORE_SCHEMA) {
    throw schemaFail(
      'lockfile',
      'quarantine store.schema',
      `must be exactly "${QUARANTINE_STORE_SCHEMA}"`,
      record.schema,
    );
  }
  if (!Array.isArray(record.entries)) {
    throw schemaFail('lockfile', 'quarantine store.entries', 'must be an array', record.entries);
  }

  /** @type {QuarantineEntry[]} */
  const entries = [];
  const seenContent = new Set();
  /** @type {string | null} */
  let previousKey = null;
  for (const rawEntry of record.entries) {
    const entry = validateQuarantineEntry(rawEntry);
    const contentKey = quarantineContentKey(entry);
    if (seenContent.has(contentKey)) {
      throw schemaFail(
        'lockfile',
        'quarantine store.entries',
        'must be unique by content identity',
        'duplicate content identity',
      );
    }
    seenContent.add(contentKey);
    const entryKey = quarantineEntryKey(entry);
    if (previousKey !== null && compareQuarantineKeys(entryKey, previousKey) < 0) {
      throw schemaFail(
        'lockfile',
        'quarantine store.entries',
        'must be ordered by pluginId@version',
        'entries out of order',
      );
    }
    previousKey = entryKey;
    entries.push(entry);
  }

  const store = /** @type {QuarantineStore} */ (
    deepFreeze({ schema: QUARANTINE_STORE_SCHEMA, entries })
  );
  return store;
}

/**
 * Parse strict JSON and validate it as a quarantine store. Duplicate object keys
 * are rejected by the shared strict parser; malformed store text fails closed
 * with `E_SCHEMA_INVALID` at stage `lockfile`.
 *
 * @param {string} text
 * @returns {QuarantineStore}
 */
export function parseQuarantineStoreText(text) {
  if (typeof text !== 'string') {
    throw schemaFail('lockfile', 'quarantine store', 'input must be a string', text);
  }
  return validateQuarantineStore(parseStrictJson(text, 'lockfile'));
}

/**
 * The lockfile ordering key for one entry: `pluginId@version`.
 *
 * @param {Pick<QuarantineEntry, 'pluginId' | 'version'>} entry
 * @returns {string}
 */
export function quarantineEntryKey(entry) {
  return `${entry.pluginId}@${entry.version}`;
}

/**
 * Canonical key for one full content identity (the seven fields compared by
 * admission and release). Reason and timestamp are excluded.
 *
 * @param {QuarantineIdentity} entry
 * @returns {string}
 */
export function quarantineContentKey(entry) {
  return canonicalJsonStringify(
    {
      pluginId: entry.pluginId,
      version: entry.version,
      tier: entry.tier,
      entrySha256: entry.entrySha256,
      manifestSha256: entry.manifestSha256,
      capabilitiesSha256: entry.capabilitiesSha256,
      hostContracts: entry.hostContracts,
    },
    'lockfile',
  );
}

/**
 * @param {string} left
 * @param {string} right
 * @returns {number}
 */
function compareQuarantineKeys(left, right) {
  return left < right ? -1 : left > right ? 1 : 0;
}

/**
 * Total order used for canonical output: the lockfile key first, then the full
 * entry. Equal keys with different content identities are distinct entries and
 * remain distinct; the tiebreak keeps replacement and serialization deterministic
 * without collapsing them.
 *
 * @param {QuarantineEntry} left
 * @param {QuarantineEntry} right
 * @returns {number}
 */
export function compareQuarantineEntries(left, right) {
  const keyComparison = compareQuarantineKeys(quarantineEntryKey(left), quarantineEntryKey(right));
  if (keyComparison !== 0) {
    return keyComparison;
  }
  return compareQuarantineKeys(
    canonicalJsonStringify(left, 'lockfile'),
    canonicalJsonStringify(right, 'lockfile'),
  );
}

/**
 * @param {readonly QuarantineEntry[]} entries
 * @returns {string}
 */
export function serializeQuarantineStoreEntries(entries) {
  const sorted = [...entries].sort(compareQuarantineEntries);
  const store = deepFreeze({ schema: QUARANTINE_STORE_SCHEMA, entries: sorted });
  return `${canonicalJsonStringify(store, 'lockfile')}\n`;
}

/**
 * Read the seven identity fields from an inspected summary or entry-like object,
 * ignoring operator-only fields such as `approvalId`. Malformed identity input
 * is a schema failure at stage `lockfile`, never a fuzzy match.
 *
 * @param {unknown} value
 * @param {string} field
 * @returns {QuarantineIdentity}
 */
export function readQuarantineIdentity(value, field) {
  if (!isPlainObject(value)) {
    throw schemaFail('lockfile', field, 'must be a plain object', value);
  }
  /**
   * @param {string} key
   * @returns {unknown}
   */
  const requireField = (key) => {
    if (!Object.prototype.hasOwnProperty.call(value, key)) {
      throw schemaFail('lockfile', `${field}.${key}`, 'is required', undefined);
    }
    return value[key];
  };
  /** @type {QuarantineIdentity} */
  const identity = {
    pluginId: validateIdentifier(requireField('pluginId'), `${field}.pluginId`, 'lockfile'),
    version: validateStrictSemver(requireField('version'), `${field}.version`, 'lockfile'),
    tier: validateTier(requireField('tier'), `${field}.tier`, 'lockfile'),
    entrySha256: validateSha256Literal(
      requireField('entrySha256'),
      `${field}.entrySha256`,
      'lockfile',
    ),
    manifestSha256: validateSha256Literal(
      requireField('manifestSha256'),
      `${field}.manifestSha256`,
      'lockfile',
    ),
    capabilitiesSha256: validateSha256Literal(
      requireField('capabilitiesSha256'),
      `${field}.capabilitiesSha256`,
      'lockfile',
    ),
    hostContracts: validateHostContracts(requireField('hostContracts'), 'lockfile'),
  };
  return identity;
}

/**
 * Build one quarantine entry from an inspected Tier 2 summary and the operator
 * reason/wrapper clock. The summary's `approvalId` and artifact closure fields
 * are intentionally ignored: they are not part of the stored identity.
 *
 * @param {unknown} summary
 * @param {unknown} reason
 * @param {unknown} quarantinedAtUtc
 * @returns {QuarantineEntry}
 */
export function buildQuarantineEntry(summary, reason, quarantinedAtUtc) {
  const identity = readQuarantineIdentity(summary, 'quarantine summary');
  return validateQuarantineEntry({
    ...identity,
    reason,
    quarantinedAtUtc,
  });
}

/**
 * Find the exact content-identity match, or `null`. Matching is exact on all
 * seven identity fields; there is no wildcard, suffix, range, or approvalId
 * component. Duplicate content identities cannot occur in a validated store.
 *
 * @param {QuarantineStore} store
 * @param {QuarantineIdentity} identity
 * @returns {QuarantineEntry | null}
 */
export function findQuarantineEntry(store, identity) {
  const target = quarantineContentKey(identity);
  return store.entries.find((entry) => quarantineContentKey(entry) === target) ?? null;
}

/**
 * Upsert one entry for the validated content identity, replacing any existing
 * entry with that identity (new reason/timestamp) and preserving every other
 * entry, including a different content identity under the same `pluginId@version`.
 * An absent store (`null`) starts as the empty store.
 *
 * @param {string | null} storeText
 * @param {unknown} entry
 * @returns {string}
 */
export function upsertQuarantineEntry(storeText, entry) {
  const validatedEntry = validateQuarantineEntry(entry);
  const emptyStore = /** @type {QuarantineStore} */ (
    deepFreeze({ schema: QUARANTINE_STORE_SCHEMA, entries: [] })
  );
  const store = storeText === null ? emptyStore : parseQuarantineStoreText(storeText);
  const target = quarantineContentKey(validatedEntry);
  const entries = store.entries.some((existing) => quarantineContentKey(existing) === target)
    ? store.entries.map((existing) =>
        quarantineContentKey(existing) === target ? validatedEntry : existing,
      )
    : [...store.entries, validatedEntry];
  return serializeQuarantineStoreEntries(entries);
}

/**
 * Remove exactly the entry matching the validated content identity, preserving
 * every other entry. An absent store or a missing match is an integrity
 * mismatch with no rewrite; a malformed store is a schema failure with no
 * rewrite.
 *
 * @param {string | null} storeText
 * @param {unknown} identity
 * @returns {string}
 */
export function releaseQuarantineEntry(storeText, identity) {
  if (storeText === null) {
    throw new SchemaError(
      'E_INTEGRITY_MISMATCH',
      'lockfile',
      'quarantine store must exist to release an entry',
      'absent',
    );
  }
  const store = parseQuarantineStoreText(storeText);
  const targetIdentity = readQuarantineIdentity(identity, 'quarantine identity');
  const target = quarantineContentKey(targetIdentity);
  const index = store.entries.findIndex((entry) => quarantineContentKey(entry) === target);
  if (index === -1) {
    throw new SchemaError(
      'E_INTEGRITY_MISMATCH',
      'lockfile',
      'quarantine store must contain an entry matching the approved content identity',
      'no matching content identity',
    );
  }
  return serializeQuarantineStoreEntries(
    store.entries.filter((_, entryIndex) => entryIndex !== index),
  );
}

/**
 * @typedef {Object} QuarantineSummary
 * @property {'quarantine'} command
 * @property {'quarantine' | 'release'} action
 * @property {string} pluginId
 * @property {string} version
 * @property {number} tier
 * @property {string} entrySha256
 * @property {string} manifestSha256
 * @property {string} capabilitiesSha256
 * @property {number} quarantineEntryCount
 */

/**
 * @param {'quarantine' | 'release'} action
 * @param {{
 *   pluginId: string,
 *   version: string,
 *   tier: number,
 *   entrySha256: string,
 *   manifestSha256: string,
 *   capabilitiesSha256: string,
 * }} inspected
 * @param {number} quarantineEntryCount
 * @returns {QuarantineSummary}
 */
export function summarizeQuarantine(action, inspected, quarantineEntryCount) {
  return /** @type {QuarantineSummary} */ (
    deepFreeze({
      command: 'quarantine',
      action,
      pluginId: inspected.pluginId,
      version: inspected.version,
      tier: inspected.tier,
      entrySha256: inspected.entrySha256,
      manifestSha256: inspected.manifestSha256,
      capabilitiesSha256: inspected.capabilitiesSha256,
      quarantineEntryCount,
    })
  );
}
