/**
 * Wrapper-owned host evidence records (`membrane.host.evidence.v1`).
 *
 * The adapter appends one sanitized JSONL record per adapter lifecycle event to a
 * wrapper-owned file whose path arrives as `TONO_HOST_EVIDENCE_FILE`. The file is the
 * wrapper's evidence surface, not a guest channel: records never contain guest source,
 * tool arguments, tool results, environment values, absolute host paths, or secrets.
 *
 * A record is either `host_ready` (after readiness is confirmed, before any host effect
 * beyond tool registration), `host_tool_denied` (before any adapter tool registration,
 * when guest registration attempts were denied), or `host_dispose` (after the kernel
 * supervisor reports its disposal result). Records are self-validating: parsing rejects
 * malformed lines so a truncated or tampered file fails closed instead of passing a
 * weaker check.
 */

import { appendFileSync, existsSync, readFileSync } from 'node:fs';
import { Buffer } from 'node:buffer';

import { parseStrictJson } from '../json/strict-json.mjs';

export const HOST_EVIDENCE_SCHEMA = 'membrane.host.evidence.v1';
export const HOST_EVIDENCE_EVENTS = Object.freeze([
  'host_ready',
  'host_tool_denied',
  'host_hook_denied',
  'ui_frame_rendered',
  'host_dispose',
]);

const RUN_ID_PATTERN = /^v1:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const NAME_PATTERN = /^[A-Za-z0-9_.-]{1,128}$/;
const DECISION_ID_PATTERN = /^dec-[0-9a-f]{16}$/;
const REGISTRATION_SCOPE_PATTERN = /^tools\.register( [a-z][a-z0-9_]{0,63})?$/;
const REGISTRATION_DENIAL_CODES = new Set(['E_RESERVED_TOOL', 'E_CAP_DENIED', 'E_TOOL_OWNERSHIP']);
// ADR 0006: a guest tool-argument mutation intent the host ignored is a durable
// `hooks.mutate <hook>` denial. The hook vocabulary is the closed bridgeable set.
const HOOK_DENIAL_SCOPE_PATTERN =
  /^hooks\.mutate (session_start|session_end|tool_call|tool_result)$/;
const HOOK_DENIAL_CODES = new Set(['E_CAP_DENIED']);
const HOOK_NAME_PATTERN = /^(session_start|session_end|tool_call|tool_result)$/;
const TRAP_CLASS_PATTERN = /^[a-z][a-z0-9_-]{0,63}$/;
const MAX_NAMES = 1024;
const MAX_RECORD_BYTES = 16384;
const COMMON_KEYS = Object.freeze([
  'schema',
  'event',
  'runId',
  'pluginId',
  'instanceEpoch',
  'pid',
  'wallTimestamp',
]);
const READY_KEYS = new Set([...COMMON_KEYS, 'existingToolNames', 'registeredToolNames']);
const TOOL_DENIED_KEYS = new Set([
  ...COMMON_KEYS,
  'existingToolNames',
  'kernelToolNames',
  'piToolNames',
  'denials',
]);
const HOOK_DENIED_KEYS = new Set([...COMMON_KEYS, 'hook', 'denials']);
const UI_RENDERED_KEYS = new Set([...COMMON_KEYS, 'slot', 'sink', 'byteLength']);
const DISPOSE_KEYS = new Set([
  ...COMMON_KEYS,
  'registeredToolNames',
  'retainedResources',
  'finalRegistrations',
  'exitObserved',
  'trapClass',
  'committedBeforeTrap',
  'capabilityDecisionIds',
]);

/**
 * @param {unknown} value
 * @returns {value is Record<string, unknown>}
 */
function isPlainRecord(value) {
  return (
    typeof value === 'object' &&
    value !== null &&
    !Array.isArray(value) &&
    Object.getPrototypeOf(value) === Object.prototype
  );
}

/**
 * @param {Record<string, unknown>} record
 * @param {ReadonlySet<string>} permitted
 */
function assertClosedKeys(record, permitted) {
  for (const key of Object.keys(record)) {
    if (!permitted.has(key)) {
      throw new TypeError(`host evidence field ${key} is not permitted`);
    }
  }
}

/**
 * @param {unknown} value
 * @param {string} field
 * @returns {string}
 */
function readName(value, field) {
  if (typeof value !== 'string' || !NAME_PATTERN.test(value)) {
    throw new TypeError(`${field} must be 1-128 characters of [A-Za-z0-9_.-]`);
  }
  return value;
}

/**
 * @param {unknown} value
 * @param {string} field
 * @param {number} maximum
 * @returns {string[]}
 */
function readNameList(value, field, maximum = MAX_NAMES) {
  if (!Array.isArray(value) || value.length > maximum) {
    throw new TypeError(`${field} must be an array of at most ${maximum} names`);
  }
  return value.map((entry, index) => readName(entry, `${field}[${String(index)}]`));
}

/**
 * @param {unknown} value
 * @param {string} field
 * @param {RegExp} pattern
 * @returns {string[]}
 */
function readIdList(value, field, pattern) {
  if (!Array.isArray(value) || value.length > MAX_NAMES) {
    throw new TypeError(`${field} must be an array of at most ${MAX_NAMES} ids`);
  }
  return value.map((entry, index) => {
    if (typeof entry !== 'string' || !pattern.test(entry)) {
      throw new TypeError(`${field}[${String(index)}] has an invalid id`);
    }
    return entry;
  });
}

/**
 * @param {unknown} value
 * @returns {ReadonlyArray<Readonly<Record<string, unknown>>>}
 */
function readDenials(value) {
  if (!Array.isArray(value) || value.length > MAX_NAMES) {
    throw new TypeError(`denials must be an array of at most ${MAX_NAMES} entries`);
  }
  /** @type {Set<string>} */
  const seen = new Set();
  const denials = value.map((entry, index) => {
    const field = `denials[${String(index)}]`;
    if (!isPlainRecord(entry)) {
      throw new TypeError(`${field} must be a plain object`);
    }
    for (const key of Object.keys(entry)) {
      if (key !== 'decisionId' && key !== 'scope' && key !== 'code') {
        throw new TypeError(`${field} field ${key} is not permitted`);
      }
    }
    const decisionId = entry.decisionId;
    if (typeof decisionId !== 'string' || !DECISION_ID_PATTERN.test(decisionId)) {
      throw new TypeError(`${field}.decisionId has an invalid id`);
    }
    if (seen.has(decisionId)) {
      throw new TypeError(`${field}.decisionId is duplicated`);
    }
    seen.add(decisionId);
    const scope = entry.scope;
    if (typeof scope !== 'string' || !REGISTRATION_SCOPE_PATTERN.test(scope)) {
      throw new TypeError(`${field}.scope must be a tools.register scope`);
    }
    const code = entry.code;
    if (typeof code !== 'string' || !REGISTRATION_DENIAL_CODES.has(code)) {
      throw new TypeError(`${field}.code must be a frozen registration denial code`);
    }
    return Object.freeze({ decisionId, scope, code });
  });
  return Object.freeze(denials);
}

/**
 * Read the denial list of a `host_hook_denied` record (ADR 0006). Each entry is a
 * durable `hooks.mutate <hook>` denial the host recorded after ignoring a guest
 * tool-argument mutation intent. The scope and code grammars are closed to the hook
 * mutation vocabulary; anything else fails the parse.
 *
 * @param {unknown} value
 * @returns {ReadonlyArray<Readonly<Record<string, unknown>>>}
 */
function readHookDenials(value) {
  if (!Array.isArray(value) || value.length > MAX_NAMES) {
    throw new TypeError(`denials must be an array of at most ${MAX_NAMES} entries`);
  }
  /** @type {Set<string>} */
  const seen = new Set();
  const denials = value.map((entry, index) => {
    const field = `denials[${String(index)}]`;
    if (!isPlainRecord(entry)) {
      throw new TypeError(`${field} must be a plain object`);
    }
    for (const key of Object.keys(entry)) {
      if (key !== 'decisionId' && key !== 'scope' && key !== 'code') {
        throw new TypeError(`${field} field ${key} is not permitted`);
      }
    }
    const decisionId = entry.decisionId;
    if (typeof decisionId !== 'string' || !DECISION_ID_PATTERN.test(decisionId)) {
      throw new TypeError(`${field}.decisionId has an invalid id`);
    }
    if (seen.has(decisionId)) {
      throw new TypeError(`${field}.decisionId is duplicated`);
    }
    seen.add(decisionId);
    const scope = entry.scope;
    if (typeof scope !== 'string' || !HOOK_DENIAL_SCOPE_PATTERN.test(scope)) {
      throw new TypeError(`${field}.scope must be a hooks.mutate scope`);
    }
    const code = entry.code;
    if (typeof code !== 'string' || !HOOK_DENIAL_CODES.has(code)) {
      throw new TypeError(`${field}.code must be a frozen hook mutation denial code`);
    }
    return Object.freeze({ decisionId, scope, code });
  });
  return Object.freeze(denials);
}

/**
 * @param {unknown} value
 * @returns {number}
 */
function readEpoch(value) {
  const epoch = readCount(value, 'instanceEpoch');
  if (epoch < 1) {
    throw new TypeError('instanceEpoch must be a positive integer');
  }
  return epoch;
}

/**
 * @param {unknown} value
 * @param {string} field
 * @returns {number}
 */
function readCount(value, field) {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < 0 || value > 1_000_000) {
    throw new TypeError(`${field} must be a non-negative integer`);
  }
  return value;
}

/**
 * @param {unknown} value
 * @param {string} field
 * @returns {boolean}
 */
function readBoolean(value, field) {
  if (typeof value !== 'boolean') {
    throw new TypeError(`${field} must be a boolean`);
  }
  return value;
}

/**
 * @param {unknown} value
 * @param {string} field
 * @returns {string}
 */
function readRunId(value, field) {
  if (typeof value !== 'string' || !RUN_ID_PATTERN.test(value)) {
    throw new TypeError(`${field} must be a wrapper-owned run id`);
  }
  return value;
}

/**
 * @param {unknown} value
 * @param {string} field
 * @returns {string}
 */
function readTimestamp(value, field) {
  if (typeof value !== 'string' || Number.isNaN(Date.parse(value))) {
    throw new TypeError(`${field} must be an ISO-8601 timestamp`);
  }
  return value;
}

/**
 * @param {unknown} value
 * @param {string} field
 * @returns {number}
 */
function readPid(value, field) {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < 0 || value > 2 ** 31) {
    throw new TypeError(`${field} must be a process id`);
  }
  return value;
}

/**
 * @param {Record<string, unknown>} record
 */
function readCommon(record) {
  if (record.schema !== HOST_EVIDENCE_SCHEMA) {
    throw new TypeError('record schema must be membrane.host.evidence.v1');
  }
  const event = record.event;
  if (typeof event !== 'string' || !HOST_EVIDENCE_EVENTS.includes(event)) {
    throw new TypeError(`record event must be one of: ${HOST_EVIDENCE_EVENTS.join(', ')}`);
  }
  return {
    event,
    runId: readRunId(record.runId, 'runId'),
    pluginId: readName(record.pluginId, 'pluginId'),
    instanceEpoch: readEpoch(record.instanceEpoch),
    pid: readPid(record.pid, 'pid'),
    wallTimestamp: readTimestamp(record.wallTimestamp, 'wallTimestamp'),
  };
}

/**
 * Validate and freeze one host evidence record. Throws on any malformed field.
 *
 * @param {unknown} value
 * @returns {Readonly<Record<string, unknown>>}
 */
export function validateHostEvidenceRecord(value) {
  if (!isPlainRecord(value)) {
    throw new TypeError('host evidence record must be a plain object');
  }
  const common = readCommon(value);
  if (common.event === 'host_ready') {
    assertClosedKeys(value, READY_KEYS);
    return Object.freeze({
      schema: HOST_EVIDENCE_SCHEMA,
      event: 'host_ready',
      runId: common.runId,
      pluginId: common.pluginId,
      instanceEpoch: common.instanceEpoch,
      existingToolNames: Object.freeze(readNameList(value.existingToolNames, 'existingToolNames')),
      registeredToolNames: Object.freeze(
        readNameList(value.registeredToolNames, 'registeredToolNames'),
      ),
      pid: common.pid,
      wallTimestamp: common.wallTimestamp,
    });
  }
  if (common.event === 'host_tool_denied') {
    assertClosedKeys(value, TOOL_DENIED_KEYS);
    return Object.freeze({
      schema: HOST_EVIDENCE_SCHEMA,
      event: 'host_tool_denied',
      runId: common.runId,
      pluginId: common.pluginId,
      instanceEpoch: common.instanceEpoch,
      existingToolNames: Object.freeze(readNameList(value.existingToolNames, 'existingToolNames')),
      kernelToolNames: Object.freeze(readNameList(value.kernelToolNames, 'kernelToolNames')),
      piToolNames: Object.freeze(readNameList(value.piToolNames, 'piToolNames')),
      denials: readDenials(value.denials),
      pid: common.pid,
      wallTimestamp: common.wallTimestamp,
    });
  }
  if (common.event === 'host_hook_denied') {
    assertClosedKeys(value, HOOK_DENIED_KEYS);
    const hook = value.hook;
    if (typeof hook !== 'string' || !HOOK_NAME_PATTERN.test(hook)) {
      throw new TypeError('hook must be a bridgeable hook name');
    }
    return Object.freeze({
      schema: HOST_EVIDENCE_SCHEMA,
      event: 'host_hook_denied',
      runId: common.runId,
      pluginId: common.pluginId,
      instanceEpoch: common.instanceEpoch,
      hook,
      denials: readHookDenials(value.denials),
      pid: common.pid,
      wallTimestamp: common.wallTimestamp,
    });
  }
  if (common.event === 'ui_frame_rendered') {
    assertClosedKeys(value, UI_RENDERED_KEYS);
    const slot = value.slot;
    if (typeof slot !== 'string' || slot.length < 1 || slot.length > 64) {
      throw new TypeError(
        'ui_frame_rendered slot must be a non-empty string of at most 64 characters',
      );
    }
    const sink = value.sink;
    if (typeof sink !== 'string' || !/^[A-Za-z][A-Za-z0-9_-]{0,63}$/.test(sink)) {
      throw new TypeError('ui_frame_rendered sink must be a bounded identifier');
    }
    const rawByteLength = value.byteLength;
    if (
      typeof rawByteLength !== 'number' ||
      !Number.isInteger(rawByteLength) ||
      rawByteLength < 0
    ) {
      throw new TypeError('ui_frame_rendered byteLength must be a non-negative integer');
    }
    return Object.freeze({
      schema: HOST_EVIDENCE_SCHEMA,
      event: 'ui_frame_rendered',
      runId: common.runId,
      pluginId: common.pluginId,
      instanceEpoch: common.instanceEpoch,
      slot,
      sink,
      byteLength: rawByteLength,
      pid: common.pid,
      wallTimestamp: common.wallTimestamp,
    });
  }
  assertClosedKeys(value, DISPOSE_KEYS);
  const trapClass = value.trapClass;
  if (
    trapClass !== null &&
    (typeof trapClass !== 'string' || !TRAP_CLASS_PATTERN.test(trapClass))
  ) {
    throw new TypeError('trapClass must be null or a lowercase trap class');
  }
  return Object.freeze({
    schema: HOST_EVIDENCE_SCHEMA,
    event: 'host_dispose',
    runId: common.runId,
    pluginId: common.pluginId,
    instanceEpoch: common.instanceEpoch,
    registeredToolNames: Object.freeze(
      readNameList(value.registeredToolNames, 'registeredToolNames'),
    ),
    retainedResources: readCount(value.retainedResources, 'retainedResources'),
    finalRegistrations: Object.freeze(readNameList(value.finalRegistrations, 'finalRegistrations')),
    exitObserved: readBoolean(value.exitObserved, 'exitObserved'),
    trapClass: trapClass ?? null,
    committedBeforeTrap: Object.freeze(
      readNameList(value.committedBeforeTrap, 'committedBeforeTrap'),
    ),
    capabilityDecisionIds: Object.freeze(
      readIdList(value.capabilityDecisionIds, 'capabilityDecisionIds', DECISION_ID_PATTERN),
    ),
    pid: common.pid,
    wallTimestamp: common.wallTimestamp,
  });
}

/**
 * Parse a whole evidence file. Any malformed line fails the parse.
 *
 * @param {string} raw
 * @returns {ReadonlyArray<Readonly<Record<string, unknown>>>}
 */
export function parseHostEvidence(raw) {
  if (typeof raw !== 'string') {
    throw new TypeError('host evidence content must be a string');
  }
  /** @type {Array<Readonly<Record<string, unknown>>>} */
  const records = [];
  const lines = raw.split('\n');
  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index].trim();
    if (line.length === 0) {
      continue;
    }
    let parsed;
    try {
      parsed = parseStrictJson(line, 'rpc');
    } catch (error) {
      throw new TypeError(`host evidence line ${String(index + 1)} is not valid JSON`, {
        cause: error,
      });
    }
    try {
      records.push(validateHostEvidenceRecord(parsed));
    } catch (error) {
      const detail = error instanceof Error ? error.message : String(error);
      throw new TypeError(`host evidence line ${String(index + 1)} is invalid: ${detail}`, {
        cause: error,
      });
    }
  }
  return records;
}

/**
 * Read the evidence file. A missing file yields zero records and epoch 1; a malformed
 * file throws so the caller fails closed.
 *
 * @param {string} filePath
 * @returns {{ records: ReadonlyArray<Readonly<Record<string, unknown>>>, nextEpoch: number }}
 */
export function readHostEvidenceFile(filePath) {
  if (typeof filePath !== 'string' || filePath.length === 0) {
    throw new TypeError('host evidence file path must be a non-empty string');
  }
  if (!existsSync(filePath)) {
    return { records: [], nextEpoch: 1 };
  }
  const records = parseHostEvidence(readFileSync(filePath, 'utf8'));
  const latestEpoch = records.reduce(
    (maximum, record) => Math.max(maximum, /** @type {number} */ (record.instanceEpoch)),
    0,
  );
  return { records, nextEpoch: latestEpoch + 1 };
}

/**
 * @param {Readonly<Record<string, unknown>>} record
 */
function serializeRecord(record) {
  const line = JSON.stringify(record);
  if (Buffer.byteLength(line, 'utf8') > MAX_RECORD_BYTES) {
    throw new TypeError('host evidence record exceeds the 16KiB record cap');
  }
  return `${line}\n`;
}

/**
 * Validate and append one record. Throws on any validation or write failure.
 *
 * @param {string} filePath
 * @param {unknown} record
 * @returns {Readonly<Record<string, unknown>>}
 */
export function appendHostEvidenceRecord(filePath, record) {
  const validated = validateHostEvidenceRecord(record);
  appendFileSync(filePath, serializeRecord(validated), 'utf8');
  return validated;
}
