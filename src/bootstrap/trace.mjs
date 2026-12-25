import { randomUUID } from 'node:crypto';
import { closeSync, mkdirSync, openSync, readFileSync, writeSync } from 'node:fs';
import { dirname, isAbsolute } from 'node:path';

import { parseStrictJson } from '../membrane/json/strict-json.mjs';

/**
 * @typedef {'host_spawn' | 'canary_import' | 'canary_factory' | 'plugin_mount' | 'adapter_import' | 'membrane_ready' | 'adapter_dispose'} TraceEventType
 * @typedef {'pi' | 'dsh'} Host
 * @typedef {'direct' | 'managed'} LaunchMode
 * @typedef {Object} TraceContext
 * @property {string} runId
 * @property {Host} host
 * @property {LaunchMode} launchMode
 * @typedef {Object} TraceRecord
 * @property {string} runId
 * @property {Host} host
 * @property {LaunchMode} launchMode
 * @property {TraceEventType} eventType
 * @property {string} identity
 * @property {string} sourcePath
 * @property {number} pid
 * @property {number} ppid
 * @property {number} perProcessSequence
 * @property {string} wallTimestamp
 * @property {number} monotonicTimestamp
 * @property {string | null} artifactDigest
 */

export const TRACE_EVENT_TYPES = Object.freeze([
  'host_spawn',
  'canary_import',
  'canary_factory',
  'plugin_mount',
  'adapter_import',
  'membrane_ready',
  'adapter_dispose',
]);

const EVENT_TYPE_SET = new Set(TRACE_EVENT_TYPES);
const HOSTS = new Set(['pi', 'dsh']);
const LAUNCH_MODES = new Set(['direct', 'managed']);
const SHA256_PATTERN = /^[a-f0-9]{64}$/;
const SYNTHETIC_PATH_PATTERN = /^<[a-z0-9._:-]+>$/i;
const REQUIRED_FIELDS = new Set([
  'runId',
  'host',
  'launchMode',
  'eventType',
  'identity',
  'sourcePath',
  'pid',
  'ppid',
  'perProcessSequence',
  'wallTimestamp',
  'monotonicTimestamp',
  'artifactDigest',
]);

/**
 * @param {unknown} value
 * @returns {value is Record<string, unknown>}
 */
function isRecord(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * @param {unknown} value
 * @param {string} field
 * @returns {string}
 */
function readString(value, field) {
  if (typeof value !== 'string' || value.length === 0) {
    throw new TypeError(`${field} must be a non-empty string`);
  }
  if (/[\r\n]/.test(value)) {
    throw new TypeError(`${field} must not contain line breaks`);
  }
  return value;
}

/**
 * @param {unknown} value
 * @returns {TraceEventType}
 */
function readEventType(value) {
  if (typeof value !== 'string' || !EVENT_TYPE_SET.has(value)) {
    throw new TypeError(`eventType must be one of: ${TRACE_EVENT_TYPES.join(', ')}`);
  }
  return /** @type {TraceEventType} */ (value);
}

/**
 * @param {unknown} value
 * @returns {Host}
 */
function readHost(value) {
  if (typeof value !== 'string' || !HOSTS.has(value)) {
    throw new TypeError('host must be pi or dsh');
  }
  return /** @type {Host} */ (value);
}

/**
 * @param {unknown} value
 * @returns {LaunchMode}
 */
function readLaunchMode(value) {
  if (typeof value !== 'string' || !LAUNCH_MODES.has(value)) {
    throw new TypeError('launchMode must be direct or managed');
  }
  return /** @type {LaunchMode} */ (value);
}

/**
 * @param {unknown} value
 * @param {string} field
 * @param {number} minimum
 * @returns {number}
 */
function readInteger(value, field, minimum) {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < minimum) {
    throw new TypeError(`${field} must be an integer >= ${minimum}`);
  }
  return value;
}

/**
 * @param {unknown} value
 * @returns {number}
 */
function readMonotonicTimestamp(value) {
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 0) {
    throw new TypeError('monotonicTimestamp must be a finite non-negative number');
  }
  return value;
}

/**
 * @param {unknown} value
 * @returns {string}
 */
function readWallTimestamp(value) {
  if (typeof value !== 'string' || Number.isNaN(Date.parse(value))) {
    throw new TypeError('wallTimestamp must be a valid date-time string');
  }
  return value;
}

/**
 * @param {string} sourcePath
 * @returns {boolean}
 */
function isSafeSourcePath(sourcePath) {
  if (SYNTHETIC_PATH_PATTERN.test(sourcePath)) {
    return true;
  }
  if (isAbsolute(sourcePath) || /^[A-Za-z]:[\\/]/.test(sourcePath) || /^[\\/]/.test(sourcePath)) {
    return false;
  }
  return !sourcePath
    .replaceAll('\\', '/')
    .split('/')
    .some((segment) => segment === '..');
}

/**
 * @param {unknown} value
 * @param {string} field
 * @returns {string}
 */
function readSourcePath(value, field) {
  const sourcePath = readString(value, field);
  if (!isSafeSourcePath(sourcePath)) {
    throw new TypeError(`${field} must be a sanitized relative path or synthetic <name>`);
  }
  return sourcePath;
}

/**
 * @param {unknown} value
 * @returns {string | null}
 */
function readArtifactDigest(value) {
  if (value === undefined || value === null) {
    return null;
  }
  if (typeof value !== 'string' || !SHA256_PATTERN.test(value)) {
    throw new TypeError('artifactDigest must be a lowercase SHA-256 hex digest or null');
  }
  return value;
}

/**
 * Validate and freeze a complete trace record.
 *
 * @param {unknown} event
 * @returns {TraceRecord}
 */
export function validateTraceEvent(event) {
  if (!isRecord(event)) {
    throw new TypeError('trace event must be a plain object');
  }

  for (const key of Object.keys(event)) {
    if (!REQUIRED_FIELDS.has(key)) {
      throw new TypeError(`trace event has unknown field: ${key}`);
    }
  }

  const record = {
    runId: readString(event.runId, 'runId'),
    host: readHost(event.host),
    launchMode: readLaunchMode(event.launchMode),
    eventType: readEventType(event.eventType),
    identity: readString(event.identity, 'identity'),
    sourcePath: readSourcePath(event.sourcePath, 'sourcePath'),
    pid: readInteger(event.pid, 'pid', 0),
    ppid: readInteger(event.ppid, 'ppid', 0),
    perProcessSequence: readInteger(event.perProcessSequence, 'perProcessSequence', 1),
    wallTimestamp: readWallTimestamp(event.wallTimestamp),
    monotonicTimestamp: readMonotonicTimestamp(event.monotonicTimestamp),
    artifactDigest: readArtifactDigest(event.artifactDigest),
  };

  return Object.freeze(record);
}

/**
 * Serialize one validated event as a single JSONL line.
 *
 * @param {unknown} event
 * @returns {string}
 */
export function serializeTraceEvent(event) {
  return `${JSON.stringify(validateTraceEvent(event))}\n`;
}

/**
 * Read and validate every record in one JSONL trace file. An absent file is
 * an empty trace; any other read or validation failure is propagated so an
 * unreadable evidence state can never masquerade as zero recorded events.
 *
 * @param {string} filePath
 * @returns {TraceRecord[]}
 */
export function readTraceRecords(filePath) {
  /** @type {string} */
  let raw;
  try {
    raw = readFileSync(filePath, 'utf8');
  } catch (error) {
    if (error !== null && typeof error === 'object' && 'code' in error && error.code === 'ENOENT') {
      return [];
    }
    throw new Error(
      `failed to read trace file: ${error instanceof Error ? error.message : String(error)}`,
      { cause: error },
    );
  }
  if (raw.trim().length === 0) {
    return [];
  }
  return (
    raw
      .trim()
      .split('\n')
      // Trace JSONL is a strict wire format: duplicate keys are rejected rather
      // than silently last-wins.
      .map((line) => validateTraceEvent(parseStrictJson(line, 'rpc')))
  );
}

/**
 * Create a versioned launch identifier for one bootstrap run.
 *
 * @returns {string}
 */
export function createRunId() {
  return `v1:${randomUUID()}`;
}

/**
 * Create a per-process trace writer. Sequence numbers are scoped to this
 * writer/process and are not a global distributed ordering.
 *
 * @param {string} filePath
 * @param {TraceContext} context
 */
export function createTraceWriter(filePath, context) {
  const tracePath = readString(filePath, 'filePath');
  const runId = readString(context.runId, 'context.runId');
  const host = readHost(context.host);
  const launchMode = readLaunchMode(context.launchMode);

  mkdirSync(dirname(tracePath), { recursive: true });
  const fd = openSync(tracePath, 'a');
  let sequence = 0;
  let closed = false;

  return {
    /**
     * Append one event. Defaults are filled only for process identity and
     * timestamps; the caller must provide event semantics.
     *
     * @param {Partial<TraceRecord>} input
     * @returns {TraceRecord}
     */
    write(input) {
      if (closed) {
        throw new Error('trace writer is closed');
      }
      if (!isRecord(input)) {
        throw new TypeError('trace input must be a plain object');
      }

      const nextSequence = sequence + 1;
      const record = validateTraceEvent({
        runId,
        host,
        launchMode,
        eventType: input.eventType,
        identity: input.identity,
        sourcePath: input.sourcePath,
        pid: input.pid ?? process.pid,
        ppid: input.ppid ?? process.ppid,
        perProcessSequence: nextSequence,
        wallTimestamp: input.wallTimestamp ?? new Date().toISOString(),
        monotonicTimestamp: input.monotonicTimestamp ?? Number(process.hrtime.bigint()) / 1_000_000,
        artifactDigest: input.artifactDigest ?? null,
      });
      writeSync(fd, serializeTraceEvent(record));
      sequence = nextSequence;
      return record;
    },

    close() {
      if (closed) {
        return;
      }
      closed = true;
      closeSync(fd);
    },
  };
}
