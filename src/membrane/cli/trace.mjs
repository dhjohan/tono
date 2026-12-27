/**
 * Read-only trace validation and summary core for `membrane trace`
 * (`docs/trace-quarantine-cli-spec.md` §2, ADR 0007).
 *
 * Pure text in, closed summary JSON out. File access, path checks, and argv
 * handling live in the CLI entry (`scripts/cli/membrane.mjs`). This core reuses
 * the existing strict JSONL validators unchanged: it never normalizes,
 * repairs, or skips an invalid record, writes no file, spawns no process,
 * opens no network connection, and never reports or changes an evidence
 * status.
 */

import { TRACE_EVENT_TYPES, validateTraceEvent } from '../../bootstrap/trace.mjs';
import { HOST_EVIDENCE_EVENTS, validateHostEvidenceRecord } from '../host/host-evidence.mjs';
import { parseStrictJson } from '../json/strict-json.mjs';
import { deepFreeze } from '../manifest/canonical-json.mjs';
import { SchemaError } from '../schema-error.mjs';

/**
 * @typedef {'bootstrap-trace' | 'host-evidence'} TraceCliSchema
 * @typedef {Object} TraceSummary
 * @property {'trace'} command
 * @property {TraceCliSchema} schema
 * @property {number} recordCount
 * @property {Record<string, number>} eventCounts
 */

export const TRACE_CLI_SCHEMAS = Object.freeze(['bootstrap-trace', 'host-evidence']);
const TRACE_SCHEMA_SET = new Set(TRACE_CLI_SCHEMAS);

/**
 * @param {unknown} value
 * @returns {value is TraceCliSchema}
 */
export function isTraceCliSchema(value) {
  return typeof value === 'string' && TRACE_SCHEMA_SET.has(value);
}

/**
 * Build a sanitized structured failure for one malformed line. The `actual`
 * text is a bounded structural description only and never copies record
 * content, paths, identifiers, or JSON snippets.
 *
 * @param {TraceCliSchema} schema
 * @param {number} lineNumber
 * @param {'json' | 'record'} kind
 * @returns {SchemaError}
 */
function traceLineFail(schema, lineNumber, kind) {
  const line = String(lineNumber);
  return new SchemaError(
    'E_SCHEMA_INVALID',
    'rpc',
    `trace line ${line} must satisfy the ${schema} record schema`,
    kind === 'json'
      ? `line ${line} is not valid strict JSON`
      : `line ${line} does not match the ${schema} schema`,
  );
}

/**
 * @param {unknown} text
 * @returns {string}
 */
function requireText(text) {
  if (typeof text !== 'string') {
    throw new TypeError('trace input must be a string');
  }
  return text;
}

/**
 * @param {string} text
 * @returns {{ recordCount: number, eventCounts: Record<string, number> }}
 */
function summarizeBootstrapTrace(text) {
  /** @type {Map<string, number>} */
  const counts = new Map(TRACE_EVENT_TYPES.map((eventType) => [eventType, 0]));
  // Match the bootstrap trace reader exactly: an empty or whitespace-only file
  // is a zero-record trace, while an internal blank line is malformed JSONL.
  const trimmed = text.trim();
  if (trimmed.length === 0) {
    return { recordCount: 0, eventCounts: closedEventCounts(TRACE_EVENT_TYPES, counts) };
  }
  const lines = trimmed.split('\n');
  let recordCount = 0;
  for (let index = 0; index < lines.length; index += 1) {
    const lineNumber = index + 1;
    let parsed;
    try {
      parsed = parseStrictJson(lines[index], 'rpc');
    } catch {
      throw traceLineFail('bootstrap-trace', lineNumber, 'json');
    }
    let record;
    try {
      record = validateTraceEvent(parsed);
    } catch {
      throw traceLineFail('bootstrap-trace', lineNumber, 'record');
    }
    counts.set(record.eventType, (counts.get(record.eventType) ?? 0) + 1);
    recordCount += 1;
  }
  return { recordCount, eventCounts: closedEventCounts(TRACE_EVENT_TYPES, counts) };
}

/**
 * @param {string} text
 * @returns {{ recordCount: number, eventCounts: Record<string, number> }}
 */
function summarizeHostEvidence(text) {
  /** @type {Map<string, number>} */
  const counts = new Map(HOST_EVIDENCE_EVENTS.map((event) => [event, 0]));
  const lines = text.split('\n');
  let recordCount = 0;
  for (let index = 0; index < lines.length; index += 1) {
    const lineNumber = index + 1;
    // Match `parseHostEvidence` exactly: surrounding whitespace and blank
    // lines are ignored before strict JSON ingestion.
    const line = lines[index].trim();
    if (line.length === 0) {
      continue;
    }
    let parsed;
    try {
      parsed = parseStrictJson(line, 'rpc');
    } catch {
      throw traceLineFail('host-evidence', lineNumber, 'json');
    }
    let record;
    try {
      record = validateHostEvidenceRecord(parsed);
    } catch {
      throw traceLineFail('host-evidence', lineNumber, 'record');
    }
    const event = record.event;
    if (typeof event !== 'string' || !counts.has(event)) {
      throw traceLineFail('host-evidence', lineNumber, 'record');
    }
    counts.set(event, (counts.get(event) ?? 0) + 1);
    recordCount += 1;
  }
  return { recordCount, eventCounts: closedEventCounts(HOST_EVIDENCE_EVENTS, counts) };
}

/**
 * @param {readonly string[]} eventTypes
 * @param {ReadonlyMap<string, number>} counts
 * @returns {Record<string, number>}
 */
function closedEventCounts(eventTypes, counts) {
  /** @type {Record<string, number>} */
  const eventCounts = {};
  for (const eventType of eventTypes) {
    eventCounts[eventType] = counts.get(eventType) ?? 0;
  }
  return eventCounts;
}

/**
 * Validate every line of one trace text under the selected closed schema and
 * return the closed summary. Throws `SchemaError` (`E_SCHEMA_INVALID`, stage
 * `rpc`) on the first malformed line with only a bounded structural
 * description of the failure.
 *
 * @param {{ schema: TraceCliSchema, text: string }} input
 * @returns {TraceSummary}
 */
export function summarizeTrace(input) {
  const { schema } = input;
  if (!isTraceCliSchema(schema)) {
    throw new TypeError('trace schema must be bootstrap-trace or host-evidence');
  }
  const text = requireText(input.text);
  const result =
    schema === 'bootstrap-trace' ? summarizeBootstrapTrace(text) : summarizeHostEvidence(text);
  /** @type {TraceSummary} */
  const summary = {
    command: 'trace',
    schema,
    recordCount: result.recordCount,
    eventCounts: result.eventCounts,
  };
  return /** @type {TraceSummary} */ (deepFreeze(summary));
}
