/**
 * Bounded, identity-aware absence verification for the Windows Tier 2
 * `TIER2-KILL-TREE` case.
 *
 * A single `Get-Process` sample taken immediately after the timeout kill
 * races the OS reaping the killed tree from the process table, and cannot
 * distinguish a surviving child from a recycled PID. This module polls for
 * absence within a bounded deadline and compares the creation time the probe
 * recorded for each PID: a PID that now belongs to a process with a different
 * creation time means the original child is gone, while the same PID with the
 * recorded creation time is a survivor. A query failure never counts as gone;
 * a survivor at the deadline fails the case, preserving the negative control.
 */

import { spawnSync } from 'node:child_process';

/**
 * @typedef {Object} SleepProbeIdentity
 * @property {'CHILD' | 'GRANDCHILD'} role
 * @property {number} pid
 * @property {string | null} created FILETIME (100ns ticks since 1601) recorded by the probe; null when the guest did not report one
 */

/**
 * @typedef {Object} ProcessQueryEntry
 * @property {number} pid
 * @property {string} created expected creation FILETIME as decimal digits
 */

/**
 * @typedef {Object} ProcessQueryOutcome
 * @property {boolean} ok whether the query produced a complete determination
 * @property {Map<number, 'absent' | 'present' | 'recycled'>} states per queried PID
 */

const PROCESS_STATES = new Set(['absent', 'present', 'recycled']);
const CREATION_PATTERN = /^\d{15,19}$/;

/**
 * One PowerShell invocation for the whole poll. The expected PIDs and creation
 * times arrive as JSON on stdin (never interpolated into the command text), and
 * each result is one JSON line: `{"pid":N,"state":"absent"|"present"|"recycled"}`.
 * A PID with no matching process is `absent`; a PID whose process has the
 * expected creation time is `present` (a survivor); the same PID owned by a
 * process with a different creation time is `recycled` (the original child is
 * gone). An unreadable creation time fails closed as `present`.
 */
const POWERSHELL_QUERY = String.raw`
$ErrorActionPreference = "SilentlyContinue"
try { $entries = [Console]::In.ReadToEnd() | ConvertFrom-Json } catch { exit 3 }
foreach ($e in $entries) {
  $p = Get-Process -Id ([int]$e.pid) -ErrorAction SilentlyContinue
  if ($null -eq $p) {
    Write-Output ('{"pid":' + $e.pid + ',"state":"absent"}')
    continue
  }
  $created = $null
  try { $created = $p.StartTime.ToUniversalTime().ToFileTimeUtc().ToString() } catch {}
  if ($null -eq $created -or [string]::Equals($created, [string]$e.created)) {
    Write-Output ('{"pid":' + $e.pid + ',"state":"present"}')
  } else {
    Write-Output ('{"pid":' + $e.pid + ',"state":"recycled"}')
  }
}
`;

/**
 * Parse the child-process identities the sleep probe reports. On Windows each
 * line also carries ` CREATED:<filetime>`; the optional group keeps the Linux
 * format (and the pre-fix format) parseable.
 *
 * @param {string} stdout
 * @returns {SleepProbeIdentity[]}
 */
export function parseSleepProbeIdentities(stdout) {
  const identities = [];
  for (const match of stdout.matchAll(
    /^(CHILD|GRANDCHILD):(\d+)(?: DEPTH:(\d+))?(?: CREATED:(\d+))?$/gm,
  )) {
    identities.push({
      role: /** @type {'CHILD' | 'GRANDCHILD'} */ (match[1]),
      pid: Number(match[2]),
      created: match[4] ?? null,
    });
  }
  return identities;
}

/**
 * @param {unknown} entry
 * @returns {ProcessQueryEntry | null}
 */
function toQueryEntry(entry) {
  if (typeof entry !== 'object' || entry === null) {
    return null;
  }
  const record = /** @type {{ pid?: unknown, created?: unknown }} */ (entry);
  if (typeof record.pid !== 'number' || !Number.isSafeInteger(record.pid) || record.pid <= 0) {
    return null;
  }
  if (typeof record.created !== 'string' || !CREATION_PATTERN.test(record.created)) {
    return null;
  }
  return { pid: record.pid, created: record.created };
}

/**
 * Parse the per-line query output. Any malformed line, unknown state, or
 * missing per-PID determination makes the whole query fail closed as not-ok.
 *
 * @param {string} stdout
 * @param {ProcessQueryEntry[]} entries
 * @returns {ProcessQueryOutcome}
 */
export function parseProcessQueryOutput(stdout, entries) {
  const states = new Map();
  for (const line of String(stdout).split(/\r?\n/)) {
    const trimmed = line.trim();
    if (trimmed === '') {
      continue;
    }
    let parsed;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      return { ok: false, states: new Map() };
    }
    if (typeof parsed !== 'object' || parsed === null) {
      return { ok: false, states: new Map() };
    }
    const record = /** @type {{ pid?: unknown, state?: unknown }} */ (parsed);
    const pid = Number(record.pid);
    if (!Number.isSafeInteger(pid) || pid <= 0) {
      return { ok: false, states: new Map() };
    }
    if (typeof record.state !== 'string' || !PROCESS_STATES.has(record.state)) {
      return { ok: false, states: new Map() };
    }
    if (states.has(pid)) {
      // Duplicate lines for one pid make the determination ambiguous; fail closed.
      return { ok: false, states: new Map() };
    }
    states.set(pid, /** @type {'absent' | 'present' | 'recycled'} */ (record.state));
  }
  /** @type {Set<number>} */
  const expectedPids = new Set();
  for (const entry of entries) {
    if (expectedPids.has(entry.pid)) {
      return { ok: false, states: new Map() };
    }
    expectedPids.add(entry.pid);
  }
  for (const entry of entries) {
    if (!states.has(entry.pid)) {
      return { ok: false, states: new Map() };
    }
  }
  return { ok: true, states };
}

/**
 * Production query: one `powershell.exe` invocation with the expected entries
 * as stdin JSON. A spawn error, timeout, non-zero exit, malformed output, or a
 * missing per-PID line makes the whole query fail closed as not-ok; the caller
 * retries until its deadline.
 *
 * @type {(entries: ProcessQueryEntry[]) => ProcessQueryOutcome}
 */
export function queryProcessStates(entries) {
  const result = spawnSync(
    'powershell.exe',
    ['-NoProfile', '-NonInteractive', '-Command', POWERSHELL_QUERY],
    {
      encoding: 'utf8',
      input: JSON.stringify(entries),
      timeout: 10_000,
    },
  );
  if (result.error !== null && result.error !== undefined) {
    return { ok: false, states: new Map() };
  }
  if (result.status !== 0) {
    return { ok: false, states: new Map() };
  }
  return parseProcessQueryOutput(String(result.stdout), entries);
}

/**
 * @typedef {Object} ProcessAbsenceResult
 * @property {boolean} gone whether every expected process was confirmed gone
 * @property {Array<{ pid: number, created: string, state: 'absent' | 'present' | 'recycled' | 'unknown' }>} entries final per-PID state
 * @property {number} waitedMs bounded wall time consumed
 * @property {string | null} error why the check could not complete, if any
 */

/**
 * Bounded, identity-aware absence verification. Polls `execute` until every
 * expected PID is `absent` or `recycled`, the deadline expires, or a survivor
 * remains at the deadline. `unknown` (query failure) never counts as gone; a
 * surviving process whose creation time matches the probe record always fails
 * the check, and a process still present after the full window fails the case.
 *
 * @param {ProcessQueryEntry[]} entries
 * @param {{
 *   deadlineMs?: number,
 *   pollMs?: number,
 *   execute?: (entries: ProcessQueryEntry[]) => ProcessQueryOutcome,
 *   now?: () => number,
 *   sleep?: (ms: number) => Promise<void>,
 * }} [options]
 * @returns {Promise<ProcessAbsenceResult>}
 */
export async function verifyProcessesGone(entries, options = {}) {
  const {
    deadlineMs = 5000,
    pollMs = 100,
    execute = queryProcessStates,
    now = () => Date.now(),
    sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
  } = options;
  if (!Array.isArray(entries) || entries.length === 0) {
    return { gone: false, entries: [], waitedMs: 0, error: 'no expected identities' };
  }
  /** @type {ProcessQueryEntry[]} */
  const validated = [];
  for (const entry of entries) {
    const queryEntry = toQueryEntry(entry);
    if (queryEntry === null) {
      return {
        gone: false,
        entries: [],
        waitedMs: 0,
        error: 'invalid expected identity',
      };
    }
    validated.push(queryEntry);
  }
  const startedAt = now();
  const deadline = startedAt + deadlineMs;
  /**
   * One query attempt: either a complete per-PID determination, or an
   * `unknown` state for every expected PID with a recorded error.
   * @returns {{ error: string | null, entries: ProcessAbsenceResult['entries'] }}
   */
  const queryOnce = () => {
    const outcome = execute(validated);
    if (outcome.ok) {
      return {
        error: null,
        entries: validated.map((entry) => ({
          pid: entry.pid,
          created: entry.created,
          state: /** @type {'absent' | 'present' | 'recycled'} */ (outcome.states.get(entry.pid)),
        })),
      };
    }
    return {
      error: 'process query failed',
      entries: validated.map((entry) => ({
        pid: entry.pid,
        created: entry.created,
        state: /** @type {'unknown'} */ ('unknown'),
      })),
    };
  };
  for (;;) {
    const attempt = queryOnce();
    if (attempt.error === null && attempt.entries.every((state) => state.state !== 'present')) {
      return { gone: true, entries: attempt.entries, waitedMs: now() - startedAt, error: null };
    }
    if (now() >= deadline) {
      return {
        gone: false,
        entries: attempt.entries,
        waitedMs: now() - startedAt,
        error: attempt.error,
      };
    }
    await sleep(pollMs);
  }
}
