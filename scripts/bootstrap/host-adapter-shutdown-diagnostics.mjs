/**
 * Bounded shutdown diagnostics for the host-adapter evidence runners.
 *
 * When the harness is forced to SIGKILL a pi host that did not exit within the
 * shutdown grace period, the evidence report records only the termination
 * status. This helper emits the two bounded facts that localize the hang —
 * the host stderr tail and the trace event sequence — to stderr, never into
 * the frozen evidence report, so a CI occurrence is diagnosable from the job
 * log alone. Both inputs are bounded: the stderr tail is capped at 4096
 * characters (the same cap the RPC timeout messages use) and the trace
 * summary at the last 20 events.
 */

/**
 * @typedef {import('../../src/bootstrap/trace.mjs').TraceRecord} TraceRecord
 */

const STDERR_TAIL_LIMIT = 4096;
const TRACE_SUMMARY_LIMIT = 20;

/**
 * @param {{ caseId: string, runId: string, stderr: string, records: TraceRecord[] }} input
 * @returns {void}
 */
export function writeShutdownDiagnostics({ caseId, runId, stderr, records }) {
  process.stderr.write(
    `shutdown-diagnostics: case=${caseId} runId=${runId} forcedTermination=true\n`,
  );
  process.stderr.write(
    `shutdown-diagnostics: host-stderr-tail (last ${STDERR_TAIL_LIMIT} characters): ${stderr.slice(-STDERR_TAIL_LIMIT)}\n`,
  );
  const shown = records.slice(-TRACE_SUMMARY_LIMIT);
  const sequence = shown
    .map((record) => `${record.eventType}@${record.monotonicTimestamp}(pid=${record.pid})`)
    .join(' ');
  process.stderr.write(
    `shutdown-diagnostics: trace-events (last ${shown.length} of ${records.length}): ${sequence === '' ? '<none>' : sequence}\n`,
  );
}
