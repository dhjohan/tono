/**
 * Phase F host-adapter startup evidence.
 *
 * Launches the pinned pi host through the wrapper-owned protected plan, loads the real
 * host adapter from `src/membrane/host/pi-extension.mjs`, verifies adapter readiness and
 * shutdown disposal in the sanitized trace, and writes a raw local report.
 *
 * This proves startup/readiness/disposal only. It does not invoke a guest tool through
 * pi and does not turn any Phase F runtime case into a pass.
 */

import { randomUUID } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { once } from 'node:events';
import { tmpdir } from 'node:os';
import { join, relative, resolve } from 'node:path';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';

import { buildMinimalEnvironment } from '../../src/bootstrap/environment.mjs';
import { createProtectedPlan, startProtectedPi } from '../../src/bootstrap/membrane-pi.mjs';
import { readExpectedAdapterDigest } from '../../src/bootstrap/adapter-digest.mjs';
import { createRunId, readTraceRecords } from '../../src/bootstrap/trace.mjs';
import { HOST_ADAPTER_IDENTITY } from '../../src/membrane/host/adapter.mjs';
import { policyPackBackendOptions, selectHostEvidenceBackend } from './host-adapter-backend.mjs';
import { writeShutdownDiagnostics } from './host-adapter-shutdown-diagnostics.mjs';

const repoRoot = resolve(fileURLToPath(new URL('../..', import.meta.url)));
const rawReportDir = join(repoRoot, 'reports', 'bootstrap', 'raw');
const packRoot = join(repoRoot, 'fixtures', 'host-adapter', 'policy-pack');
const adapterPath = join(repoRoot, 'src', 'membrane', 'host', 'pi-extension.mjs');
const adapterDigestPath = join(repoRoot, 'fixtures', 'host-adapter', 'pi-extension.sha256');

export const HOST_ADAPTER_STARTUP_CASE_ID = 'PI-HOST-ADAPTER-STARTUP';

/**
 * @typedef {import('../../src/bootstrap/trace.mjs').TraceRecord} TraceRecord
 * @typedef {import('node:child_process').ChildProcessWithoutNullStreams} RpcChild
 */

/**
 * Fail-closed startup evaluator. Pure so tests can supply fake trace records.
 *
 * @param {{
 *   records: TraceRecord[],
 *   errorMessage: string | null,
 *   expectedRunId?: string,
 *   expectedAdapterDigest?: string | null,
 *   hostExitCode?: number | null,
 *   hostSignalCode?: string | null,
 *   hostForcedTermination?: boolean,
 * }} input
 * @returns {{ status: 'pass' | 'fail', failures: string[], counts: Record<string, number> }}
 */
export function evaluateHostAdapterStartup(input) {
  const adapterRecords = input.records.filter(
    (record) => record.identity === HOST_ADAPTER_IDENTITY,
  );
  const counts = {
    hostSpawn: input.records.filter((record) => record.eventType === 'host_spawn').length,
    adapterImport: adapterRecords.filter((record) => record.eventType === 'adapter_import').length,
    ready: adapterRecords.filter((record) => record.eventType === 'membrane_ready').length,
    dispose: adapterRecords.filter((record) => record.eventType === 'adapter_dispose').length,
    canary: input.records.filter(
      (record) => record.eventType === 'canary_import' || record.eventType === 'canary_factory',
    ).length,
    pluginMount: input.records.filter((record) => record.eventType === 'plugin_mount').length,
  };
  /** @type {string[]} */
  const failures = [];
  if (input.errorMessage !== null) {
    failures.push(`case reported error: ${input.errorMessage}`);
  }
  const runIds = new Set(input.records.map((record) => record.runId));
  if (
    input.records.length === 0 ||
    runIds.size !== 1 ||
    input.records.some((record) => record.host !== 'pi' || record.launchMode !== 'managed') ||
    (input.expectedRunId !== undefined &&
      input.records.some((record) => record.runId !== input.expectedRunId))
  ) {
    failures.push('trace records do not share the expected managed pi run provenance');
  }
  if (
    input.expectedAdapterDigest !== undefined &&
    adapterRecords.some((record) => record.artifactDigest !== input.expectedAdapterDigest)
  ) {
    failures.push('adapter trace records do not carry the expected adapter digest');
  }
  if (
    'hostExitCode' in input &&
    (input.hostExitCode !== 0 ||
      input.hostSignalCode !== null ||
      input.hostForcedTermination === true)
  ) {
    failures.push('host did not exit gracefully with code 0 and no signal');
  }
  if (counts.hostSpawn !== 1) {
    failures.push(`expected exactly 1 host_spawn, found ${counts.hostSpawn}`);
  }
  if (counts.adapterImport !== 1) {
    failures.push(`expected exactly 1 adapter_import, found ${counts.adapterImport}`);
  }
  if (counts.ready !== 1) {
    failures.push(`expected exactly 1 membrane_ready, found ${counts.ready}`);
  }
  if (counts.dispose < 1) {
    failures.push('expected at least 1 adapter_dispose after shutdown');
  }
  if (counts.canary !== 0) {
    failures.push(`expected 0 canary events, found ${counts.canary}`);
  }
  if (counts.pluginMount !== 0) {
    failures.push(`expected 0 plugin_mount events, found ${counts.pluginMount}`);
  }
  return { status: failures.length === 0 ? 'pass' : 'fail', failures, counts };
}

/**
 * @param {RpcChild} child
 */
function createRpcClient(child) {
  let nextId = 0;
  /** @type {Map<string, { resolve: (value: Record<string, unknown>) => void; timer: NodeJS.Timeout }>} */
  const pending = new Map();
  /** @type {string[]} */
  const stderrChunks = [];
  const lines = createInterface({ input: child.stdout });
  lines.on('line', (line) => {
    /** @type {unknown} */
    let message;
    try {
      message = JSON.parse(line);
    } catch {
      return;
    }
    if (typeof message !== 'object' || message === null) {
      return;
    }
    const record = /** @type {Record<string, unknown>} */ (message);
    if (record.type === 'response' && typeof record.id === 'string') {
      const request = pending.get(record.id);
      if (request === undefined) {
        return;
      }
      clearTimeout(request.timer);
      pending.delete(record.id);
      request.resolve(record);
    }
  });
  child.stderr.setEncoding('utf8');
  child.stderr.on('data', (chunk) => stderrChunks.push(String(chunk)));
  return {
    /**
     * @param {Record<string, unknown>} command
     */
    send(command) {
      nextId += 1;
      const id = String(nextId);
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          pending.delete(id);
          reject(
            new Error(
              `timeout waiting for ${String(command.type)}; stderr=${stderrChunks.join('')}`,
            ),
          );
        }, 20_000);
        pending.set(id, { resolve, timer });
        child.stdin.write(`${JSON.stringify({ ...command, id })}\n`);
      });
    },
    close() {
      lines.close();
    },
    stderrTail() {
      return stderrChunks.join('');
    },
  };
}

/**
 * @typedef {Object} ChildShutdownResult
 * @property {number | null} exitCode
 * @property {string | null} signalCode
 * @property {boolean} forcedTermination
 */

/**
 * @param {RpcChild} child
 * @param {number} [graceMs]
 * @returns {Promise<ChildShutdownResult>}
 */
// Grace must exceed the Wasmtime backend's internal 3 s daemon-exit wait
// (backend.mjs terminate()) plus host teardown, or the harness SIGKILLs the host
// mid-dispose. 10 s matches the shared stopChild in host-adapter-reload-run.mjs.
async function stopChild(child, graceMs = 10_000) {
  if (child.exitCode !== null || child.signalCode !== null) {
    return { exitCode: child.exitCode, signalCode: child.signalCode, forcedTermination: false };
  }
  child.stdin.end();
  const closedGracefully = await Promise.race([
    once(child, 'close').then(() => true),
    new Promise((resolve) => {
      setTimeout(() => resolve(false), graceMs);
    }),
  ]);
  let forcedTermination = false;
  if (!closedGracefully && child.exitCode === null && child.signalCode === null) {
    forcedTermination = true;
    child.kill('SIGKILL');
    await Promise.race([
      once(child, 'close').then(() => true),
      new Promise((resolve) => {
        setTimeout(() => resolve(false), graceMs);
      }),
    ]);
  }
  return {
    exitCode: child.exitCode,
    signalCode: child.signalCode,
    forcedTermination,
  };
}

async function main() {
  const [major, minor] = process.versions.node.split('.').map(Number);
  if (major < 22 || (major === 22 && minor < 19)) {
    process.stderr.write(
      `Host-adapter evidence requires Node >=22.19.0; current ${process.versions.node}\n`,
    );
    return 2;
  }
  const policyDigest = readFileSync(join(packRoot, 'policy.sha256'), 'utf8').trim();
  const adapterDigest = readExpectedAdapterDigest(adapterDigestPath);
  const bundleDigest = readFileSync(
    join(repoRoot, 'fixtures', 'host-adapter', 'adapter-bundle.sha256'),
    'utf8',
  ).trim();
  const backend = selectHostEvidenceBackend();
  const runId = createRunId();
  const safe = `${HOST_ADAPTER_STARTUP_CASE_ID.toLowerCase()}-${runId.replaceAll(':', '-')}`;
  const runRoot = mkdtempSync(join(tmpdir(), 'tono-host-adapter-'));
  const traceFile = join(rawReportDir, `${safe}.jsonl`);
  mkdirSync(rawReportDir, { recursive: true });
  /** @type {string | null} */
  let errorMessage = null;
  /** @type {ReturnType<typeof createRpcClient> | null} */
  let rpc = null;
  /** @type {RpcChild | null} */
  let child = null;
  /** @type {ChildShutdownResult} */
  let shutdownResult = { exitCode: null, signalCode: null, forcedTermination: true };
  try {
    const plan = createProtectedPlan({
      adapterPath,
      expectedAdapterDigest: adapterDigest,
      runId,
      traceFile,
      runRoot,
      quarantinePath: join(runRoot, 'quarantine.json'),
      mode: 'rpc',
      environment: buildMinimalEnvironment(process.env, { PI_OFFLINE: '1' }),
      adapterBundle: {
        manifestPath: join(repoRoot, 'fixtures', 'host-adapter', 'adapter-bundle.json'),
        bundleDigest,
      },
      policyPack: {
        manifestPath: join(packRoot, 'membrane.manifest.json'),
        lockPath: join(packRoot, 'membrane.lock'),
        entryPath: join(packRoot, 'guest.mjs'),
        policyDigest,
        ...policyPackBackendOptions(backend),
      },
    });
    child = /** @type {RpcChild} */ (startProtectedPi(plan));
    rpc = createRpcClient(child);
    const state = await rpc.send({ type: 'get_state' });
    if (state.success !== true) {
      errorMessage = `get_state failed: ${String(state.error)}`;
    }
  } catch (error) {
    errorMessage = error instanceof Error ? error.message : String(error);
  } finally {
    rpc?.close();
    if (child !== null) {
      try {
        shutdownResult = await stopChild(child);
      } catch (error) {
        errorMessage ??= error instanceof Error ? error.message : String(error);
      }
    }
    try {
      rmSync(runRoot, { recursive: true, force: true });
    } catch {
      // Local temporary cleanup is best-effort and is not guest cleanup evidence.
    }
  }

  /** @type {TraceRecord[]} */
  let records = [];
  try {
    records = readTraceRecords(traceFile);
  } catch (error) {
    errorMessage ??= error instanceof Error ? error.message : String(error);
  }
  if (child !== null && shutdownResult.forcedTermination) {
    writeShutdownDiagnostics({
      caseId: HOST_ADAPTER_STARTUP_CASE_ID,
      runId,
      stderr: rpc?.stderrTail() ?? '',
      records,
    });
  }
  const evaluation = evaluateHostAdapterStartup({
    records,
    errorMessage,
    expectedRunId: runId,
    expectedAdapterDigest: adapterDigest,
    hostExitCode: shutdownResult.exitCode,
    hostSignalCode: shutdownResult.signalCode,
    hostForcedTermination: shutdownResult.forcedTermination,
  });
  const report = {
    schemaVersion: 1,
    component: 'host-adapter-startup',
    caseId: `${HOST_ADAPTER_STARTUP_CASE_ID}-${randomUUID().slice(0, 8)}`,
    status: evaluation.status,
    identity: HOST_ADAPTER_IDENTITY,
    hostVersion: '1.8.0',
    policyDigest,
    adapterDigest,
    adapterBundleDigest: bundleDigest,
    kernelBackend: backend.kind,
    hostExitCode: shutdownResult.exitCode,
    hostSignalCode: shutdownResult.signalCode,
    hostForcedTermination: shutdownResult.forcedTermination,
    counts: evaluation.counts,
    failures: evaluation.failures,
    traceReference: relative(repoRoot, traceFile).replaceAll('\\', '/'),
    notRunCases: [
      'PI-PROTECTED-001',
      'MI-TOOL-001',
      'MI-HOOK-001',
      'MI-HOOK-002',
      'MI-UI-001',
      'MI-UI-002',
      'MI-CRASH-001',
      'MI-NET-001',
      'MI-NET-002',
      'MI-ENV-001',
    ],
  };
  writeFileSync(
    join(rawReportDir, `${safe}.report.json`),
    `${JSON.stringify(report, null, 2)}\n`,
    'utf8',
  );
  process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  return evaluation.status === 'pass' ? 0 : 1;
}

const isMainModule =
  typeof process.argv[1] === 'string' &&
  resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMainModule) {
  process.exitCode = await main();
}
