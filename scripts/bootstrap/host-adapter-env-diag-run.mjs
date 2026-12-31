/**
 * Phase F environment-diagnostic evidence (raw diagnostic leak boundary).
 *
 * Loads the Membrane adapter and a public faux provider into one protected pi
 * launch. The faux provider emits one model-issued `kernel_env_diag` call through
 * pi's normal tool pipeline. The guest returns a hostile error frame whose message
 * carries a secret, an absolute host path, an environment value, and forbidden
 * control bytes. The harness requires the exact bounded fixed text and bounded
 * details, and that no raw content reaches the pi transcript, the report, or the
 * trace. The harness verifies the exact bounded result shape, final assistant text,
 * sanitized trace lifecycle, and graceful pi exit.
 *
 * This fixture-scoped case proves only the exercised bounded-failure path for the raw
 * diagnostic sanitization boundary; it does not prove arbitrary guest compatibility,
 * hooks, UI rendering, rate limiting, network behavior, or general guest cleanup.
 * Those cases remain `not-run`.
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
import { MODEL_ID, PROVIDER_ID } from '../../fixtures/host-adapter/faux-ids.mjs';
import { policyPackBackendOptions, selectHostEvidenceBackend } from './host-adapter-backend.mjs';
import { collectToolResults, evaluateEnvDiagEvidence } from './host-adapter-env-diag-evidence.mjs';
import { writeShutdownDiagnostics } from './host-adapter-shutdown-diagnostics.mjs';

const repoRoot = resolve(fileURLToPath(new URL('../..', import.meta.url)));
const rawReportDir = join(repoRoot, 'reports', 'bootstrap', 'raw');
const packRoot = join(repoRoot, 'fixtures', 'host-adapter', 'policy-pack-env-diag');
const adapterPath = join(repoRoot, 'fixtures', 'host-adapter', 'pi-env-diag-test-extension.mjs');
const adapterDigestPath = join(
  repoRoot,
  'fixtures',
  'host-adapter',
  'pi-env-diag-test-extension.sha256',
);
const adapterBundleManifestPath = join(
  repoRoot,
  'fixtures',
  'host-adapter',
  'pi-env-diag-adapter-bundle.json',
);
const adapterBundleDigestPath = join(
  repoRoot,
  'fixtures',
  'host-adapter',
  'pi-env-diag-adapter-bundle.sha256',
);

export const HOST_ADAPTER_ENV_DIAG_CASE_ID = 'PI-HOST-ADAPTER-ENV-DIAG';

/**
 * @typedef {import('node:child_process').ChildProcessWithoutNullStreams} RpcChild
 * @typedef {{ send: (command: Record<string, unknown>) => Promise<Record<string, unknown>>, close: () => void, stderrTail: () => string }} RpcClient
 */

/**
 * @param {RpcChild} child
 * @returns {RpcClient}
 */
function createRpcClient(child) {
  let nextId = 0;
  /** @type {Map<string, { resolve: (value: Record<string, unknown>) => void, reject: (reason: Error) => void, timer: NodeJS.Timeout }>} */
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
  child.once('error', (error) => {
    for (const request of pending.values()) {
      clearTimeout(request.timer);
      request.reject(error);
    }
    pending.clear();
  });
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
        }, 30_000);
        pending.set(id, { resolve, reject, timer });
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
 * @param {RpcChild} child
 * @param {number} [graceMs]
 * @returns {Promise<{ exitCode: number | null, signalCode: string | null, forcedTermination: boolean }>}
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

/**
 * @param {Record<string, unknown>} response
 * @param {string} command
 */
function requireSuccess(response, command) {
  if (response.success !== true) {
    throw new Error(`${command} failed: ${String(response.error)}`);
  }
  return response;
}

/**
 * @param {RpcClient} rpc
 */
async function waitForIdle(rpc) {
  for (let attempt = 0; attempt < 100; attempt += 1) {
    const state = requireSuccess(await rpc.send({ type: 'get_state' }), 'get_state');
    const data = /** @type {Record<string, unknown>} */ (state.data);
    if (data.isStreaming === false) {
      return data;
    }
    await new Promise((resolve) => {
      setTimeout(resolve, 100);
    });
  }
  throw new Error('pi did not become idle after the environment diagnostic prompt');
}

async function main() {
  const [major, minor] = process.versions.node.split('.').map(Number);
  if (major < 22 || (major === 22 && minor < 19)) {
    process.stderr.write(
      `Host-adapter environment-diagnostic evidence requires Node >=22.19.0; current ${process.versions.node}\n`,
    );
    return 2;
  }
  const policyDigest = readFileSync(join(packRoot, 'policy.sha256'), 'utf8').trim();
  const adapterDigest = readExpectedAdapterDigest(adapterDigestPath);
  const adapterBundleDigest = readFileSync(adapterBundleDigestPath, 'utf8').trim();
  const backend = selectHostEvidenceBackend();
  const runId = createRunId();
  const safe = `${HOST_ADAPTER_ENV_DIAG_CASE_ID.toLowerCase()}-${runId.replaceAll(':', '-')}`;
  const runRoot = mkdtempSync(join(tmpdir(), 'tono-host-env-diag-'));
  const traceFile = join(rawReportDir, `${safe}.jsonl`);
  mkdirSync(rawReportDir, { recursive: true });
  /** @type {string | null} */
  let errorMessage = null;
  /** @type {import('./host-adapter-env-diag-evidence.mjs').ToolResultEvidence[]} */
  let toolResults = [];
  let assistantText = '';
  /** @type {RpcChild | null} */
  let child = null;
  /** @type {RpcClient | null} */
  let rpc = null;
  /** @type {{ exitCode: number | null, signalCode: string | null, forcedTermination: boolean } | null} */
  let shutdownResult = null;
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
        manifestPath: adapterBundleManifestPath,
        bundleDigest: adapterBundleDigest,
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
    requireSuccess(
      await rpc.send({ type: 'set_model', provider: PROVIDER_ID, modelId: MODEL_ID }),
      'set_model',
    );
    requireSuccess(
      await rpc.send({ type: 'prompt', message: 'run the approved environment diagnostic tool' }),
      'prompt',
    );
    await waitForIdle(rpc);
    const messages = requireSuccess(await rpc.send({ type: 'get_messages' }), 'get_messages');
    toolResults = collectToolResults(messages.data);
    const last = requireSuccess(
      await rpc.send({ type: 'get_last_assistant_text' }),
      'get_last_assistant_text',
    );
    const lastData = /** @type {Record<string, unknown>} */ (last.data);
    assistantText = typeof lastData.text === 'string' ? lastData.text : '';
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
      // Best-effort local cleanup; not guest cleanup evidence.
    }
  }

  /** @type {import('../../src/bootstrap/trace.mjs').TraceRecord[]} */
  let records = [];
  try {
    records = readTraceRecords(traceFile);
  } catch (error) {
    errorMessage ??= error instanceof Error ? error.message : String(error);
  }
  if (shutdownResult?.forcedTermination === true) {
    writeShutdownDiagnostics({
      caseId: HOST_ADAPTER_ENV_DIAG_CASE_ID,
      runId,
      stderr: rpc?.stderrTail() ?? '',
      records,
    });
  }
  const evaluation = evaluateEnvDiagEvidence({
    toolResults,
    assistantText,
    errorMessage,
    records,
    expectedRunId: runId,
    hostExitCode: shutdownResult?.exitCode ?? null,
    hostSignalCode: shutdownResult?.signalCode ?? null,
    hostForcedTermination: shutdownResult?.forcedTermination ?? false,
  });
  const notRunCases = [
    'MI-ENV-001',
    'MI-HOOK-001',
    'MI-HOOK-002',
    'MI-NET-001',
    'MI-NET-002',
    'MI-UI-001',
    'MI-UI-002',
    'MI-RATE-001',
  ];
  if (evaluation.status !== 'pass') {
    notRunCases.splice(0, 0, 'MI-ENV-002');
  }
  const report = {
    schemaVersion: 1,
    component: 'host-adapter-env-diag',
    caseId: `${HOST_ADAPTER_ENV_DIAG_CASE_ID}-${randomUUID().slice(0, 8)}`,
    status: evaluation.status,
    host: 'pi',
    nodeVersion: process.versions.node,
    platform: process.platform,
    arch: process.arch,
    policyDigest,
    adapterDigest,
    adapterBundleDigest,
    kernelBackend: backend.kind,
    provider: PROVIDER_ID,
    model: MODEL_ID,
    toolResults,
    assistantText,
    hostExitCode: shutdownResult?.exitCode ?? null,
    hostSignalCode: shutdownResult?.signalCode ?? null,
    hostForcedTermination: shutdownResult?.forcedTermination ?? false,
    failures: evaluation.failures,
    traceReference: relative(repoRoot, traceFile).replaceAll('\\', '/'),
    notRunCases,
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
