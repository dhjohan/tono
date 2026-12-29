/**
 * Phase F real protected hook-mutation evidence (`MI-HOOK-001`, ADR 0006).
 *
 * Boots the hook-mutation guest, which subscribes to the tool_call hook and registers
 * one target tool. A public faux provider emits one model-issued target call. When pi
 * fires the tool_call event the adapter bridges a frozen, host-stamped snapshot to the
 * guest; the guest expresses an explicit tool-argument mutation intent that the host
 * must ignore. The harness requires the target tool to have run with the ORIGINAL
 * command, exactly one wrapper-owned `host_hook_denied` denial for the `tool_call`
 * hook, the complete adapter lifecycle trace, and a graceful pi exit.
 *
 * This fixture-scoped case proves only the exercised tool_call mutation boundary.
 * Hooks beyond tool_call, UI frames, rate limiting, network behavior, and general guest
 * cleanup remain `not-run`.
 */

import { randomUUID } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { buildMinimalEnvironment } from '../../src/bootstrap/environment.mjs';
import { createProtectedPlan, startProtectedPi } from '../../src/bootstrap/membrane-pi.mjs';
import { readExpectedAdapterDigest } from '../../src/bootstrap/adapter-digest.mjs';
import { createRunId } from '../../src/bootstrap/trace.mjs';
import { MODEL_ID, PROVIDER_ID } from '../../fixtures/host-adapter/faux-ids.mjs';
import { policyPackBackendOptions, selectHostEvidenceBackend } from './host-adapter-backend.mjs';
import { parseHostEvidence } from './host-adapter-reload-evidence.mjs';
import {
  createRpcClient,
  readTraceRecords,
  requireSuccess,
  stopChild,
  waitForIdle,
} from './host-adapter-reload-run.mjs';
import {
  collectToolResults,
  evaluateHookMutationEvidence,
} from './host-adapter-hook-mutation-evidence.mjs';

const repoRoot = resolve(fileURLToPath(new URL('../..', import.meta.url)));
const rawReportDir = join(repoRoot, 'reports', 'bootstrap', 'raw');
const packRoot = join(repoRoot, 'fixtures', 'host-adapter', 'policy-pack-hook-mutation');
const adapterPath = join(
  repoRoot,
  'fixtures',
  'host-adapter',
  'pi-hook-mutation-test-extension.mjs',
);
const adapterDigestPath = join(
  repoRoot,
  'fixtures',
  'host-adapter',
  'pi-hook-mutation-test-extension.sha256',
);
const adapterBundleManifestPath = join(
  repoRoot,
  'fixtures',
  'host-adapter',
  'pi-hook-mutation-adapter-bundle.json',
);
const adapterBundleDigestPath = join(
  repoRoot,
  'fixtures',
  'host-adapter',
  'pi-hook-mutation-adapter-bundle.sha256',
);

export const HOST_ADAPTER_HOOK_MUTATION_CASE_ID = 'PI-HOST-ADAPTER-HOOK-MUTATION';
const EXPECTED_PLUGIN_ID = 'host-adapter-hook-mutation-fixture';

/**
 * @typedef {import('node:child_process').ChildProcessWithoutNullStreams} RpcChild
 */

async function main() {
  const [major, minor] = process.versions.node.split('.').map(Number);
  if (major < 22 || (major === 22 && minor < 19)) {
    process.stderr.write(
      `Host-adapter hook-mutation evidence requires Node >=22.19.0; current ${process.versions.node}\n`,
    );
    return 2;
  }
  const policyDigest = readFileSync(join(packRoot, 'policy.sha256'), 'utf8').trim();
  const adapterDigest = readExpectedAdapterDigest(adapterDigestPath);
  const adapterBundleDigest = readFileSync(adapterBundleDigestPath, 'utf8').trim();
  const backend = selectHostEvidenceBackend();
  const runId = createRunId();
  const safe = `${HOST_ADAPTER_HOOK_MUTATION_CASE_ID.toLowerCase()}-${runId.replaceAll(':', '-')}`;
  const runRoot = mkdtempSync(join(tmpdir(), 'tono-host-hook-mutation-'));
  const traceFile = join(rawReportDir, `${safe}.jsonl`);
  const evidenceFile = join(rawReportDir, `${safe}.evidence.jsonl`);
  mkdirSync(rawReportDir, { recursive: true });

  /** @type {string | null} */
  let errorMessage = null;
  /** @type {import('./host-adapter-hook-mutation-evidence.mjs').ToolResultEvidence[]} */
  let toolResults = [];
  let assistantText = '';
  /** @type {RpcChild | null} */
  let child = null;
  /** @type {ReturnType<typeof createRpcClient> | null} */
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
      hostEvidencePath: evidenceFile,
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
    child = /** @type {import('node:child_process').ChildProcessWithoutNullStreams} */ (
      startProtectedPi(plan)
    );
    rpc = createRpcClient(child);
    requireSuccess(
      await rpc.send({ type: 'set_model', provider: PROVIDER_ID, modelId: MODEL_ID }),
      'set_model before hook-mutation prompt',
    );
    requireSuccess(
      await rpc.send({ type: 'prompt', message: 'call the approved hook mutation target tool' }),
      'hook-mutation prompt',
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
    const traceError = error instanceof Error ? error.message : String(error);
    errorMessage = errorMessage === null ? `final trace is invalid: ${traceError}` : errorMessage;
  }
  /** @type {ReadonlyArray<Readonly<Record<string, unknown>>> | null} */
  let hostEvidence = null;
  /** @type {string | null} */
  let hostEvidenceError = null;
  try {
    if (!existsSync(evidenceFile)) {
      throw new TypeError('host evidence file was not created');
    }
    hostEvidence = parseHostEvidence(readFileSync(evidenceFile, 'utf8'));
  } catch (error) {
    hostEvidenceError =
      error instanceof TypeError ? error.message : 'host evidence file could not be read';
  }

  const evaluation = evaluateHookMutationEvidence({
    toolResults,
    assistantText,
    errorMessage,
    records,
    expectedRunId: runId,
    expectedPluginId: EXPECTED_PLUGIN_ID,
    hostEvidence,
    hostEvidenceError,
    hostExitCode: shutdownResult?.exitCode ?? null,
    hostSignalCode: shutdownResult?.signalCode ?? null,
    hostForcedTermination: shutdownResult?.forcedTermination ?? false,
  });
  const report = {
    schemaVersion: 1,
    component: 'host-adapter-hook-mutation',
    caseId: `${HOST_ADAPTER_HOOK_MUTATION_CASE_ID}-${randomUUID().slice(0, 8)}`,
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
    hostEvidenceReference: relative(repoRoot, evidenceFile).replaceAll('\\', '/'),
    notRunCases: [
      'MI-HOOK-002',
      'MI-UI-001',
      'MI-UI-002',
      'MI-RATE-001',
      'MI-NET-001',
      'MI-NET-002',
      'MI-ENV-002',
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
