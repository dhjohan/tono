/**
 * Phase F real protected rate-quarantine evidence (`MI-RATE-001`, ADR 0006 decision 6).
 *
 * Boots the rate-quarantine guest, which sends six RAW ui.commit_frame frames at boot: five
 * oversized frames are dropped on the byte quota (the fifth strike trips the breaker and
 * emits guest_quarantine_enter), then a small frame is denied by quarantined admission with
 * E_GUEST_QUARANTINED, and the probe echoes all six responses. The harness requires five
 * maxFrameBytes drops, one E_GUEST_QUARANTINED quarantine denial, zero renders, clean
 * disposal, and a graceful pi exit.
 *
 * This fixture-scoped case proves only the exercised flood-quarantine boundary.
 * MI-NET-001/002, MI-ENV-002, and general guest cleanup remain not-run.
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
import { collectToolResults } from './host-adapter-result-bound-evidence.mjs';
import { evaluateRateQuarantineEvidence } from './host-adapter-rate-evidence.mjs';

const repoRoot = resolve(fileURLToPath(new URL('../..', import.meta.url)));
const rawReportDir = join(repoRoot, 'reports', 'bootstrap', 'raw');
const packRoot = join(repoRoot, 'fixtures', 'host-adapter', 'policy-pack-rate');
const adapterPath = join(repoRoot, 'fixtures', 'host-adapter', 'pi-rate-test-extension.mjs');
const adapterDigestPath = join(
  repoRoot,
  'fixtures',
  'host-adapter',
  'pi-rate-test-extension.sha256',
);
const adapterBundleManifestPath = join(
  repoRoot,
  'fixtures',
  'host-adapter',
  'pi-rate-adapter-bundle.json',
);
const adapterBundleDigestPath = join(
  repoRoot,
  'fixtures',
  'host-adapter',
  'pi-rate-adapter-bundle.sha256',
);

export const HOST_ADAPTER_RATE_QUARANTINE_CASE_ID = 'PI-HOST-ADAPTER-RATE-QUARANTINE';
const EXPECTED_PLUGIN_ID = 'host-adapter-rate-quarantine-fixture';

async function main() {
  const [major, minor] = process.versions.node.split('.').map(Number);
  if (major < 22 || (major === 22 && minor < 19)) {
    process.stderr.write(
      `Host-adapter rate-quarantine evidence requires Node >=22.19.0; current ${process.versions.node}\n`,
    );
    return 2;
  }
  const policyDigest = readFileSync(join(packRoot, 'policy.sha256'), 'utf8').trim();
  const adapterDigest = readExpectedAdapterDigest(adapterDigestPath);
  const adapterBundleDigest = readFileSync(adapterBundleDigestPath, 'utf8').trim();
  const backend = selectHostEvidenceBackend();
  const runId = createRunId();
  const safe = `${HOST_ADAPTER_RATE_QUARANTINE_CASE_ID.toLowerCase()}-${runId.replaceAll(':', '-')}`;
  const runRoot = mkdtempSync(join(tmpdir(), 'tono-host-rate-quarantine-'));
  const traceFile = join(rawReportDir, `${safe}.jsonl`);
  const evidenceFile = join(rawReportDir, `${safe}.evidence.jsonl`);
  mkdirSync(rawReportDir, { recursive: true });

  /** @type {string | null} */
  let errorMessage = null;
  /** @type {import('./host-adapter-result-bound-evidence.mjs').ToolResultEvidence[]} */
  let toolResults = [];
  let assistantText = '';
  /** @type {import('../../src/bootstrap/trace.mjs').TraceRecord[]} */
  let records = [];
  /** @type {ReadonlyArray<Readonly<Record<string, unknown>>> | null} */
  let hostEvidence = null;
  /** @type {string | null} */
  let hostEvidenceError = null;
  /** @type {{ exitCode: number | null, signalCode: string | null, forcedTermination: boolean } | null} */
  let shutdownResult = null;
  let rpc = null;
  /** @type {import('node:child_process').ChildProcessWithoutNullStreams | null} */
  let child = null;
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
      'set_model before rate-quarantine prompt',
    );
    requireSuccess(
      await rpc.send({ type: 'prompt', message: 'call the approved rate-quarantine probe tool' }),
      'rate-quarantine prompt',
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

  try {
    records = readTraceRecords(traceFile);
  } catch (error) {
    const traceError = error instanceof Error ? error.message : String(error);
    errorMessage = errorMessage === null ? `final trace is invalid: ${traceError}` : errorMessage;
  }
  try {
    if (!existsSync(evidenceFile)) {
      throw new TypeError('host evidence file was not created');
    }
    hostEvidence = parseHostEvidence(readFileSync(evidenceFile, 'utf8'));
  } catch (error) {
    hostEvidenceError =
      error instanceof TypeError ? error.message : 'host evidence file could not be read';
  }

  const evaluation = evaluateRateQuarantineEvidence({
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
    component: 'host-adapter-rate-quarantine',
    caseId: `${HOST_ADAPTER_RATE_QUARANTINE_CASE_ID}-${randomUUID().slice(0, 8)}`,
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
    notRunCases: ['MI-NET-001', 'MI-NET-002', 'MI-ENV-002'],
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
