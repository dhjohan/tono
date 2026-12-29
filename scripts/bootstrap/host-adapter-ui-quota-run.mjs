/**
 * Phase F real protected ui-quota evidence (`MI-UI-002`, ADR 0006 decision 4).
 *
 * Boots the ui-quota guest, which sends five ordered raw ui.commit_frame requests (a valid
 * commit, a stale-revision drop, an oversized drop, a second valid commit, and an
 * over-frequency drop) and echoes all five supervisor responses from a probe tool call. The
 * harness requires the exact committed/dropped pattern with the matching reason classes,
 * exactly two renders (one per committed frame), clean disposal, and a graceful pi exit.
 *
 * This fixture-scoped case proves only the exercised quota-drop/accounting boundary.
 * MI-RATE-001 (flood quarantine), network, MI-ENV-002, and general guest cleanup remain
 * not-run.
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
import { evaluateUiQuotaEvidence } from './host-adapter-ui-quota-evidence.mjs';

const repoRoot = resolve(fileURLToPath(new URL('../..', import.meta.url)));
const rawReportDir = join(repoRoot, 'reports', 'bootstrap', 'raw');
const packRoot = join(repoRoot, 'fixtures', 'host-adapter', 'policy-pack-ui-quota');
const adapterPath = join(repoRoot, 'fixtures', 'host-adapter', 'pi-ui-quota-test-extension.mjs');
const adapterDigestPath = join(
  repoRoot,
  'fixtures',
  'host-adapter',
  'pi-ui-quota-test-extension.sha256',
);
const adapterBundleManifestPath = join(
  repoRoot,
  'fixtures',
  'host-adapter',
  'pi-ui-quota-adapter-bundle.json',
);
const adapterBundleDigestPath = join(
  repoRoot,
  'fixtures',
  'host-adapter',
  'pi-ui-quota-adapter-bundle.sha256',
);

export const HOST_ADAPTER_UI_QUOTA_CASE_ID = 'PI-HOST-ADAPTER-UI-QUOTA';
const EXPECTED_PLUGIN_ID = 'host-adapter-ui-quota-fixture';

async function main() {
  const [major, minor] = process.versions.node.split('.').map(Number);
  if (major < 22 || (major === 22 && minor < 19)) {
    process.stderr.write(
      `Host-adapter ui-quota evidence requires Node >=22.19.0; current ${process.versions.node}\n`,
    );
    return 2;
  }
  const policyDigest = readFileSync(join(packRoot, 'policy.sha256'), 'utf8').trim();
  const adapterDigest = readExpectedAdapterDigest(adapterDigestPath);
  const adapterBundleDigest = readFileSync(adapterBundleDigestPath, 'utf8').trim();
  const backend = selectHostEvidenceBackend();
  const runId = createRunId();
  const safe = `${HOST_ADAPTER_UI_QUOTA_CASE_ID.toLowerCase()}-${runId.replaceAll(':', '-')}`;
  const runRoot = mkdtempSync(join(tmpdir(), 'tono-host-ui-quota-'));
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
      'set_model before ui-quota prompt',
    );
    requireSuccess(
      await rpc.send({ type: 'prompt', message: 'call the approved ui-quota probe tool' }),
      'ui-quota prompt',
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

  const evaluation = evaluateUiQuotaEvidence({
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
    component: 'host-adapter-ui-quota',
    caseId: `${HOST_ADAPTER_UI_QUOTA_CASE_ID}-${randomUUID().slice(0, 8)}`,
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
    notRunCases: ['MI-RATE-001', 'MI-NET-001', 'MI-NET-002', 'MI-ENV-002'],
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
