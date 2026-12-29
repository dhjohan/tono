/**
 * Phase F real host-adapter crash evidence (`PI-HOST-ADAPTER-CRASH`).
 *
 * Loads the Membrane adapter with the crash-on-invocation policy pack into one
 * protected pi launch. The guest registers `kernel_echo` successfully, then traps
 * during the first real model-issued invocation. The harness requires the terminal
 * denial on that turn, an immediate post-crash turn, a public reload, and a
 * post-reload turn that traps again; epoched host evidence with observed backend
 * exit, zero retained supervisor resources, and no stale guest tool name visible to
 * the reloaded epoch; and graceful pi exit.
 *
 * This is fixture-scoped crash evidence for supervisor/tool state, not general
 * guest cleanup evidence.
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
import {
  MODEL_ID,
  PROVIDER_ID,
  RELOAD_COMMAND_NAME,
} from '../../fixtures/host-adapter/faux-ids.mjs';
import { policyPackBackendOptions, selectHostEvidenceBackend } from './host-adapter-backend.mjs';
import { evaluateCrashEvidence } from './host-adapter-crash-evidence.mjs';
import {
  createRpcClient,
  readMessageCount,
  readTraceRecords,
  requireSuccess,
  stopChild,
  waitForIdle,
  waitForPostReloadTurn,
  waitForReloadReadiness,
} from './host-adapter-reload-run.mjs';
import { findLastToolResultText, parseHostEvidence } from './host-adapter-reload-evidence.mjs';

const repoRoot = resolve(fileURLToPath(new URL('../..', import.meta.url)));
const rawReportDir = join(repoRoot, 'reports', 'bootstrap', 'raw');
const packRoot = join(repoRoot, 'fixtures', 'host-adapter', 'policy-pack-crash');
const adapterPath = join(repoRoot, 'fixtures', 'host-adapter', 'pi-test-extension.mjs');
const adapterDigestPath = join(repoRoot, 'fixtures', 'host-adapter', 'pi-test-extension.sha256');
const adapterBundleManifestPath = join(
  repoRoot,
  'fixtures',
  'host-adapter',
  'pi-test-adapter-bundle.json',
);
const adapterBundleDigestPath = join(
  repoRoot,
  'fixtures',
  'host-adapter',
  'pi-test-adapter-bundle.sha256',
);
const CRASH_CASE_ID = 'PI-HOST-ADAPTER-CRASH';
const CRASH_PLUGIN_ID = 'host-adapter-crash-fixture';

/**
 * @typedef {import('node:child_process').ChildProcessWithoutNullStreams} RpcChild
 * @typedef {{ send: (command: Record<string, unknown>) => Promise<Record<string, unknown>>, close: () => void }} RpcClient
 */

/**
 * @param {RpcClient} rpc
 * @param {string} label
 */
async function readLastToolText(rpc, label) {
  const messages = requireSuccess(await rpc.send({ type: 'get_messages' }), label);
  return findLastToolResultText(messages.data);
}

/**
 * @param {RpcClient} rpc
 * @param {string} label
 */
async function readLastAssistantText(rpc, label) {
  const last = requireSuccess(await rpc.send({ type: 'get_last_assistant_text' }), label);
  const data = /** @type {Record<string, unknown>} */ (last.data);
  return typeof data.text === 'string' ? data.text : '';
}

/**
 * @param {ReadonlyArray<Readonly<Record<string, unknown>>> | null} evidence
 */
function evidenceSummary(evidence) {
  if (evidence === null) {
    return null;
  }
  return {
    readyEpochs: evidence
      .filter((record) => record.event === 'host_ready')
      .map((record) => record.instanceEpoch),
    disposeEpochs: evidence
      .filter((record) => record.event === 'host_dispose')
      .map((record) => record.instanceEpoch),
    trapClasses: evidence
      .filter((record) => record.event === 'host_dispose')
      .map((record) => record.trapClass),
  };
}

async function main() {
  if (process.argv.length > 2) {
    process.stderr.write('Usage: node scripts/bootstrap/host-adapter-crash-run.mjs\n');
    return 2;
  }
  const [major, minor] = process.versions.node.split('.').map(Number);
  if (major < 22 || (major === 22 && minor < 19)) {
    process.stderr.write(
      `Host-adapter crash evidence requires Node >=22.19.0; current ${process.versions.node}\n`,
    );
    return 2;
  }

  const policyDigest = readFileSync(join(packRoot, 'policy.sha256'), 'utf8').trim();
  const adapterDigest = readExpectedAdapterDigest(adapterDigestPath);
  const adapterBundleDigest = readFileSync(adapterBundleDigestPath, 'utf8').trim();
  const backend = selectHostEvidenceBackend();
  const runId = createRunId();
  const safe = `${CRASH_CASE_ID.toLowerCase()}-${runId.replaceAll(':', '-')}`;
  const runRoot = mkdtempSync(join(tmpdir(), 'tono-host-crash-'));
  const traceFile = join(rawReportDir, `${safe}.jsonl`);
  const evidenceFile = join(rawReportDir, `${safe}.evidence.jsonl`);
  mkdirSync(rawReportDir, { recursive: true });

  /** @type {string | null} */
  let errorMessage = null;
  /** @type {Array<string | null>} */
  const toolTexts = [];
  /** @type {string[]} */
  const assistantTexts = [];
  /** @type {Array<number | null>} */
  const messageCountBeforeTurns = [];
  /** @type {Array<number | null>} */
  const messageCountAfterTurns = [];
  let reloadCommandObserved = false;
  let modelReselected = false;
  /** @type {string | null} */
  let hostVersion = null;
  /** @type {number | null} */
  let hostExitCode = null;
  /** @type {string | null} */
  let hostSignalCode = null;
  /** @type {RpcChild | null} */
  let child = null;
  /** @type {RpcClient | null} */
  let rpc = null;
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
    hostVersion = plan.hostVersion;
    child = /** @type {RpcChild} */ (startProtectedPi(plan));
    rpc = createRpcClient(child);
    requireSuccess(
      await rpc.send({ type: 'set_model', provider: PROVIDER_ID, modelId: MODEL_ID }),
      'set_model before crash',
    );

    const initialState = requireSuccess(await rpc.send({ type: 'get_state' }), 'initial get_state');
    const initialData = /** @type {Record<string, unknown>} */ (initialState.data);
    const countBeforeFirst = readMessageCount(initialData, 'initial get_state');
    messageCountBeforeTurns.push(countBeforeFirst);

    requireSuccess(
      await rpc.send({ type: 'prompt', message: 'call the approved echo tool' }),
      'crashing prompt',
    );
    const firstState = await waitForIdle(rpc);
    const countAfterFirst = readMessageCount(firstState, 'get_state after crashing prompt');
    messageCountAfterTurns.push(countAfterFirst);
    toolTexts.push(await readLastToolText(rpc, 'get_messages after crashing prompt'));
    assistantTexts.push(
      await readLastAssistantText(rpc, 'get_last_assistant_text after crashing prompt'),
    );

    messageCountBeforeTurns.push(countAfterFirst);
    requireSuccess(
      await rpc.send({ type: 'prompt', message: 'call the approved echo tool again' }),
      'immediate post-crash prompt',
    );
    const secondState = await waitForPostReloadTurn(rpc, child, countAfterFirst);
    const countAfterSecond = readMessageCount(
      secondState,
      'get_state after immediate post-crash prompt',
    );
    messageCountAfterTurns.push(countAfterSecond);
    toolTexts.push(await readLastToolText(rpc, 'get_messages after immediate post-crash prompt'));
    assistantTexts.push(
      await readLastAssistantText(rpc, 'get_last_assistant_text after immediate post-crash prompt'),
    );

    const commands = requireSuccess(await rpc.send({ type: 'get_commands' }), 'get_commands');
    const commandData = /** @type {Record<string, unknown>} */ (commands.data);
    const commandList = Array.isArray(commandData.commands) ? commandData.commands : [];
    reloadCommandObserved = commandList.some(
      (command) =>
        typeof command === 'object' &&
        command !== null &&
        /** @type {{ name?: unknown }} */ (command).name === RELOAD_COMMAND_NAME,
    );
    if (!reloadCommandObserved) {
      throw new Error(`pi did not expose the ${RELOAD_COMMAND_NAME} extension command`);
    }
    requireSuccess(
      await rpc.send({ type: 'prompt', message: `/${RELOAD_COMMAND_NAME}` }),
      'reload prompt',
    );
    await waitForReloadReadiness(traceFile, child, 1);

    const reloadedState = requireSuccess(
      await rpc.send({ type: 'get_state' }),
      'get_state after reload readiness',
    );
    const reloadedData = /** @type {Record<string, unknown>} */ (reloadedState.data);
    const countAfterReload = readMessageCount(reloadedData, 'get_state after reload readiness');
    messageCountBeforeTurns.push(countAfterReload);
    requireSuccess(
      await rpc.send({ type: 'set_model', provider: PROVIDER_ID, modelId: MODEL_ID }),
      'set_model after reload',
    );
    modelReselected = true;

    requireSuccess(
      await rpc.send({ type: 'prompt', message: 'call the approved echo tool again again' }),
      'post-reload crashing prompt',
    );
    const postState = await waitForPostReloadTurn(rpc, child, countAfterReload);
    const countAfterPost = readMessageCount(postState, 'post-reload final get_state');
    messageCountAfterTurns.push(countAfterPost);
    toolTexts.push(await readLastToolText(rpc, 'get_messages after reload crash'));
    assistantTexts.push(
      await readLastAssistantText(rpc, 'get_last_assistant_text after reload crash'),
    );
  } catch (error) {
    errorMessage = error instanceof Error ? error.message : String(error);
  } finally {
    rpc?.close();
    if (child !== null) {
      const shutdown = await stopChild(child);
      hostExitCode = shutdown.exitCode;
      hostSignalCode = shutdown.signalCode;
      if (shutdown.forcedTermination && errorMessage === null) {
        errorMessage = 'pi required forced termination before final disposal evidence completed';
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

  const evaluation = evaluateCrashEvidence({
    records,
    errorMessage,
    toolTexts,
    assistantTexts,
    reloadCommandObserved,
    modelReselected,
    expectedPluginId: CRASH_PLUGIN_ID,
    hostEvidence,
    hostEvidenceError,
    expectedRunId: runId,
    messageCountBeforeTurns,
    messageCountAfterTurns,
    hostExitCode,
    hostSignalCode,
  });
  const notRunCases = [
    'PI-PROTECTED-001',
    'PI-LIFECYCLE-RELOAD',
    'MI-TOOL-001',
    'MI-HOOK-001',
    'MI-HOOK-002',
    'MI-UI-001',
    'MI-UI-002',
    'MI-NET-001',
    'MI-NET-002',
    'MI-ENV-001',
  ];
  if (evaluation.status !== 'pass') {
    notRunCases.splice(2, 0, 'MI-CRASH-001');
  }
  const report = {
    schemaVersion: 1,
    component: 'host-adapter-crash',
    caseId: `${CRASH_CASE_ID}-${randomUUID().slice(0, 8)}`,
    status: evaluation.status,
    host: 'pi',
    hostVersion,
    hostExitCode,
    hostSignalCode,
    nodeVersion: process.versions.node,
    platform: process.platform,
    arch: process.arch,
    kernelBackend: backend.kind,
    policyDigest,
    adapterDigest,
    adapterBundleDigest,
    counts: evaluation.counts,
    reloadCommandObserved,
    modelReselected,
    toolTexts,
    assistantTexts,
    messageCountBeforeTurns,
    messageCountAfterTurns,
    hostEvidence: evidenceSummary(hostEvidence),
    failures: evaluation.failures,
    traceReference: relative(repoRoot, traceFile).replaceAll('\\', '/'),
    hostEvidenceReference: relative(repoRoot, evidenceFile).replaceAll('\\', '/'),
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
