/**
 * Phase F real protected tool-denial evidence (`MI-TOOL-001` host-adapter scope).
 *
 * `denials` mode boots the tool-denial guest, which attempts reserved,
 * out-of-scope, mixed-batch, and override registrations before the approved
 * registration. The harness requires wrapper-owned denial evidence, only the
 * approved `kernel_echo` registered with pi, and a successful model-issued call.
 *
 * `collision` mode boots the collision guest beside a trusted sibling extension
 * that already owns `kernel_echo` through the public pi API. The harness
 * requires an `E_TOOL_OWNERSHIP` denial, zero adapter registrations, no
 * readiness, and clean disposal. The sibling fixture is not a second production
 * guest and proves no multi-plugin support.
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
import {
  adapterRecords,
  findLastToolResultText,
  lifecycleCounts,
  parseHostEvidence,
} from './host-adapter-reload-evidence.mjs';
import {
  createRpcClient,
  readMessageCount,
  readTraceRecords,
  requireSuccess,
  stopChild,
  waitForIdle,
} from './host-adapter-reload-run.mjs';
import {
  evaluateToolCollisionEvidence,
  evaluateToolDenialEvidence,
} from './host-adapter-tool-denial-evidence.mjs';

const repoRoot = resolve(fileURLToPath(new URL('../..', import.meta.url)));
const rawReportDir = join(repoRoot, 'reports', 'bootstrap', 'raw');

/**
 * @typedef {import('node:child_process').ChildProcessWithoutNullStreams} RpcChild
 * @typedef {{ send: (command: Record<string, unknown>) => Promise<Record<string, unknown>>, close: () => void }} RpcClient
 */

/**
 * @param {number} milliseconds
 */
async function delay(milliseconds) {
  await new Promise((resolveDelay) => {
    setTimeout(resolveDelay, milliseconds);
  });
}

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
 * Wait until the collision denial and disposal are durably recorded, or the host
 * exits on its own. The final evaluator, not this poll, decides pass or fail.
 *
 * @param {string} traceFile
 * @param {string} evidenceFile
 * @param {RpcChild} child
 */
async function waitForCollisionOutcome(traceFile, evidenceFile, child) {
  const deadline = Date.now() + 60_000;
  for (;;) {
    if (child.exitCode !== null || child.signalCode !== null) {
      return;
    }
    /** @type {import('../../src/bootstrap/trace.mjs').TraceRecord[]} */
    let records = [];
    try {
      records = readTraceRecords(traceFile);
    } catch {
      // A concurrent append can be observed mid-line; only the final parse counts.
    }
    const counts = lifecycleCounts(adapterRecords(records));
    /** @type {ReadonlyArray<Readonly<Record<string, unknown>>>} */
    let evidence = [];
    try {
      if (existsSync(evidenceFile)) {
        evidence = parseHostEvidence(readFileSync(evidenceFile, 'utf8'));
      }
    } catch {
      // Same transient-append rule as the trace poll above.
    }
    const denied = evidence.some((record) => record.event === 'host_tool_denied');
    const disposed = evidence.some((record) => record.event === 'host_dispose');
    if (denied && disposed && counts.imports >= 1 && counts.disposes >= 1 && counts.ready === 0) {
      return;
    }
    if (Date.now() >= deadline) {
      throw new Error('timed out waiting for collision denial and disposal evidence');
    }
    await delay(50);
  }
}

/**
 * @param {ReadonlyArray<Readonly<Record<string, unknown>>> | null} evidence
 */
function evidenceSummary(evidence) {
  if (evidence === null) {
    return null;
  }
  return {
    events: evidence.map((record) => `${String(record.event)}:${String(record.instanceEpoch)}`),
    denials: evidence
      .filter((record) => record.event === 'host_tool_denied')
      .flatMap((record) =>
        /** @type {Array<{ scope: string, code: string }>} */ (record.denials).map((entry) => ({
          scope: entry.scope,
          code: entry.code,
        })),
      ),
    registeredToolNames: evidence
      .filter((record) => record.event === 'host_ready')
      .flatMap((record) => /** @type {string[]} */ (record.registeredToolNames)),
  };
}

async function main() {
  const mode = process.argv[2];
  if (mode !== 'denials' && mode !== 'collision') {
    process.stderr.write(
      'Usage: node scripts/bootstrap/host-adapter-tool-denial-run.mjs denials|collision\n',
    );
    return 2;
  }
  const isCollision = mode === 'collision';
  const caseIdBase = isCollision
    ? 'PI-HOST-ADAPTER-TOOL-COLLISION'
    : 'PI-HOST-ADAPTER-TOOL-DENIALS';
  const packRoot = join(
    repoRoot,
    'fixtures',
    'host-adapter',
    isCollision ? 'policy-pack-tool-collision' : 'policy-pack-tool-denials',
  );
  const expectedPluginId = isCollision
    ? 'host-adapter-tool-collision-fixture'
    : 'host-adapter-tool-denial-fixture';
  const [major, minor] = process.versions.node.split('.').map(Number);
  if (major < 22 || (major === 22 && minor < 19)) {
    process.stderr.write(
      `Host-adapter tool-denial evidence requires Node >=22.19.0; current ${process.versions.node}\n`,
    );
    return 2;
  }

  const policyDigest = readFileSync(join(packRoot, 'policy.sha256'), 'utf8').trim();
  const adapterPath = join(
    repoRoot,
    'fixtures',
    'host-adapter',
    isCollision ? 'pi-collision-test-extension.mjs' : 'pi-test-extension.mjs',
  );
  const adapterDigestPath = join(
    repoRoot,
    'fixtures',
    'host-adapter',
    isCollision ? 'pi-collision-test-extension.sha256' : 'pi-test-extension.sha256',
  );
  const adapterBundleManifestPath = join(
    repoRoot,
    'fixtures',
    'host-adapter',
    isCollision ? 'pi-collision-adapter-bundle.json' : 'pi-test-adapter-bundle.json',
  );
  const adapterBundleDigestPath = join(
    repoRoot,
    'fixtures',
    'host-adapter',
    isCollision ? 'pi-collision-adapter-bundle.sha256' : 'pi-test-adapter-bundle.sha256',
  );
  const adapterDigest = readExpectedAdapterDigest(adapterDigestPath);
  const adapterBundleDigest = readFileSync(adapterBundleDigestPath, 'utf8').trim();
  const backend = selectHostEvidenceBackend();
  const runId = createRunId();
  const safe = `${caseIdBase.toLowerCase()}-${runId.replaceAll(':', '-')}`;
  const runRoot = mkdtempSync(join(tmpdir(), 'tono-host-tool-denial-'));
  const traceFile = join(rawReportDir, `${safe}.jsonl`);
  const evidenceFile = join(rawReportDir, `${safe}.evidence.jsonl`);
  mkdirSync(rawReportDir, { recursive: true });

  /** @type {string | null} */
  let errorMessage = null;
  /** @type {string | null} */
  let toolText = null;
  let assistantText = '';
  /** @type {number | null} */
  let messageCountBefore = null;
  /** @type {number | null} */
  let messageCountAfter = null;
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
    if (isCollision) {
      await waitForCollisionOutcome(traceFile, evidenceFile, child);
    } else {
      requireSuccess(
        await rpc.send({ type: 'set_model', provider: PROVIDER_ID, modelId: MODEL_ID }),
        'set_model before tool-denial prompt',
      );
      const initialState = requireSuccess(
        await rpc.send({ type: 'get_state' }),
        'initial get_state',
      );
      const initialData = /** @type {Record<string, unknown>} */ (initialState.data);
      messageCountBefore = readMessageCount(initialData, 'initial get_state');
      requireSuccess(
        await rpc.send({ type: 'prompt', message: 'call the approved echo tool' }),
        'tool-denial prompt',
      );
      const state = await waitForIdle(rpc);
      messageCountAfter = readMessageCount(state, 'get_state after tool-denial prompt');
      toolText = await readLastToolText(rpc, 'get_messages after tool-denial prompt');
      assistantText = await readLastAssistantText(
        rpc,
        'get_last_assistant_text after tool-denial prompt',
      );
    }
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

  const evaluation = isCollision
    ? evaluateToolCollisionEvidence({
        records,
        errorMessage,
        expectedRunId: runId,
        expectedPluginId,
        hostEvidence,
        hostEvidenceError,
        hostExitCode,
        hostSignalCode,
      })
    : evaluateToolDenialEvidence({
        records,
        errorMessage,
        toolText,
        assistantText,
        expectedRunId: runId,
        expectedPluginId,
        hostEvidence,
        hostEvidenceError,
        messageCountBefore,
        messageCountAfter,
        hostExitCode,
        hostSignalCode,
      });
  const notRunCases = [
    'PI-PROTECTED-001',
    'PI-LIFECYCLE-RELOAD',
    'MI-HOOK-001',
    'MI-HOOK-002',
    'MI-UI-001',
    'MI-UI-002',
    'MI-NET-001',
    'MI-NET-002',
    'MI-ENV-001',
  ];
  if (evaluation.status !== 'pass') {
    notRunCases.splice(2, 0, 'MI-TOOL-001');
  }
  const report = {
    schemaVersion: 1,
    component: 'host-adapter-tool-denial',
    caseId: `${caseIdBase}-${randomUUID().slice(0, 8)}`,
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
    mode,
    counts: evaluation.counts,
    toolText,
    assistantText,
    messageCountBefore,
    messageCountAfter,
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
