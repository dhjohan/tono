/**
 * Phase F real protected-reload smoke evidence.
 *
 * Loads the Membrane adapter and public faux provider into one protected pi launch. The
 * `reload` mode runs one model-issued tool call, triggers a real `ctx.reload()` through
 * the public extension command surface, then runs a second model-issued tool call. The
 * `lifecycle` mode performs two consecutive reloads and a fresh tool turn after each. Both
 * modes require reload ordering, a fresh post-reload transcript turn, epoched host
 * evidence, observed backend exit, zero retained supervisor resources, and no stale guest
 * tool name visible to a later adapter epoch.
 *
 * This is fixture-scoped lifecycle evidence for guest/tool state, not `MI-CRASH-001`.
 */

import { randomUUID } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { once } from 'node:events';
import { tmpdir } from 'node:os';
import { join, relative, resolve } from 'node:path';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';

import { buildMinimalEnvironment } from '../../src/bootstrap/environment.mjs';
import { createProtectedPlan, startProtectedPi } from '../../src/bootstrap/membrane-pi.mjs';
import { createRunId, validateTraceEvent } from '../../src/bootstrap/trace.mjs';
import {
  MODEL_ID,
  PROVIDER_ID,
  RELOAD_COMMAND_NAME,
} from '../../fixtures/host-adapter/faux-ids.mjs';
import { policyPackBackendOptions, selectHostEvidenceBackend } from './host-adapter-backend.mjs';
import {
  evaluateLifecycleEvidence,
  evaluateReloadEvidence,
  findLastToolResultText,
  isReloadLifecycleReady,
  parseHostEvidence,
} from './host-adapter-reload-evidence.mjs';

const repoRoot = resolve(fileURLToPath(new URL('../..', import.meta.url)));
const rawReportDir = join(repoRoot, 'reports', 'bootstrap', 'raw');
const packRoot = join(repoRoot, 'fixtures', 'host-adapter', 'policy-pack');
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
const RELOAD_CASE_ID = 'PI-HOST-ADAPTER-RELOAD-ORDER';
const LIFECYCLE_CASE_ID = 'PI-HOST-ADAPTER-LIFECYCLE-RELOAD';
const RELOAD_WAIT_MS = 60_000;

/**
 * @typedef {import('node:child_process').ChildProcessWithoutNullStreams} RpcChild
 * @typedef {import('../../src/bootstrap/trace.mjs').TraceRecord} TraceRecord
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
 * @param {RpcChild} child
 * @returns {RpcClient}
 */
export function createRpcClient(child) {
  let nextId = 0;
  /** @type {Map<string, { resolve: (value: Record<string, unknown>) => void; reject: (reason: Error) => void; timer: NodeJS.Timeout }>} */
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
      return new Promise((resolveSend, rejectSend) => {
        const timer = setTimeout(() => {
          pending.delete(id);
          rejectSend(
            new Error(
              `timeout waiting for ${String(command.type)}; stderr=${stderrChunks.join('').slice(-4096)}`,
            ),
          );
        }, 60_000);
        pending.set(id, { resolve: resolveSend, reject: rejectSend, timer });
        child.stdin.write(`${JSON.stringify({ ...command, id })}\n`);
      });
    },
    close() {
      lines.close();
    },
  };
}

/**
 * Stop pi through its normal stdin-EOF shutdown path and report both the forced
 * termination decision and the child's actual termination status.
 *
 * @param {RpcChild} child
 * @returns {Promise<{ forcedTermination: boolean, exitCode: number | null, signalCode: string | null }>}
 */
export async function stopChild(child) {
  if (child.exitCode !== null || child.signalCode !== null) {
    return {
      forcedTermination: false,
      exitCode: child.exitCode,
      signalCode: child.signalCode,
    };
  }
  child.stdin.end();
  await Promise.race([once(child, 'close'), delay(10_000)]);
  if (child.exitCode === null && child.signalCode === null) {
    child.kill('SIGKILL');
    await Promise.race([once(child, 'close'), delay(10_000)]);
    return {
      forcedTermination: true,
      exitCode: child.exitCode,
      signalCode: child.signalCode,
    };
  }
  return {
    forcedTermination: false,
    exitCode: child.exitCode,
    signalCode: child.signalCode,
  };
}

/**
 * @param {Record<string, unknown>} response
 * @param {string} command
 */
export function requireSuccess(response, command) {
  if (response.success !== true) {
    throw new Error(`${command} failed: ${String(response.error)}`);
  }
  return response;
}

/**
 * @param {Record<string, unknown>} data
 * @param {string} label
 */
export function readMessageCount(data, label) {
  const count = data.messageCount;
  if (typeof count !== 'number' || !Number.isInteger(count) || count < 0) {
    throw new Error(`${label} did not report a valid messageCount`);
  }
  return count;
}

/**
 * @param {RpcClient} rpc
 */
export async function waitForIdle(rpc) {
  for (let attempt = 0; attempt < 200; attempt += 1) {
    const state = requireSuccess(await rpc.send({ type: 'get_state' }), 'get_state');
    const data = /** @type {Record<string, unknown>} */ (state.data);
    if (data.isStreaming === false) {
      return data;
    }
    await delay(100);
  }
  throw new Error('pi did not become idle after the pre-reload prompt');
}

/**
 * @param {string} traceFile
 * @returns {TraceRecord[]}
 */
export function readTraceRecords(traceFile) {
  if (!existsSync(traceFile)) {
    return [];
  }
  const raw = readFileSync(traceFile, 'utf8');
  if (raw.trim().length === 0) {
    return [];
  }
  return raw
    .trim()
    .split('\n')
    .map((line) => validateTraceEvent(JSON.parse(line)));
}

/**
 * @param {string} traceFile
 * @param {RpcChild} child
 * @param {number} [completedReloads]
 */
export async function waitForReloadReadiness(traceFile, child, completedReloads = 1) {
  const deadline = Date.now() + RELOAD_WAIT_MS;
  for (;;) {
    if (child.exitCode !== null || child.signalCode !== null) {
      throw new Error(
        `pi exited before reload readiness (code=${String(child.exitCode)}, signal=${String(child.signalCode)})`,
      );
    }
    /** @type {TraceRecord[]} */
    let records = [];
    try {
      records = readTraceRecords(traceFile);
    } catch {
      // A concurrent trace append can be observed mid-line. Only the final post-exit
      // parse is authoritative; an active poll treats that transient state as not ready.
    }
    if (isReloadLifecycleReady(records, completedReloads)) {
      return;
    }
    if (Date.now() >= deadline) {
      throw new Error('timed out waiting for adapter_dispose followed by reloaded membrane_ready');
    }
    await delay(50);
  }
}

/**
 * @param {RpcClient} rpc
 * @param {RpcChild} child
 * @param {number} baselineCount
 */
export async function waitForPostReloadTurn(rpc, child, baselineCount) {
  const deadline = Date.now() + RELOAD_WAIT_MS;
  for (;;) {
    if (child.exitCode !== null || child.signalCode !== null) {
      throw new Error('pi exited before completing the post-reload prompt');
    }
    const state = requireSuccess(await rpc.send({ type: 'get_state' }), 'get_state after reload');
    const data = /** @type {Record<string, unknown>} */ (state.data);
    const count = readMessageCount(data, 'post-reload get_state');
    if (data.isStreaming === false && count > baselineCount) {
      return data;
    }
    if (Date.now() >= deadline) {
      throw new Error('post-reload prompt did not produce a new completed transcript turn');
    }
    await delay(100);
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
    readyEpochs: evidence
      .filter((record) => record.event === 'host_ready')
      .map((record) => record.instanceEpoch),
    disposeEpochs: evidence
      .filter((record) => record.event === 'host_dispose')
      .map((record) => record.instanceEpoch),
  };
}

async function main() {
  const mode = process.argv[2];
  if (mode !== 'reload' && mode !== 'lifecycle') {
    process.stderr.write(
      'Usage: node scripts/bootstrap/host-adapter-reload-run.mjs reload|lifecycle\n',
    );
    return 2;
  }
  const isLifecycle = mode === 'lifecycle';
  const reloadCount = isLifecycle ? 2 : 1;
  const caseIdBase = isLifecycle ? LIFECYCLE_CASE_ID : RELOAD_CASE_ID;
  const [major, minor] = process.versions.node.split('.').map(Number);
  if (major < 22 || (major === 22 && minor < 19)) {
    process.stderr.write(
      `Host-adapter evidence requires Node >=22.19.0; current ${process.versions.node}\n`,
    );
    return 2;
  }

  const policyDigest = readFileSync(join(packRoot, 'policy.sha256'), 'utf8').trim();
  const adapterDigest = readFileSync(adapterDigestPath, 'utf8').trim();
  const adapterBundleDigest = readFileSync(adapterBundleDigestPath, 'utf8').trim();
  const backend = selectHostEvidenceBackend();
  const runId = createRunId();
  const safe = `${caseIdBase.toLowerCase()}-${runId.replaceAll(':', '-')}`;
  const runRoot = mkdtempSync(join(tmpdir(), 'tono-host-reload-'));
  const traceFile = join(rawReportDir, `${safe}.jsonl`);
  const evidenceFile = join(rawReportDir, `${safe}.evidence.jsonl`);
  mkdirSync(rawReportDir, { recursive: true });

  /** @type {string | null} */
  let errorMessage = null;
  /** @type {string | null} */
  let preReloadToolText = null;
  /** @type {string | null} */
  let postReloadToolText = null;
  let postReloadAssistantText = '';
  let reloadCommandObserved = false;
  let modelReselected = false;
  /** @type {number | null} */
  let messageCountBeforeReload = null;
  /** @type {number | null} */
  let messageCountAfterReload = null;
  /** @type {number | null} */
  let messageCountAfterPostPrompt = null;
  /** @type {string | null} */
  let postPromptDisposition = null;
  /** @type {string | null} */
  let hostVersion = null;
  /** @type {number | null} */
  let hostExitCode = null;
  /** @type {string | null} */
  let hostSignalCode = null;
  /** @type {Array<string | null>} */
  const turnToolTexts = [];
  /** @type {string[]} */
  const postReloadAssistantTexts = [];
  /** @type {number[]} */
  const messageCountsAfterReload = [];
  /** @type {number[]} */
  const messageCountsAfterTurn = [];
  let reloadCommandsObserved = 0;
  let modelReselections = 0;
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
      'set_model before reload',
    );
    requireSuccess(
      await rpc.send({ type: 'prompt', message: 'call the approved echo tool' }),
      'pre-reload prompt',
    );
    const preState = await waitForIdle(rpc);
    messageCountBeforeReload = readMessageCount(preState, 'pre-reload get_state');
    const preMessages = requireSuccess(await rpc.send({ type: 'get_messages' }), 'get_messages');
    preReloadToolText = findLastToolResultText(preMessages.data);
    turnToolTexts.push(preReloadToolText);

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
    reloadCommandsObserved += 1;
    requireSuccess(
      await rpc.send({ type: 'prompt', message: `/${RELOAD_COMMAND_NAME}` }),
      'reload prompt',
    );
    await waitForReloadReadiness(traceFile, child);

    const reloadedState = requireSuccess(
      await rpc.send({ type: 'get_state' }),
      'get_state after reload readiness',
    );
    const reloadedData = /** @type {Record<string, unknown>} */ (reloadedState.data);
    messageCountAfterReload = readMessageCount(reloadedData, 'get_state after reload readiness');
    messageCountsAfterReload.push(messageCountAfterReload);
    requireSuccess(
      await rpc.send({ type: 'set_model', provider: PROVIDER_ID, modelId: MODEL_ID }),
      'set_model after reload',
    );
    modelReselected = true;
    modelReselections += 1;

    const postPrompt = requireSuccess(
      await rpc.send({ type: 'prompt', message: 'call the approved echo tool again' }),
      'post-reload prompt',
    );
    const postPromptData = /** @type {Record<string, unknown>} */ (postPrompt.data);
    postPromptDisposition =
      typeof postPromptData.disposition === 'string' ? postPromptData.disposition : null;
    const postState = await waitForPostReloadTurn(rpc, child, messageCountAfterReload);
    messageCountAfterPostPrompt = readMessageCount(postState, 'post-reload final get_state');
    const postMessages = requireSuccess(
      await rpc.send({ type: 'get_messages' }),
      'get_messages after reload',
    );
    postReloadToolText = findLastToolResultText(postMessages.data);
    const last = requireSuccess(
      await rpc.send({ type: 'get_last_assistant_text' }),
      'get_last_assistant_text',
    );
    const lastData = /** @type {Record<string, unknown>} */ (last.data);
    postReloadAssistantText = typeof lastData.text === 'string' ? lastData.text : '';
    turnToolTexts.push(postReloadToolText);
    postReloadAssistantTexts.push(postReloadAssistantText);
    messageCountsAfterTurn.push(messageCountAfterPostPrompt);

    if (isLifecycle) {
      const secondCommands = requireSuccess(
        await rpc.send({ type: 'get_commands' }),
        'get_commands before second reload',
      );
      const secondCommandData = /** @type {Record<string, unknown>} */ (secondCommands.data);
      const secondCommandList = Array.isArray(secondCommandData.commands)
        ? secondCommandData.commands
        : [];
      const secondReloadCommandObserved = secondCommandList.some(
        (command) =>
          typeof command === 'object' &&
          command !== null &&
          /** @type {{ name?: unknown }} */ (command).name === RELOAD_COMMAND_NAME,
      );
      reloadCommandObserved = reloadCommandObserved && secondReloadCommandObserved;
      if (!secondReloadCommandObserved) {
        throw new Error(`pi did not expose the ${RELOAD_COMMAND_NAME} extension command`);
      }
      reloadCommandsObserved += 1;
      requireSuccess(
        await rpc.send({ type: 'prompt', message: `/${RELOAD_COMMAND_NAME}` }),
        'second reload prompt',
      );
      await waitForReloadReadiness(traceFile, child, 2);

      const secondReloadState = requireSuccess(
        await rpc.send({ type: 'get_state' }),
        'get_state after second reload readiness',
      );
      const secondReloadData = /** @type {Record<string, unknown>} */ (secondReloadState.data);
      messageCountAfterReload = readMessageCount(
        secondReloadData,
        'get_state after second reload readiness',
      );
      messageCountsAfterReload.push(messageCountAfterReload);
      requireSuccess(
        await rpc.send({ type: 'set_model', provider: PROVIDER_ID, modelId: MODEL_ID }),
        'set_model after second reload',
      );
      modelReselections += 1;

      const secondPostPrompt = requireSuccess(
        await rpc.send({ type: 'prompt', message: 'call the approved echo tool again again' }),
        'second post-reload prompt',
      );
      const secondPostPromptData = /** @type {Record<string, unknown>} */ (secondPostPrompt.data);
      postPromptDisposition =
        typeof secondPostPromptData.disposition === 'string'
          ? secondPostPromptData.disposition
          : null;
      const secondPostState = await waitForPostReloadTurn(rpc, child, messageCountAfterReload);
      messageCountAfterPostPrompt = readMessageCount(
        secondPostState,
        'second post-reload final get_state',
      );
      messageCountsAfterTurn.push(messageCountAfterPostPrompt);
      const secondPostMessages = requireSuccess(
        await rpc.send({ type: 'get_messages' }),
        'get_messages after second reload',
      );
      postReloadToolText = findLastToolResultText(secondPostMessages.data);
      turnToolTexts.push(postReloadToolText);
      const secondLast = requireSuccess(
        await rpc.send({ type: 'get_last_assistant_text' }),
        'get_last_assistant_text after second reload',
      );
      const secondLastData = /** @type {Record<string, unknown>} */ (secondLast.data);
      postReloadAssistantText = typeof secondLastData.text === 'string' ? secondLastData.text : '';
      postReloadAssistantTexts.push(postReloadAssistantText);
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

  /** @type {TraceRecord[]} */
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

  const evaluation = isLifecycle
    ? evaluateLifecycleEvidence({
        records,
        errorMessage,
        toolTexts: turnToolTexts,
        postReloadAssistantTexts,
        reloadCommandObserved: reloadCommandObserved && reloadCommandsObserved === reloadCount,
        modelReselected: modelReselections === reloadCount,
        hostEvidence,
        hostEvidenceError,
        expectedRunId: runId,
        messageCountsAfterReload,
        messageCountsAfterTurn,
        hostExitCode,
        hostSignalCode,
      })
    : evaluateReloadEvidence({
        records,
        errorMessage,
        preReloadToolText,
        postReloadToolText,
        postReloadAssistantText,
        reloadCommandObserved,
        modelReselected,
        hostEvidence,
        hostEvidenceError,
        expectedRunId: runId,
        messageCountAfterReload,
        messageCountAfterPostPrompt,
        hostExitCode,
        hostSignalCode,
      });
  const report = {
    schemaVersion: 1,
    component: 'host-adapter-reload',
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
    reloadCount,
    reloadCommandsObserved,
    modelReselections,
    counts: evaluation.counts,
    reloadCommandObserved,
    modelReselected,
    modelAfterReload: modelReselected ? { provider: PROVIDER_ID, modelId: MODEL_ID } : null,
    messageCountBeforeReload,
    messageCountAfterReload,
    messageCountAfterPostPrompt,
    postPromptDisposition,
    turnToolTexts,
    postReloadAssistantTexts,
    messageCountsAfterReload,
    messageCountsAfterTurn,
    preReloadToolText,
    postReloadToolText,
    postReloadAssistantText,
    hostEvidence: evidenceSummary(hostEvidence),
    failures: evaluation.failures,
    traceReference: relative(repoRoot, traceFile).replaceAll('\\', '/'),
    hostEvidenceReference: relative(repoRoot, evidenceFile).replaceAll('\\', '/'),
    notRunCases: [
      'PI-PROTECTED-001',
      'PI-LIFECYCLE-RELOAD',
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
