import { randomUUID } from 'node:crypto';
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { once } from 'node:events';
import { tmpdir } from 'node:os';
import { dirname, join, relative, resolve } from 'node:path';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';

import { buildMinimalEnvironment } from '../../src/bootstrap/environment.mjs';
import {
  createEvidenceReport,
  EVIDENCE_REPORT_SCHEMA_VERSION,
} from '../../src/bootstrap/evidence-report.mjs';
import { createProtectedPlan, startProtectedPi } from '../../src/bootstrap/membrane-pi.mjs';
import { createRunId, readTraceRecords } from '../../src/bootstrap/trace.mjs';

/** @typedef {import('../../src/bootstrap/trace.mjs').TraceRecord} TraceRecord */
/** @typedef {import('node:child_process').ChildProcessWithoutNullStreams} RpcChild */

const repoRoot = resolve(fileURLToPath(new URL('../..', import.meta.url)));
const rawReportDir = join(repoRoot, 'reports', 'bootstrap', 'raw');
const bootstrapDir = join(repoRoot, 'fixtures', 'bootstrap');
const lifecycleAdapterPath = join(bootstrapDir, 'lifecycle-adapter-pi.mjs');
const lifecycleAdapterDigestPath = join(bootstrapDir, 'lifecycle-adapter-pi.sha256');
export const LIFECYCLE_CANARY_IDENTITY = 'fixtures/bootstrap/canary-pi.mjs';
export const LIFECYCLE_ADAPTER_IDENTITY = 'membrane-pi-lifecycle-adapter';
export const LIFECYCLE_RELOAD_CASE_ID = 'PI-LIFECYCLE-RELOAD';

/**
 * @param {string} caseId
 * @param {string} runId
 * @returns {string}
 */
function safeId(caseId, runId) {
  return `${caseId.toLowerCase()}-${runId.replaceAll(':', '-')}`;
}

/**
 * @param {string} extensionsDir
 */
function seedCanaryDirectory(extensionsDir) {
  mkdirSync(extensionsDir, { recursive: true });
  copyFileSync(join(bootstrapDir, 'canary-pi.mjs'), join(extensionsDir, 'canary-pi.js'));
  copyFileSync(join(bootstrapDir, 'trace-event.mjs'), join(extensionsDir, 'trace-event.mjs'));
}

/**
 * @param {string} runRoot
 */
function seedCanaries(runRoot) {
  const projectRoot = join(runRoot, 'project');
  const agentDir = join(runRoot, 'agent');
  const packageRoot = join(runRoot, 'package');
  seedCanaryDirectory(join(projectRoot, '.pi', 'extensions'));
  seedCanaryDirectory(join(agentDir, 'extensions'));
  seedCanaryDirectory(packageRoot);
  mkdirSync(join(runRoot, 'src', 'bootstrap'), { recursive: true });
  copyFileSync(
    join(repoRoot, 'src', 'bootstrap', 'trace.mjs'),
    join(runRoot, 'src', 'bootstrap', 'trace.mjs'),
  );
  // The copied trace.mjs statically imports the strict-JSON leaf, which imports the
  // schema-error leaf; copy both so the canary's import closure is complete inside
  // the sandboxed run root.
  mkdirSync(join(runRoot, 'src', 'membrane', 'json'), { recursive: true });
  copyFileSync(
    join(repoRoot, 'src', 'membrane', 'json', 'strict-json.mjs'),
    join(runRoot, 'src', 'membrane', 'json', 'strict-json.mjs'),
  );
  copyFileSync(
    join(repoRoot, 'src', 'membrane', 'schema-error.mjs'),
    join(runRoot, 'src', 'membrane', 'schema-error.mjs'),
  );
  writeFileSync(
    join(packageRoot, 'package.json'),
    `${JSON.stringify(
      {
        name: 'tono-canary-lifecycle-package',
        private: true,
        version: '0.0.0',
        type: 'module',
        pi: { extensions: ['canary-pi.js'] },
      },
      null,
      2,
    )}\n`,
    'utf8',
  );
  writeFileSync(
    join(agentDir, 'settings.json'),
    `${JSON.stringify({ packages: [packageRoot] }, null, 2)}\n`,
    'utf8',
  );
}

/**
 * @typedef {Object} LifecycleEvidenceInput
 * @property {string} case
 * @property {TraceRecord[]} initialTraceRecords
 * @property {TraceRecord[]} finalTraceRecords
 * @property {string | null} errorMessage
 * @property {string} [expectedRunId]
 * @property {string} [expectedAdapterDigest]
 * @property {number | null} [hostExitCode]
 * @property {string | null} [hostSignalCode]
 * @property {boolean} [hostForcedTermination]
 */

/**
 * @typedef {Object} LifecycleEvidenceResult
 * @property {'pass' | 'fail'} status
 * @property {string} failureReason
 * @property {number} postReloadAdapterDisposeCount
 * @property {number} postReloadAdapterReadyCount
 * @property {number} canaryEventCount
 * @property {number} pluginMountCount
 */

/**
 * @param {TraceRecord} a
 * @param {TraceRecord} b
 * @returns {boolean}
 */
function sameTraceRecord(a, b) {
  return (
    a.runId === b.runId &&
    a.host === b.host &&
    a.launchMode === b.launchMode &&
    a.eventType === b.eventType &&
    a.identity === b.identity &&
    a.sourcePath === b.sourcePath &&
    a.pid === b.pid &&
    a.ppid === b.ppid &&
    a.perProcessSequence === b.perProcessSequence &&
    a.wallTimestamp === b.wallTimestamp &&
    a.monotonicTimestamp === b.monotonicTimestamp &&
    a.artifactDigest === b.artifactDigest
  );
}

/**
 * True when some `adapter_dispose` for the lifecycle adapter is followed later by a
 * `membrane_ready` for the same adapter. This is the reload signal produced by the
 * real host: reload disposes and re-initializes the already-loaded adapter module.
 *
 * @param {TraceRecord[]} records
 * @returns {boolean}
 */
function hasDisposeThenReady(records) {
  return records.some(
    (disposeRecord, disposeIndex) =>
      disposeRecord.eventType === 'adapter_dispose' &&
      disposeRecord.identity === LIFECYCLE_ADAPTER_IDENTITY &&
      records
        .slice(disposeIndex + 1)
        .some(
          (readyRecord) =>
            readyRecord.eventType === 'membrane_ready' &&
            readyRecord.identity === LIFECYCLE_ADAPTER_IDENTITY,
        ),
  );
}

/**
 * Order records by wall clock, then monotonic clock, then per-process sequence.
 *
 * @param {TraceRecord} a
 * @param {TraceRecord} b
 * @returns {boolean} true when `a` is strictly ordered after `b`
 */
function isOrderedAfterRecord(a, b) {
  if (a.wallTimestamp !== b.wallTimestamp) {
    return a.wallTimestamp > b.wallTimestamp;
  }
  if (a.monotonicTimestamp !== b.monotonicTimestamp) {
    return a.monotonicTimestamp > b.monotonicTimestamp;
  }
  return a.perProcessSequence > b.perProcessSequence;
}

/**
 * Records appended after the initial snapshot. The trace file is append-only,
 * so the initial records are normally a prefix of the final records; fall back
 * to timestamp ordering when the prefix does not match exactly.
 *
 * @param {TraceRecord[]} initialTraceRecords
 * @param {TraceRecord[]} finalTraceRecords
 * @returns {TraceRecord[]}
 */
function postReloadTraceRecords(initialTraceRecords, finalTraceRecords) {
  const initialCount = initialTraceRecords.length;
  const isPrefix =
    finalTraceRecords.length >= initialCount &&
    initialTraceRecords.every((record, index) => sameTraceRecord(record, finalTraceRecords[index]));
  if (isPrefix) {
    return finalTraceRecords.slice(initialCount);
  }
  if (initialCount === 0) {
    return [...finalTraceRecords];
  }
  const lastInitial = initialTraceRecords[initialCount - 1];
  return finalTraceRecords.filter((record) => isOrderedAfterRecord(record, lastInitial));
}

/**
 * Fail-closed lifecycle evidence evaluator. Pure and side-effect free so tests
 * can exercise it with fake trace records without spawning a host.
 *
 * @param {LifecycleEvidenceInput} input
 * @returns {LifecycleEvidenceResult}
 */
export function evaluateLifecycleEvidence(input) {
  const { case: caseId, initialTraceRecords, finalTraceRecords, errorMessage } = input;

  const hostSpawnCount = finalTraceRecords.filter(
    (record) => record.eventType === 'host_spawn',
  ).length;
  const adapterImportCount = finalTraceRecords.filter(
    (record) =>
      record.eventType === 'adapter_import' && record.identity === LIFECYCLE_ADAPTER_IDENTITY,
  ).length;
  const membraneReadyCount = finalTraceRecords.filter(
    (record) =>
      record.eventType === 'membrane_ready' && record.identity === LIFECYCLE_ADAPTER_IDENTITY,
  ).length;
  const canaryEventCount = finalTraceRecords.filter(
    (record) =>
      (record.eventType === 'canary_import' || record.eventType === 'canary_factory') &&
      record.identity === LIFECYCLE_CANARY_IDENTITY,
  ).length;
  const pluginMountCount = finalTraceRecords.filter(
    (record) => record.eventType === 'plugin_mount',
  ).length;

  const postReload = postReloadTraceRecords(initialTraceRecords, finalTraceRecords);
  const postReloadAdapterDisposeCount = postReload.filter(
    (record) =>
      record.eventType === 'adapter_dispose' && record.identity === LIFECYCLE_ADAPTER_IDENTITY,
  ).length;
  const postReloadAdapterReadyCount = postReload.filter(
    (record) =>
      record.eventType === 'membrane_ready' && record.identity === LIFECYCLE_ADAPTER_IDENTITY,
  ).length;

  /** @type {string[]} */
  const failures = [];
  if (errorMessage !== null) {
    failures.push(`case reported error: ${errorMessage}`);
  }
  const runIds = new Set(finalTraceRecords.map((record) => record.runId));
  if (
    finalTraceRecords.length === 0 ||
    runIds.size !== 1 ||
    finalTraceRecords.some((record) => record.host !== 'pi' || record.launchMode !== 'managed') ||
    (input.expectedRunId !== undefined &&
      finalTraceRecords.some((record) => record.runId !== input.expectedRunId))
  ) {
    failures.push('trace records do not share the expected managed pi run provenance');
  }
  if (
    input.expectedAdapterDigest !== undefined &&
    finalTraceRecords.some(
      (record) =>
        record.identity === LIFECYCLE_ADAPTER_IDENTITY &&
        record.artifactDigest !== input.expectedAdapterDigest,
    )
  ) {
    failures.push('lifecycle adapter trace records do not carry the expected adapter digest');
  }
  if (
    'hostExitCode' in input &&
    (input.hostExitCode !== 0 ||
      input.hostSignalCode !== null ||
      input.hostForcedTermination === true)
  ) {
    failures.push('host did not exit gracefully with code 0 and no signal');
  }
  if (hostSpawnCount !== 1) {
    failures.push(`expected exactly 1 host_spawn, found ${hostSpawnCount}`);
  }
  if (adapterImportCount < 1) {
    failures.push(
      `expected at least 1 adapter_import for ${LIFECYCLE_ADAPTER_IDENTITY}, found ${adapterImportCount}`,
    );
  }
  if (membraneReadyCount < 1) {
    failures.push(
      `expected at least 1 membrane_ready for ${LIFECYCLE_ADAPTER_IDENTITY}, found ${membraneReadyCount}`,
    );
  }
  if (canaryEventCount !== 0) {
    failures.push(
      `expected 0 canary events for ${LIFECYCLE_CANARY_IDENTITY}, found ${canaryEventCount}`,
    );
  }
  if (pluginMountCount !== 0) {
    failures.push(`expected 0 plugin_mount events, found ${pluginMountCount}`);
  }
  if (caseId === LIFECYCLE_RELOAD_CASE_ID) {
    if (postReloadAdapterDisposeCount < 1) {
      failures.push(
        'reload case requires at least 1 post-reload adapter_dispose after the initial trace records',
      );
    }
    if (postReloadAdapterReadyCount < 1) {
      failures.push(
        'reload case requires at least 1 post-reload membrane_ready after the initial trace records',
      );
    }
    if (
      postReloadAdapterDisposeCount >= 1 &&
      postReloadAdapterReadyCount >= 1 &&
      !hasDisposeThenReady(postReload)
    ) {
      failures.push(
        'reload case requires a post-reload adapter_dispose to be followed by a post-reload membrane_ready',
      );
    }
  }

  return {
    status: failures.length === 0 ? 'pass' : 'fail',
    failureReason: failures.length === 0 ? 'none' : failures.join('; '),
    postReloadAdapterDisposeCount,
    postReloadAdapterReadyCount,
    canaryEventCount,
    pluginMountCount,
  };
}

/**
 * @param {RpcChild} child
 * @param {string} caseId
 */
function createRpcClient(child, caseId) {
  let nextId = 0;
  /** @type {Map<string, { resolve: (value: Record<string, unknown>) => void; reject: (reason: Error) => void; timer: NodeJS.Timeout }>} */
  const pending = new Map();
  /** @type {string[]} */
  const stderrChunks = [];

  const lineReader = createInterface({ input: child.stdout });
  lineReader.on('line', (line) => {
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
      if (!request) {
        return;
      }
      clearTimeout(request.timer);
      pending.delete(record.id);
      request.resolve(record);
    }
  });

  child.stderr.setEncoding('utf8');
  child.stderr.on('data', (chunk) => {
    stderrChunks.push(String(chunk));
  });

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
     * @returns {Promise<Record<string, unknown>>}
     */
    send(command) {
      nextId += 1;
      const id = String(nextId);
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          pending.delete(id);
          reject(
            new Error(
              `${caseId}: timeout waiting for ${String(command.type)}. stderr=${stderrChunks.join('')}`,
            ),
          );
        }, 10_000);
        pending.set(id, { resolve, reject, timer });
        child.stdin.write(`${JSON.stringify({ ...command, id })}\n`);
      });
    },
    close() {
      lineReader.close();
    },
  };
}

/**
 * @param {Record<string, unknown>} response
 * @param {string} command
 * @returns {Record<string, unknown>}
 */
function requireSuccess(response, command) {
  if (response.success !== true) {
    throw new Error(`${command} failed: ${String(response.error)}`);
  }
  return response;
}

/**
 * @typedef {Object} ChildShutdownResult
 * @property {number | null} exitCode
 * @property {string | null} signalCode
 * @property {boolean} forcedTermination
 */

/**
 * @param {RpcChild} child
 * @returns {Promise<ChildShutdownResult>}
 */
async function stopChild(child) {
  if (child.exitCode !== null || child.signalCode !== null) {
    return { exitCode: child.exitCode, signalCode: child.signalCode, forcedTermination: false };
  }

  child.stdin.end();
  const closedGracefully = await Promise.race([
    once(child, 'close').then(() => true),
    new Promise((resolve) => {
      setTimeout(() => resolve(false), 2_000);
    }),
  ]);
  let forcedTermination = false;
  if (!closedGracefully && child.exitCode === null && child.signalCode === null) {
    forcedTermination = true;
    child.kill('SIGKILL');
    await Promise.race([
      once(child, 'close').then(() => true),
      new Promise((resolve) => {
        setTimeout(() => resolve(false), 2_000);
      }),
    ]);
  }

  await new Promise((resolve) => {
    setTimeout(resolve, 250);
  });
  return {
    exitCode: child.exitCode,
    signalCode: child.signalCode,
    forcedTermination,
  };
}

/**
 * pi persists a session file only after a user/assistant message exists.
 * Seed a valid local session so resume/import/fork have a real saved artifact.
 *
 * @param {{ projectRoot: string, sessionDir: string }} plan
 * @returns {string}
 */
function createSeedSessionFile(plan) {
  const sessionId = randomUUID();
  const timestamp = new Date().toISOString();
  const messageId = randomUUID().slice(0, 8);
  const header = {
    type: 'session',
    version: 3,
    id: sessionId,
    timestamp,
    cwd: plan.projectRoot,
  };
  const message = {
    type: 'message',
    id: messageId,
    parentId: null,
    timestamp,
    message: {
      role: 'user',
      content: [{ type: 'text', text: 'membrane lifecycle seed' }],
      timestamp: Date.now(),
    },
  };
  const fileName = `${timestamp.replace(/[:.]/g, '-')}_${sessionId}.jsonl`;
  const filePath = join(plan.sessionDir, fileName);
  mkdirSync(plan.sessionDir, { recursive: true });
  writeFileSync(filePath, `${JSON.stringify(header)}\n${JSON.stringify(message)}\n`, 'utf8');
  return filePath;
}

/**
 * @param {{
 *   send: (command: Record<string, unknown>) => Promise<Record<string, unknown>>,
 * }} rpc
 * @param {string} sourceFile
 * @param {string} destination
 */
async function switchToCopiedSession(rpc, sourceFile, destination) {
  mkdirSync(dirname(destination), { recursive: true });
  copyFileSync(sourceFile, destination);
  requireSuccess(
    await rpc.send({ type: 'switch_session', sessionPath: destination }),
    'switch_session',
  );
  requireSuccess(await rpc.send({ type: 'get_state' }), 'get_state');
}

/**
 * @typedef {Object} LifecycleContext
 * @property {(command: Record<string, unknown>) => Promise<Record<string, unknown>>} send
 * @property {string} runRoot
 * @property {string} initialSessionFile
 */

/** @type {Array<{ id: string, execute: (context: LifecycleContext) => Promise<void> }>} */
export const CASES = [
  {
    id: 'PI-LIFECYCLE-NEW',
    execute: async ({ send }) => {
      requireSuccess(await send({ type: 'new_session' }), 'new_session');
      requireSuccess(await send({ type: 'get_state' }), 'get_state');
    },
  },
  {
    id: 'PI-LIFECYCLE-RESUME',
    execute: async ({ send, runRoot, initialSessionFile }) => {
      await switchToCopiedSession(
        { send },
        initialSessionFile,
        join(runRoot, 'resume', 'resumed.jsonl'),
      );
    },
  },
  {
    id: 'PI-LIFECYCLE-IMPORT',
    execute: async ({ send, runRoot, initialSessionFile }) => {
      await switchToCopiedSession(
        { send },
        initialSessionFile,
        join(runRoot, 'foreign', 'imported.jsonl'),
      );
    },
  },
  {
    id: 'PI-LIFECYCLE-FORK',
    execute: async ({ send, initialSessionFile }) => {
      requireSuccess(
        await send({ type: 'switch_session', sessionPath: initialSessionFile }),
        'switch_session',
      );
      requireSuccess(await send({ type: 'clone' }), 'clone');
      requireSuccess(await send({ type: 'get_state' }), 'get_state');
    },
  },
  {
    id: LIFECYCLE_RELOAD_CASE_ID,
    execute: async ({ send }) => {
      const commandsResponse = requireSuccess(await send({ type: 'get_commands' }), 'get_commands');
      const commandsData = commandsResponse.data;
      if (
        typeof commandsData !== 'object' ||
        commandsData === null ||
        !('commands' in commandsData) ||
        !Array.isArray(commandsData.commands) ||
        !commandsData.commands.some(
          (command) =>
            typeof command === 'object' &&
            command !== null &&
            command.name === 'membrane-test-reload',
        )
      ) {
        throw new Error('lifecycle reload command is not registered');
      }
      requireSuccess(await send({ type: 'prompt', message: '/membrane-test-reload' }), 'prompt');
      requireSuccess(await send({ type: 'get_state' }), 'get_state');
    },
  },
];

/**
 * @param {string} runRoot
 */
async function removeRunRoot(runRoot) {
  let lastError;
  for (let attempt = 0; attempt < 6; attempt += 1) {
    try {
      rmSync(runRoot, { recursive: true, force: true });
      return;
    } catch (error) {
      lastError = error;
      await new Promise((resolve) => {
        setTimeout(resolve, 500);
      });
    }
  }
  throw lastError;
}

/**
 * @param {{ id: string, execute: (context: LifecycleContext) => Promise<void> }} candidate
 */
async function runLifecycleCase(candidate) {
  const runId = createRunId();
  const safe = safeId(candidate.id, runId);
  const runRoot = mkdtempSync(join(tmpdir(), 'tono-lifecycle-'));
  const traceFile = join(rawReportDir, `${safe}.jsonl`);
  const reportFile = join(rawReportDir, `${safe}.report.json`);
  mkdirSync(rawReportDir, { recursive: true });

  try {
    seedCanaries(runRoot);
    const plan = createProtectedPlan({
      adapterPath: lifecycleAdapterPath,
      expectedAdapterDigestPath: lifecycleAdapterDigestPath,
      runId,
      traceFile,
      runRoot,
      mode: 'rpc',
      environment: buildMinimalEnvironment(process.env, { PI_OFFLINE: '1' }),
    });
    /** @type {RpcChild | null} */
    let child = null;
    /** @type {ReturnType<typeof createRpcClient> | null} */
    let rpc = null;
    /** @type {TraceRecord[]} */
    let initialTraceRecords = [];
    /** @type {ChildShutdownResult} */
    let shutdownResult = { exitCode: null, signalCode: null, forcedTermination: true };
    /** @type {string | null} */
    let errorMessage = null;

    try {
      child = /** @type {RpcChild} */ (startProtectedPi(plan));
      rpc = createRpcClient(child, candidate.id);
      const activeRpc = rpc;
      requireSuccess(await activeRpc.send({ type: 'get_state' }), 'get_state');
      initialTraceRecords = readTraceRecords(traceFile);
      const initialSessionFile = createSeedSessionFile(plan);
      await candidate.execute({
        send: (command) => activeRpc.send(command),
        runRoot,
        initialSessionFile,
      });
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
    }

    /** @type {TraceRecord[]} */
    let finalTraceRecords = [];
    try {
      finalTraceRecords = readTraceRecords(traceFile);
    } catch (error) {
      errorMessage ??= error instanceof Error ? error.message : String(error);
    }
    const evidence = evaluateLifecycleEvidence({
      case: candidate.id,
      initialTraceRecords,
      finalTraceRecords,
      errorMessage,
      expectedRunId: runId,
      expectedAdapterDigest: plan.adapterDigest,
      hostExitCode: shutdownResult.exitCode,
      hostSignalCode: shutdownResult.signalCode,
      hostForcedTermination: shutdownResult.forcedTermination,
    });

    const hostSpawnCount = finalTraceRecords.filter(
      (record) => record.eventType === 'host_spawn',
    ).length;
    const adapterImportCount = finalTraceRecords.filter(
      (record) =>
        record.eventType === 'adapter_import' && record.identity === LIFECYCLE_ADAPTER_IDENTITY,
    ).length;
    const membraneReadyCount = finalTraceRecords.filter(
      (record) =>
        record.eventType === 'membrane_ready' && record.identity === LIFECYCLE_ADAPTER_IDENTITY,
    ).length;

    const status = evidence.status;

    const traceReference = relative(repoRoot, traceFile).replaceAll('\\', '/');
    const report = createEvidenceReport({
      schemaVersion: EVIDENCE_REPORT_SCHEMA_VERSION,
      component: 'bootstrap-lifecycle',
      hostPackage: plan.hostPackage,
      hostVersion: plan.hostVersion,
      caseId: candidate.id,
      launchMode: 'managed',
      status,
      expectedResult:
        candidate.id === LIFECYCLE_RELOAD_CASE_ID
          ? 'post-reload adapter_dispose followed by membrane_ready with zero canary events'
          : 'startup lifecycle with one host_spawn, adapter readiness, and zero canary events',
      actualResult: `hostSpawnCount=${hostSpawnCount} adapterImportCount=${adapterImportCount} membraneReadyCount=${membraneReadyCount} postReloadAdapterDisposeCount=${evidence.postReloadAdapterDisposeCount} postReloadAdapterReadyCount=${evidence.postReloadAdapterReadyCount} canaryEventCount=${evidence.canaryEventCount} pluginMountCount=${evidence.pluginMountCount}`,
      traceReference,
      adapterDigest: plan.adapterDigest,
      capabilityDecisionIds: [],
      notRunReason: null,
      failureDiagnostic: null,
    });

    const summary = {
      failureReason: evidence.failureReason,
      errorMessage,
      hostExitCode: shutdownResult.exitCode,
      hostSignalCode: shutdownResult.signalCode,
      hostForcedTermination: shutdownResult.forcedTermination,
      hostSpawnCount,
      adapterImportCount,
      membraneReadyCount,
      postReloadAdapterDisposeCount: evidence.postReloadAdapterDisposeCount,
      postReloadAdapterReadyCount: evidence.postReloadAdapterReadyCount,
      canaryEventCount: evidence.canaryEventCount,
      pluginMountCount: evidence.pluginMountCount,
      eventTypes: finalTraceRecords.map((record) => record.eventType),
      reportReference: relative(repoRoot, reportFile).replaceAll('\\', '/'),
      ...report,
    };

    writeFileSync(reportFile, `${JSON.stringify(summary, null, 2)}\n`, 'utf8');
    return summary;
  } finally {
    try {
      await removeRunRoot(runRoot);
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      process.stderr.write(`lifecycle temp cleanup failed for ${runRoot}: ${message}\n`);
    }
  }
}

async function main() {
  const mode = process.argv[2];
  if (mode !== 'lifecycle') {
    process.stderr.write('Usage: node scripts/bootstrap/lifecycle-run.mjs lifecycle\n');
    return 2;
  }

  const [major, minor] = process.versions.node.split('.').map(Number);
  if (major < 22 || (major === 22 && minor < 19)) {
    process.stderr.write(
      `Lifecycle tests require Node >=22.19.0; current ${process.versions.node}\n`,
    );
    return 2;
  }

  const summaries = [];
  for (const candidate of CASES) {
    summaries.push(await runLifecycleCase(candidate));
  }

  process.stdout.write(`${JSON.stringify(summaries, null, 2)}\n`);
  return summaries.every((summary) => summary.status === 'pass') ? 0 : 1;
}

const isMainModule =
  typeof process.argv[1] === 'string' &&
  resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMainModule) {
  process.exitCode = await main();
}
