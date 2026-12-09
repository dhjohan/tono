import { randomUUID } from 'node:crypto';
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { once } from 'node:events';
import { tmpdir } from 'node:os';
import { dirname, join, relative, resolve } from 'node:path';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';

import { buildMinimalEnvironment } from '../../src/bootstrap/environment.mjs';
import { createProtectedPlan, startProtectedPi } from '../../src/bootstrap/membrane-pi.mjs';
import { createRunId, validateTraceEvent } from '../../src/bootstrap/trace.mjs';

/** @typedef {import('../../src/bootstrap/trace.mjs').TraceRecord} TraceRecord */
/** @typedef {import('node:child_process').ChildProcessWithoutNullStreams} RpcChild */

const repoRoot = resolve(fileURLToPath(new URL('../..', import.meta.url)));
const rawReportDir = join(repoRoot, 'reports', 'bootstrap', 'raw');
const bootstrapDir = join(repoRoot, 'fixtures', 'bootstrap');
const lifecycleAdapterPath = join(bootstrapDir, 'lifecycle-adapter-pi.mjs');
const lifecycleAdapterDigestPath = join(bootstrapDir, 'lifecycle-adapter-pi.sha256');
const canaryIdentity = 'fixtures/bootstrap/canary-pi.mjs';
const adapterIdentity = 'membrane-pi-lifecycle-adapter';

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
 * @param {string} traceFile
 * @returns {TraceRecord[]}
 */
function readTraceRecords(traceFile) {
  let raw;
  try {
    raw = readFileSync(traceFile, 'utf8');
  } catch {
    return [];
  }
  if (raw.trim().length === 0) {
    return [];
  }
  return raw
    .trim()
    .split('\n')
    .map((line) => validateTraceEvent(JSON.parse(line)));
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
 * @param {RpcChild} child
 */
async function stopChild(child) {
  if (child.exitCode !== null || child.signalCode !== null) {
    return;
  }

  child.stdin.end();
  await Promise.race([
    once(child, 'close'),
    new Promise((resolve) => {
      setTimeout(resolve, 2_000);
    }),
  ]);

  if (child.exitCode === null && child.signalCode === null) {
    child.kill('SIGKILL');
    await Promise.race([
      once(child, 'close'),
      new Promise((resolve) => {
        setTimeout(resolve, 2_000);
      }),
    ]);
  }

  await new Promise((resolve) => {
    setTimeout(resolve, 250);
  });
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
const CASES = [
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
    id: 'PI-LIFECYCLE-RELOAD',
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
    const child = /** @type {RpcChild} */ (startProtectedPi(plan));
    const rpc = createRpcClient(child, candidate.id);
    requireSuccess(await rpc.send({ type: 'get_state' }), 'get_state');
    const initialSessionFile = createSeedSessionFile(plan);
    let errorMessage = null;

    try {
      await candidate.execute({
        send: (command) => rpc.send(command),
        runRoot,
        initialSessionFile,
      });
    } catch (error) {
      errorMessage = error instanceof Error ? error.message : String(error);
    } finally {
      rpc.close();
      await stopChild(child);
    }

    const records = readTraceRecords(traceFile);
    const hostSpawnCount = records.filter((record) => record.eventType === 'host_spawn').length;
    const adapterImportCount = records.filter(
      (record) => record.eventType === 'adapter_import' && record.identity === adapterIdentity,
    ).length;
    const membraneReadyCount = records.filter(
      (record) => record.eventType === 'membrane_ready' && record.identity === adapterIdentity,
    ).length;
    const canaryEventCount = records.filter(
      (record) =>
        (record.eventType === 'canary_import' || record.eventType === 'canary_factory') &&
        record.identity === canaryIdentity,
    ).length;
    const pluginMountCount = records.filter((record) => record.eventType === 'plugin_mount').length;

    const status =
      errorMessage === null &&
      hostSpawnCount === 1 &&
      adapterImportCount >= 1 &&
      membraneReadyCount >= 1 &&
      canaryEventCount === 0 &&
      pluginMountCount === 0
        ? 'pass'
        : 'fail';

    const summary = {
      caseId: candidate.id,
      status,
      errorMessage,
      nodeVersion: process.versions.node,
      hostSpawnCount,
      adapterImportCount,
      membraneReadyCount,
      canaryEventCount,
      pluginMountCount,
      eventTypes: records.map((record) => record.eventType),
      traceReference: relative(repoRoot, traceFile).replaceAll('\\', '/'),
      reportReference: relative(repoRoot, reportFile).replaceAll('\\', '/'),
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

process.exitCode = await main();
