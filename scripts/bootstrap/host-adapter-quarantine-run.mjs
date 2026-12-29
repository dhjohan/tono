/**
 * Phase F real protected quarantine admission evidence
 * (`PI-HOST-ADAPTER-QUARANTINE`, ADR 0007 addendum).
 *
 * Runs four scenarios through the wrapper-owned protected plan with the real
 * pinned pi host:
 *
 * - `denied`: an exact quarantine content identity refuses before any run-root
 *   artifact exists or `host_spawn` is emitted (`E_GUEST_QUARANTINED` / `policy`).
 * - `reapproved`: the same content re-approved with a new `approvalId` and a new
 *   policy digest is still refused with the same frozen denial.
 * - `malformed`: a malformed quarantine store refuses with `E_SCHEMA_INVALID` at
 *   stage `lockfile` before any spawn.
 * - `released`: a released (empty) store launches the pinned pi host through the
 *   real adapter with a clean startup/readiness/disposal trace.
 *
 * This is fixture-scoped Tier 0/1 managed host-adapter admission evidence on the
 * retained targets only; it is not Tier 2 admission, general host-adapter
 * confinement, or supported-host evidence.
 */

import { randomUUID } from 'node:crypto';
import {
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { buildMinimalEnvironment } from '../../src/bootstrap/environment.mjs';
import { createProtectedPlan, startProtectedPi } from '../../src/bootstrap/membrane-pi.mjs';
import { readExpectedAdapterDigest } from '../../src/bootstrap/adapter-digest.mjs';
import { createRunId, readTraceRecords } from '../../src/bootstrap/trace.mjs';
import { computePolicyDigest, loadPolicyPack } from '../../src/membrane/host/policy-pack.mjs';
import {
  buildQuarantineEntry,
  serializeQuarantineStoreEntries,
  validateQuarantineEntry,
} from '../../src/membrane/quarantine/quarantine-store.mjs';
import { quarantineIdentityFromPack } from '../../src/membrane/tier2/quarantine-gate.mjs';
import { policyPackBackendOptions, selectHostEvidenceBackend } from './host-adapter-backend.mjs';
import { createRpcClient, requireSuccess, stopChild } from './host-adapter-reload-run.mjs';
import { evaluateQuarantineEvidence } from './host-adapter-quarantine-evidence.mjs';

const repoRoot = resolve(fileURLToPath(new URL('../..', import.meta.url)));
const rawReportDir = join(repoRoot, 'reports', 'bootstrap', 'raw');
const packRoot = join(repoRoot, 'fixtures', 'host-adapter', 'policy-pack');
const adapterPath = join(repoRoot, 'src', 'membrane', 'host', 'pi-extension.mjs');
const adapterDigestPath = join(repoRoot, 'fixtures', 'host-adapter', 'pi-extension.sha256');
const adapterBundleManifestPath = join(repoRoot, 'fixtures', 'host-adapter', 'adapter-bundle.json');
const adapterBundleDigestPath = join(repoRoot, 'fixtures', 'host-adapter', 'adapter-bundle.sha256');

export const HOST_ADAPTER_QUARANTINE_CASE_ID = 'PI-HOST-ADAPTER-QUARANTINE';

/**
 * @typedef {import('../../src/bootstrap/trace.mjs').TraceRecord} TraceRecord
 * @typedef {import('node:child_process').ChildProcessWithoutNullStreams} RpcChild
 * @typedef {import('./host-adapter-quarantine-evidence.mjs').RefusalObservation} RefusalObservation
 */

/**
 * @param {unknown} error
 * @returns {{ errorCode: string | null, errorStage: string | null, errorMessage: string | null }}
 */
function describeError(error) {
  if (error instanceof Error) {
    const record = /** @type {{ code?: unknown, stage?: unknown }} */ (error);
    return {
      errorCode: typeof record.code === 'string' ? record.code : null,
      errorStage: typeof record.stage === 'string' ? record.stage : null,
      errorMessage: error.message,
    };
  }
  return { errorCode: null, errorStage: null, errorMessage: null };
}

/**
 * @returns {RefusalObservation}
 */
function emptyRefusal() {
  return {
    errorCode: null,
    errorStage: null,
    errorMessage: null,
    traceExists: false,
    runRootExists: false,
  };
}

/**
 * Run one refusing launch attempt and record what it did to the filesystem.
 *
 * @param {() => unknown} attempt
 * @param {string} traceFile
 * @param {string} runRoot
 * @returns {RefusalObservation}
 */
function observeRefusal(attempt, traceFile, runRoot) {
  try {
    attempt();
  } catch (error) {
    return {
      ...describeError(error),
      traceExists: existsSync(traceFile),
      runRootExists: existsSync(runRoot),
    };
  }
  return {
    errorCode: null,
    errorStage: null,
    errorMessage: 'launch was not refused',
    traceExists: existsSync(traceFile),
    runRootExists: existsSync(runRoot),
  };
}

async function main() {
  const [major, minor] = process.versions.node.split('.').map(Number);
  if (major < 22 || (major === 22 && minor < 19)) {
    process.stderr.write(
      `Host-adapter quarantine evidence requires Node >=22.19.0; current ${process.versions.node}\n`,
    );
    return 2;
  }
  const policyDigest = readFileSync(join(packRoot, 'policy.sha256'), 'utf8').trim();
  const adapterDigest = readExpectedAdapterDigest(adapterDigestPath);
  const bundleDigest = readFileSync(adapterBundleDigestPath, 'utf8').trim();
  const backend = selectHostEvidenceBackend();
  const runId = createRunId();
  const safe = `${HOST_ADAPTER_QUARANTINE_CASE_ID.toLowerCase()}-${runId.replaceAll(':', '-')}`;
  const baseDir = mkdtempSync(join(tmpdir(), 'tono-host-quarantine-'));
  const releasedRunRoot = join(baseDir, 'released-run-root');
  const releasedTraceFile = join(rawReportDir, `${safe}.jsonl`);
  mkdirSync(rawReportDir, { recursive: true });

  /** @type {string | null} */
  let errorMessage = null;
  /** @type {RefusalObservation} */
  let denied = emptyRefusal();
  /** @type {RefusalObservation} */
  let reapproved = emptyRefusal();
  /** @type {RefusalObservation} */
  let malformed = emptyRefusal();
  /** @type {string | null} */
  let expectedPluginId = null;
  /** @type {string | null} */
  let originalApprovalId = null;
  /** @type {string | null} */
  let reapprovedApprovalId = null;
  /** @type {string | null} */
  let reapprovedPolicyDigest = null;
  /** @type {string | null} */
  let hostVersion = null;
  /** @type {number | null} */
  let hostExitCode = null;
  /** @type {string | null} */
  let hostSignalCode = null;
  let hostForcedTermination = false;
  /** @type {TraceRecord[]} */
  let releasedRecords = [];
  /** @type {string | null} */
  let releasedErrorMessage = null;
  /** @type {RpcChild | null} */
  let child = null;
  /** @type {{ send: (command: Record<string, unknown>) => Promise<Record<string, unknown>>, close: () => void } | null} */
  let rpc = null;

  try {
    const pack = loadPolicyPack({
      manifestPath: join(packRoot, 'membrane.manifest.json'),
      lockPath: join(packRoot, 'membrane.lock'),
      entryPath: join(packRoot, 'guest.mjs'),
      expectedPolicyDigest: policyDigest,
    });
    expectedPluginId = pack.pluginId;
    originalApprovalId =
      typeof pack.lockEntry.approvalId === 'string' ? pack.lockEntry.approvalId : null;
    const identity = quarantineIdentityFromPack(pack);
    const entry = buildQuarantineEntry(identity, 'operator quarantine', new Date().toISOString());
    const quarantinedStoreText = serializeQuarantineStoreEntries([validateQuarantineEntry(entry)]);
    const quarantinedStorePath = join(baseDir, 'quarantine.json');
    writeFileSync(quarantinedStorePath, quarantinedStoreText);

    const planBase = {
      adapterPath,
      expectedAdapterDigest: adapterDigest,
      mode: /** @type {'rpc'} */ ('rpc'),
      environment: buildMinimalEnvironment(process.env, { PI_OFFLINE: '1' }),
      adapterBundle: {
        manifestPath: adapterBundleManifestPath,
        bundleDigest,
      },
    };
    const packPaths = {
      manifestPath: join(packRoot, 'membrane.manifest.json'),
      lockPath: join(packRoot, 'membrane.lock'),
      entryPath: join(packRoot, 'guest.mjs'),
    };

    {
      const runRoot = join(baseDir, 'denied-run-root');
      const traceFile = join(baseDir, 'denied-trace.jsonl');
      denied = observeRefusal(
        () =>
          createProtectedPlan({
            ...planBase,
            runId: createRunId(),
            traceFile,
            runRoot,
            quarantinePath: quarantinedStorePath,
            policyPack: {
              ...packPaths,
              policyDigest,
              ...policyPackBackendOptions(backend),
            },
          }),
        traceFile,
        runRoot,
      );
    }

    {
      const reapprovedPackRoot = join(baseDir, 'reapproved-pack');
      cpSync(packRoot, reapprovedPackRoot, { recursive: true });
      const lockPath = join(reapprovedPackRoot, 'membrane.lock');
      const lock = /** @type {{ entries: Array<Record<string, unknown>> }} */ (
        JSON.parse(readFileSync(lockPath, 'utf8'))
      );
      reapprovedApprovalId = `${String(originalApprovalId)}-reapproved`;
      lock.entries[0].approvalId = reapprovedApprovalId;
      writeFileSync(lockPath, `${JSON.stringify(lock, null, 2)}\n`);
      const reapprovedDigest = computePolicyDigest({
        pluginId: pack.pluginId,
        version: pack.version,
        tier: pack.tier,
        entrySha256: pack.entrySha256,
        manifestSha256: pack.manifestSha256,
        capabilitiesSha256: pack.capabilitiesSha256,
        approvalId: reapprovedApprovalId,
      });
      reapprovedPolicyDigest = reapprovedDigest;
      writeFileSync(join(reapprovedPackRoot, 'policy.sha256'), `${reapprovedDigest}\n`, 'utf8');
      const runRoot = join(baseDir, 'reapproved-run-root');
      const traceFile = join(baseDir, 'reapproved-trace.jsonl');
      reapproved = observeRefusal(
        () =>
          createProtectedPlan({
            ...planBase,
            runId: createRunId(),
            traceFile,
            runRoot,
            quarantinePath: quarantinedStorePath,
            policyPack: {
              manifestPath: join(reapprovedPackRoot, 'membrane.manifest.json'),
              lockPath,
              entryPath: join(reapprovedPackRoot, 'guest.mjs'),
              policyDigest: reapprovedDigest,
              ...policyPackBackendOptions(backend),
            },
          }),
        traceFile,
        runRoot,
      );
    }

    {
      const malformedStorePath = join(baseDir, 'malformed.json');
      writeFileSync(malformedStorePath, '{not-json', 'utf8');
      const runRoot = join(baseDir, 'malformed-run-root');
      const traceFile = join(baseDir, 'malformed-trace.jsonl');
      malformed = observeRefusal(
        () =>
          createProtectedPlan({
            ...planBase,
            runId: createRunId(),
            traceFile,
            runRoot,
            quarantinePath: malformedStorePath,
            policyPack: {
              ...packPaths,
              policyDigest,
              ...policyPackBackendOptions(backend),
            },
          }),
        traceFile,
        runRoot,
      );
    }

    {
      const releasedStorePath = join(baseDir, 'released.json');
      writeFileSync(releasedStorePath, serializeQuarantineStoreEntries([]), 'utf8');
      const plan = createProtectedPlan({
        ...planBase,
        runId,
        traceFile: releasedTraceFile,
        runRoot: releasedRunRoot,
        quarantinePath: releasedStorePath,
        policyPack: {
          ...packPaths,
          policyDigest,
          ...policyPackBackendOptions(backend),
        },
      });
      hostVersion = plan.hostVersion;
      try {
        child = /** @type {RpcChild} */ (startProtectedPi(plan));
        rpc = createRpcClient(child);
        requireSuccess(await rpc.send({ type: 'get_state' }), 'released get_state');
      } catch (error) {
        releasedErrorMessage = error instanceof Error ? error.message : String(error);
      } finally {
        rpc?.close();
        if (child !== null) {
          const shutdown = await stopChild(child);
          hostExitCode = shutdown.exitCode;
          hostSignalCode = shutdown.signalCode;
          hostForcedTermination = shutdown.forcedTermination;
          if (shutdown.forcedTermination && releasedErrorMessage === null) {
            releasedErrorMessage =
              'pi required forced termination before final disposal evidence completed';
          }
        }
      }
      try {
        releasedRecords = readTraceRecords(releasedTraceFile);
      } catch (error) {
        const traceError = error instanceof Error ? error.message : String(error);
        releasedErrorMessage ??= `final trace is invalid: ${traceError}`;
      }
    }
  } catch (error) {
    errorMessage = error instanceof Error ? error.message : String(error);
  } finally {
    rpc?.close();
    if (child !== null && (child.exitCode === null || child.signalCode === null)) {
      try {
        const shutdown = await stopChild(child);
        hostExitCode ??= shutdown.exitCode;
        hostSignalCode ??= shutdown.signalCode;
        hostForcedTermination ||= shutdown.forcedTermination;
      } catch {
        // Best-effort cleanup; the evaluator already fails on a boot error.
      }
    }
    try {
      rmSync(baseDir, { recursive: true, force: true });
    } catch {
      // Best-effort local cleanup; not guest cleanup evidence.
    }
  }

  const evaluation = evaluateQuarantineEvidence({
    errorMessage,
    expectedRunId: runId,
    expectedAdapterDigest: adapterDigest,
    expectedPluginId,
    originalApprovalId,
    reapprovedApprovalId,
    originalPolicyDigest: policyDigest,
    reapprovedPolicyDigest,
    denied,
    reapproved,
    malformed,
    released: {
      records: releasedRecords,
      errorMessage: releasedErrorMessage,
      hostExitCode,
      hostSignalCode,
      hostForcedTermination,
    },
  });
  const notRunCases = [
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
  ];
  const report = {
    schemaVersion: 1,
    component: 'host-adapter-quarantine',
    caseId: `${HOST_ADAPTER_QUARANTINE_CASE_ID}-${randomUUID().slice(0, 8)}`,
    status: evaluation.status,
    host: 'pi',
    hostVersion,
    hostExitCode,
    hostSignalCode,
    hostForcedTermination,
    nodeVersion: process.versions.node,
    platform: process.platform,
    arch: process.arch,
    kernelBackend: backend.kind,
    policyDigest,
    reapprovedPolicyDigest,
    originalApprovalId,
    reapprovedApprovalId,
    adapterDigest,
    adapterBundleDigest: bundleDigest,
    scenarios: {
      denied,
      reapproved,
      malformed,
      released: {
        errorMessage: releasedErrorMessage,
        traceRecordCount: releasedRecords.length,
      },
    },
    counts: evaluation.counts,
    failures: evaluation.failures,
    traceReference: relative(repoRoot, releasedTraceFile).replaceAll('\\', '/'),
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
