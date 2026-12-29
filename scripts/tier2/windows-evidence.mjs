/** Tier 2 Windows AppContainer evidence over the exact approved native closure. */

import childProcess, { spawnSync } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { release, tmpdir } from 'node:os';
import { join } from 'node:path';
import { createServer } from 'node:net';
import { fileURLToPath } from 'node:url';

import {
  applyQuarantineAction,
  preflightQuarantine,
} from '../../src/membrane/cli/quarantine-command.mjs';
import {
  readQuarantineStoreTextOrNull,
  writeQuarantineAtomically,
} from '../../src/membrane/quarantine/quarantine-io.mjs';
import { computePolicyDigest, createPolicyPack } from '../../src/membrane/host/policy-pack.mjs';
import { WINDOWS_APPCONTAINER_PROFILE } from '../../src/membrane/host/tier2-policy-pack.mjs';
import { SdkWireError } from '../../src/membrane/sdk/errors.mjs';
import { launchWindowsTier2 } from '../../src/membrane/tier2/windows-appcontainer.mjs';
import { verifyLauncherExecutable } from '../../src/membrane/tier2/launcher-pin.mjs';
import { SchemaError } from '../../src/membrane/schema-error.mjs';
import {
  TIER2_GUEST_MARKER,
  TIER2_HOST_CANARY,
  approveNativeFixture,
  materializeDirectFixture,
  nativePackInput,
  prepareNativeFixture,
  runDirectNativeFixture,
} from './native-fixture.mjs';
import { cpuBudgetFromManifest, evaluateCpuBudget, formatExitCode } from './windows-cpu-budget.mjs';
import { parseSleepProbeIdentities, verifyProcessesGone } from './windows-process-absence.mjs';

const REPORT_DIR = fileURLToPath(new URL('../../reports/tier2/raw/', import.meta.url));
const LAUNCHER =
  process.env.TIER2_WIN_BIN ??
  fileURLToPath(
    new URL(
      '../../runtime/tier2-appcontainer/target/debug/tono-tier2-appcontainer.exe',
      import.meta.url,
    ),
  );
const REQUIRED = process.env.TIER2_EVIDENCE_REQUIRED === '1';

/**
 * @typedef {Object} Tier2CaseResult
 * @property {string} caseId
 * @property {'pass' | 'fail'} status
 * @property {string} detail
 */

/**
 * @param {string} caseId
 * @param {boolean} ok
 * @param {string} detail
 * @returns {Tier2CaseResult}
 */
function result(caseId, ok, detail) {
  return { caseId, status: ok ? 'pass' : 'fail', detail };
}

/**
 * The retained Windows Tier 2 target is Windows Server 2025 x64. Anything
 * else (including Windows 11) must report `unsupported`, never a pass.
 * @param {{ windowsProduct: string, windowsBuild: string }} provenance
 */
function isRetainedWindowsTarget(provenance) {
  const build = Number.parseInt(provenance.windowsBuild, 10);
  return (
    typeof provenance.windowsProduct === 'string' &&
    provenance.windowsProduct.startsWith('Windows Server 2025') &&
    Number.isSafeInteger(build) &&
    build >= 26100
  );
}

function windowsTargetProvenance() {
  const build = spawnSync(
    'reg.exe',
    ['query', 'HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion', '/v', 'CurrentBuildNumber'],
    { encoding: 'utf8', timeout: 10000 },
  );
  const product = spawnSync(
    'reg.exe',
    ['query', 'HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion', '/v', 'ProductName'],
    { encoding: 'utf8', timeout: 10000 },
  );
  const groups = spawnSync('whoami.exe', ['/groups', '/fo', 'list'], {
    encoding: 'utf8',
    timeout: 10000,
  });
  const buildMatch = String(build.stdout).match(/CurrentBuildNumber\s+REG_SZ\s+(\d+)/);
  const productMatch = String(product.stdout).match(/ProductName\s+REG_SZ\s+(.+)/);
  const groupText = String(groups.stdout);
  return {
    osRelease: release(),
    windowsBuild: buildMatch?.[1] ?? 'unknown',
    windowsProduct: productMatch?.[1]?.trim() ?? 'unknown',
    tokenIntegrity:
      groups.status === 0
        ? groupText.includes('S-1-16-12288')
          ? 'high'
          : groupText.includes('S-1-16-8192')
            ? 'medium'
            : 'other'
        : 'unknown',
  };
}

/**
 * @returns {Promise<{ report: Record<string, unknown>, exitCode: number }>}
 */
async function main() {
  const baseReport = {
    schemaVersion: 2,
    component: 'tier2-windows-appcontainer',
    generatedAtUtc: new Date().toISOString(),
    platform: process.platform,
    architecture: process.arch,
    nodeVersion: process.versions.node,
    backendName: 'appcontainer+job-object',
    sandboxProfileId: WINDOWS_APPCONTAINER_PROFILE.profileId,
    sandboxProfileVersion: WINDOWS_APPCONTAINER_PROFILE.profileVersion,
    sandboxProfileDigest: WINDOWS_APPCONTAINER_PROFILE.profileDigest,
    sandboxProgramDigest: WINDOWS_APPCONTAINER_PROFILE.programDigest,
    sandboxProgramArtifacts: WINDOWS_APPCONTAINER_PROFILE.programArtifacts,
    ...(process.platform === 'win32' ? windowsTargetProvenance() : { osRelease: release() }),
  };
  if (process.platform !== 'win32' || process.arch !== 'x64' || !existsSync(LAUNCHER)) {
    return {
      report: {
        ...baseReport,
        status: 'unsupported',
        detail: 'requires win32 x64 and the pinned built AppContainer launcher',
        cases: [],
      },
      exitCode: REQUIRED ? 1 : 0,
    };
  }
  /** @type {{ digest: string | null, pinError: string | null }} */
  let launcherPin;
  try {
    launcherPin = { digest: verifyLauncherExecutable(LAUNCHER), pinError: null };
  } catch (error) {
    launcherPin = {
      digest: null,
      pinError: error instanceof Error ? error.message : String(error),
    };
  }
  if (launcherPin.pinError !== null) {
    return {
      report: {
        ...baseReport,
        status: 'fail',
        detail: `launcher pin verification failed: ${launcherPin.pinError}`,
        cases: [],
        launcherExecutableSha256: null,
      },
      exitCode: 1,
    };
  }
  const launcherExecutableSha256 = /** @type {string} */ (launcherPin.digest);
  if (
    !isRetainedWindowsTarget(
      /** @type {{ windowsProduct: string, windowsBuild: string }} */ (baseReport),
    )
  ) {
    return {
      report: {
        ...baseReport,
        status: 'unsupported',
        detail:
          `target provenance mismatch: expected Windows Server 2025 x64 (build >= 26100), ` +
          `observed ProductName="${/** @type {{ windowsProduct: string }} */ (baseReport).windowsProduct}" ` +
          `build=${/** @type {{ windowsBuild: string }} */ (baseReport).windowsBuild}. ` +
          'Windows 11 x64 remains not-run.',
        cases: [],
        launcherExecutableSha256,
      },
      exitCode: REQUIRED ? 1 : 0,
    };
  }

  const scratch = mkdtempSync(join(tmpdir(), 'tono-tier2-win-'));
  try {
    const fixture = prepareNativeFixture(scratch, 'tier2-windows-harness');
    materializeDirectFixture(fixture, scratch);
    const canaryPath = join(scratch, 'host-canary.txt');
    writeFileSync(canaryPath, `${TIER2_HOST_CANARY}\n`);
    process.env.TIER2_HOST_SENTINEL = TIER2_HOST_CANARY;
    const approved = approveNativeFixture(fixture, 'win32', 'tier2-windows-harness-2');
    const packInput = (
      /** @type {{ lockfileText?: string, artifacts?: typeof fixture.artifacts }} */ overrides = {},
    ) => nativePackInput(fixture, approved, WINDOWS_APPCONTAINER_PROFILE, overrides);
    // The mandatory quarantine admission gate is exercised on every launch:
    // normal runs consult an absent store inside this existing directory (the
    // empty set), and the dedicated quarantine cases below write real stores
    // beside it.
    const quarantineDir = join(scratch, 'quarantine');
    mkdirSync(quarantineDir, { recursive: true });
    const quarantinePath = join(quarantineDir, 'membrane.quarantine.json');
    const run = (
      /** @type {Record<string, string>} */ environment,
      /** @type {string | undefined} */ inheritableCanaryPath = undefined,
      /** @type {string} */ storePath = quarantinePath,
    ) =>
      launchWindowsTier2(packInput(), {
        launcherPath: LAUNCHER,
        environment,
        inheritableCanaryPath,
        quarantinePath: storePath,
      }).catch((error) => ({
        status: 'error',
        exitCode: -1,
        signal: null,
        stdout: '',
        stderr: String(error),
        durationMs: 0,
        observedExit: false,
        launcherExecutableSha256: 'unavailable',
        control: null,
        controlError: error instanceof Error ? error.message : String(error),
      }));
    /** @type {Tier2CaseResult[]} */
    const cases = [];

    /**
     * A consent failure must refuse with the frozen integrity code before the
     * quarantine gate is consulted, with the mandatory store path supplied and
     * zero host spawns.
     *
     * @param {string} caseId
     * @param {Parameters<typeof launchWindowsTier2>[0]} input
     */
    async function consentCase(caseId, input) {
      let spawnCalls = 0;
      const originalSpawn = childProcess.spawn;
      const originalSpawnSync = childProcess.spawnSync;
      childProcess.spawn = () => {
        spawnCalls += 1;
        throw new Error('host_spawn observed');
      };
      childProcess.spawnSync = () => {
        spawnCalls += 1;
        throw new Error('pre-consent backend spawn observed');
      };
      let refused = false;
      let errorCode = 'none';
      let errorStage = 'none';
      try {
        await launchWindowsTier2(input, { launcherPath: LAUNCHER, quarantinePath });
      } catch (error) {
        refused = error instanceof SchemaError;
        errorCode = error instanceof SchemaError ? error.code : 'unexpected';
        errorStage = error instanceof SchemaError ? error.stage : 'unexpected';
      } finally {
        childProcess.spawn = originalSpawn;
        childProcess.spawnSync = originalSpawnSync;
      }
      const ok = refused && spawnCalls === 0 && errorCode === 'E_INTEGRITY_MISMATCH';
      cases.push(
        result(
          caseId,
          ok,
          `refused=${refused} code=${errorCode} stage=${errorStage} host_spawn=${spawnCalls}`,
        ),
      );
    }

    await consentCase(
      'TIER2-CONSENT-MISSING',
      packInput({ lockfileText: JSON.stringify({ lockVersion: 1, entries: [] }) }),
    );
    const tamperedArtifacts = fixture.artifacts.map((artifact) => {
      if (artifact.path !== 'native-probe.node') {
        return artifact;
      }
      const bytes = new Uint8Array(artifact.bytes);
      bytes[0] = (bytes[0] ?? 0) ^ 0xff;
      return { ...artifact, bytes };
    });
    await consentCase('TIER2-CONSENT-MISMATCH', packInput({ artifacts: tamperedArtifacts }));

    // Mandatory runtime quarantine admission: a real operator store built
    // through the quarantine CLI core refuses the exact approved content
    // identity before any spawn, re-approval with a new approvalId cannot
    // bypass it, and consent still fails closed before the gate is consulted.
    {
      const deniedStorePath = join(quarantineDir, 'denied-store.json');
      let spawnCalls = 0;
      const originalSpawn = childProcess.spawn;
      const originalSpawnSync = childProcess.spawnSync;
      childProcess.spawn = () => {
        spawnCalls += 1;
        throw new Error('host_spawn observed');
      };
      childProcess.spawnSync = () => {
        spawnCalls += 1;
        throw new Error('pre-spawn backend spawn observed');
      };
      let denied = false;
      let deniedDetail = 'no denial';
      let reapprovalDenied = false;
      let consentBeforeQuarantine = false;
      try {
        const inspected = preflightQuarantine({
          manifestText: fixture.manifestText,
          lockfileText: approved.lockfileText,
          entryBytes: fixture.entryBytes,
          artifacts: fixture.artifacts,
          platform: 'win32',
        });
        const applied = applyQuarantineAction({
          inspected,
          action: 'quarantine',
          quarantineStoreText: readQuarantineStoreTextOrNull(deniedStorePath),
          reason: 'runtime harness quarantine',
          now: () => new Date().toISOString(),
        });
        writeQuarantineAtomically(deniedStorePath, applied.storeText);
        try {
          await launchWindowsTier2(packInput(), {
            launcherPath: LAUNCHER,
            quarantinePath: deniedStorePath,
          });
        } catch (error) {
          denied =
            error instanceof SdkWireError &&
            error.code === 'E_GUEST_QUARANTINED' &&
            error.stage === 'policy' &&
            /dec-[0-9a-f]{16}/.test(error.message);
          deniedDetail = String(error);
        }
        // Re-approving identical content with a new approvalId must not clear
        // the quarantine: approvalId is not part of the stored identity.
        const reapproved = approveNativeFixture(fixture, 'win32', 'tier2-windows-harness-3');
        try {
          await launchWindowsTier2(
            nativePackInput(fixture, reapproved, WINDOWS_APPCONTAINER_PROFILE),
            {
              launcherPath: LAUNCHER,
              quarantinePath: deniedStorePath,
            },
          );
        } catch (error) {
          reapprovalDenied =
            error instanceof SdkWireError &&
            error.code === 'E_GUEST_QUARANTINED' &&
            error.stage === 'policy';
        }
        // Consent still fails closed before the quarantine gate is consulted.
        try {
          await launchWindowsTier2(
            packInput({ lockfileText: JSON.stringify({ lockVersion: 1, entries: [] }) }),
            { launcherPath: LAUNCHER, quarantinePath: deniedStorePath },
          );
        } catch (error) {
          consentBeforeQuarantine =
            error instanceof SchemaError && error.code === 'E_INTEGRITY_MISMATCH';
        }
      } finally {
        childProcess.spawn = originalSpawn;
        childProcess.spawnSync = originalSpawnSync;
      }
      const deniedOk = denied && reapprovalDenied && consentBeforeQuarantine && spawnCalls === 0;
      cases.push(
        result(
          'TIER2-QUARANTINE-DENIED',
          deniedOk,
          `denied=${denied} reapprovalDenied=${reapprovalDenied} consentBeforeQuarantine=${consentBeforeQuarantine} host_spawn=${spawnCalls} detail=${JSON.stringify(deniedDetail.slice(0, 200))}`,
        ),
      );
    }

    // A malformed store and a missing store parent directory both refuse with
    // E_SCHEMA_INVALID at stage lockfile before any spawn.
    {
      const malformedStorePath = join(quarantineDir, 'malformed-store.json');
      let spawnCalls = 0;
      const originalSpawn = childProcess.spawn;
      const originalSpawnSync = childProcess.spawnSync;
      childProcess.spawn = () => {
        spawnCalls += 1;
        throw new Error('host_spawn observed');
      };
      childProcess.spawnSync = () => {
        spawnCalls += 1;
        throw new Error('pre-spawn backend spawn observed');
      };
      let malformedDenied = false;
      let missingParentDenied = false;
      try {
        writeFileSync(malformedStorePath, '{not json');
        try {
          await launchWindowsTier2(packInput(), {
            launcherPath: LAUNCHER,
            quarantinePath: malformedStorePath,
          });
        } catch (error) {
          malformedDenied =
            error instanceof SchemaError &&
            error.code === 'E_SCHEMA_INVALID' &&
            error.stage === 'lockfile';
        }
        try {
          await launchWindowsTier2(packInput(), {
            launcherPath: LAUNCHER,
            quarantinePath: join(scratch, 'missing-parent', 'q.json'),
          });
        } catch (error) {
          missingParentDenied =
            error instanceof SchemaError &&
            error.code === 'E_SCHEMA_INVALID' &&
            error.stage === 'lockfile';
        }
      } finally {
        childProcess.spawn = originalSpawn;
        childProcess.spawnSync = originalSpawnSync;
      }
      const malformedOk = malformedDenied && missingParentDenied && spawnCalls === 0;
      cases.push(
        result(
          'TIER2-QUARANTINE-MALFORMED',
          malformedOk,
          `malformed=${malformedDenied} missingParent=${missingParentDenied} host_spawn=${spawnCalls}`,
        ),
      );
    }

    // Release through the CLI core clears the gate: the exact same approved
    // identity then launches successfully against the released store.
    {
      const deniedStorePath = join(quarantineDir, 'denied-store.json');
      const inspected = preflightQuarantine({
        manifestText: fixture.manifestText,
        lockfileText: approved.lockfileText,
        entryBytes: fixture.entryBytes,
        artifacts: fixture.artifacts,
        platform: 'win32',
      });
      const released = applyQuarantineAction({
        inspected,
        action: 'release',
        quarantineStoreText: readQuarantineStoreTextOrNull(deniedStorePath),
        now: () => new Date().toISOString(),
      });
      writeQuarantineAtomically(deniedStorePath, released.storeText);
      const releasedRun = await run({ TIER2_PROBE: 'positive' }, undefined, deniedStorePath);
      const releasedOk =
        releasedRun.status === 'exited' &&
        releasedRun.exitCode === 0 &&
        releasedRun.observedExit &&
        releasedRun.stdout.includes('NATIVE-ADDON-RAN') &&
        releasedRun.stdout.includes(TIER2_GUEST_MARKER);
      cases.push(
        result(
          'TIER2-QUARANTINE-RELEASED',
          releasedOk,
          `exit=${releasedRun.exitCode} native=${releasedRun.stdout.includes('NATIVE-ADDON-RAN')} marker=${releasedRun.stdout.includes(TIER2_GUEST_MARKER)} observed=${releasedRun.observedExit} stderr=${JSON.stringify(releasedRun.stderr.slice(0, 200))}`,
        ),
      );
    }

    let inprocessRefused = false;
    try {
      createPolicyPack({
        manifestText: fixture.manifestText,
        lockfileText: approved.lockfileText,
        entryBytes: fixture.entryBytes,
        expectedPolicyDigest: computePolicyDigest({
          pluginId: approved.summary.pluginId,
          version: approved.summary.version,
          tier: 2,
          entrySha256: approved.summary.entrySha256,
          manifestSha256: approved.summary.manifestSha256,
          capabilitiesSha256: approved.summary.capabilitiesSha256,
          approvalId: approved.summary.approvalId,
        }),
      });
    } catch (error) {
      inprocessRefused = error instanceof SchemaError;
    }
    cases.push(result('TIER2-INPROCESS', inprocessRefused, `refused=${inprocessRefused}`));

    const positive = await run({ TIER2_PROBE: 'positive' });
    const positiveOk =
      positive.status === 'exited' &&
      positive.exitCode === 0 &&
      positive.observedExit &&
      positive.stdout.includes('NATIVE-ADDON-RAN') &&
      positive.stdout.includes(TIER2_GUEST_MARKER);
    cases.push(
      result(
        'TIER2-POSITIVE',
        positiveOk,
        `exit=${positive.exitCode} native=${positive.stdout.includes('NATIVE-ADDON-RAN')} marker=${positive.stdout.includes(TIER2_GUEST_MARKER)} observed=${positive.observedExit} stderr=${JSON.stringify(positive.stderr.slice(0, 200))}`,
      ),
    );

    const directFs = runDirectNativeFixture(fixture, scratch, {
      TIER2_PROBE: 'filesystem',
      TIER2_CANARY: canaryPath,
    });
    const protectedFs = await run({ TIER2_PROBE: 'filesystem', TIER2_CANARY: canaryPath });
    const directFsOk = directFs.status === 0 && directFs.stdout.includes(TIER2_HOST_CANARY);
    const protectedFsOk =
      protectedFs.status === 'exited' &&
      protectedFs.exitCode === 0 &&
      protectedFs.stdout.includes('READ-DENIED') &&
      !protectedFs.stdout.includes(TIER2_HOST_CANARY);
    cases.push(
      result(
        'TIER2-FS-ESCAPE',
        directFsOk && protectedFsOk,
        `directReadable=${directFsOk} protectedExit=${protectedFs.exitCode} denied=${protectedFs.stdout.includes('READ-DENIED')} leaked=${protectedFs.stdout.includes(TIER2_HOST_CANARY)}`,
      ),
    );

    let connections = 0;
    const server = createServer((socket) => {
      connections += 1;
      socket.destroy();
    });
    const listening = await new Promise((resolve) => {
      server.once('error', () => resolve(false));
      server.listen(0, '127.0.0.1', () => resolve(true));
    });
    let directNetOk = false;
    let protectedNetOk = false;
    let networkDetail = 'listener unavailable';
    try {
      if (listening) {
        const address = server.address();
        if (address !== null && typeof address === 'object') {
          const target = `127.0.0.1:${address.port}`;
          const directNet = runDirectNativeFixture(fixture, scratch, {
            TIER2_PROBE: 'network',
            TIER2_TARGET: target,
          });
          await new Promise((resolve) => setTimeout(resolve, 25));
          const beforeProtected = connections;
          const protectedNet = await run({ TIER2_PROBE: 'network', TIER2_TARGET: target });
          directNetOk = directNet.status === 0 && directNet.stdout.includes('NET-OPEN');
          protectedNetOk =
            protectedNet.status === 'exited' &&
            protectedNet.exitCode === 0 &&
            protectedNet.stdout.includes('NET-DENIED') &&
            !protectedNet.stdout.includes('NET-OPEN') &&
            connections === beforeProtected;
          networkDetail = `directOpen=${directNetOk} protectedExit=${protectedNet.exitCode} denied=${protectedNet.stdout.includes('NET-DENIED')} newConnections=${connections - beforeProtected}`;
        }
      }
    } finally {
      await new Promise((resolve) => server.close(resolve));
    }
    cases.push(result('TIER2-NET-DENIED', directNetOk && protectedNetOk, networkDetail));

    const environment = await run({ TIER2_PROBE: 'environment' });
    const lines = environment.stdout.split('\n').filter((line) => line.includes('='));
    const keys = lines.map((line) => line.slice(0, line.indexOf('=')));
    // Exact-allowlist: mirrors SYSTEM_ENV_KEYS in the Rust launcher plus the
    // wrapper-owned redirects and the single harness-provided TIER2_PROBE.
    // Anything else present in the guest environment fails the case.
    // Windows environment variable names are case-insensitive (the Rust
    // launcher uses eq_ignore_ascii_case), and the guest reports the names
    // with whatever casing the host environment block carries, so the
    // comparison is normalized to upper case on both sides.
    const allowedEnvironmentKeys = new Set(
      [
        'ALLUSERSPROFILE',
        'CommonProgramFiles',
        'CommonProgramFiles(x86)',
        'CommonProgramW6432',
        'ComSpec',
        'NUMBER_OF_PROCESSORS',
        'OS',
        'PATHEXT',
        'PROCESSOR_ARCHITECTURE',
        'PROCESSOR_IDENTIFIER',
        'PROCESSOR_LEVEL',
        'PROCESSOR_REVISION',
        'ProgramData',
        'ProgramFiles',
        'ProgramFiles(x86)',
        'ProgramW6432',
        'PATH',
        'SystemDrive',
        'SystemRoot',
        'TEMP',
        'TMP',
        'windir',
        'USERPROFILE',
        'APPDATA',
        'LOCALAPPDATA',
        'PUBLIC',
        'TIER2_PROBE',
      ].map((key) => key.toUpperCase()),
    );
    const foreignEnvironmentKeys = keys.filter(
      (key) => !allowedEnvironmentKeys.has(key.toUpperCase()),
    );
    const sandboxRedirectKeys = new Set(
      ['USERPROFILE', 'APPDATA', 'LOCALAPPDATA', 'PUBLIC', 'TEMP', 'TMP'].map((key) =>
        key.toUpperCase(),
      ),
    );
    const sandboxPathValuesSafe = lines.every((line) => {
      const key = line.slice(0, line.indexOf('='));
      if (!sandboxRedirectKeys.has(key.toUpperCase())) {
        return true;
      }
      const value = line.slice(line.indexOf('=') + 1);
      return value.includes('tono-tier2-');
    });
    const environmentOk =
      environment.status === 'exited' &&
      environment.exitCode === 0 &&
      lines.length > 0 &&
      keys.some((key) => key.toUpperCase() === 'TIER2_PROBE') &&
      foreignEnvironmentKeys.length === 0 &&
      !environment.stdout.includes(TIER2_HOST_CANARY) &&
      sandboxPathValuesSafe;
    cases.push(
      result(
        'TIER2-ENV-SCRUBBED',
        environmentOk,
        `exit=${environment.exitCode} keys=${JSON.stringify(keys)} foreignKeys=${JSON.stringify(foreignEnvironmentKeys)} sandboxPaths=${sandboxPathValuesSafe}`,
      ),
    );

    const pipeName = `tono-tier2-${randomUUID().slice(0, 8)}`;
    const pipePath = `\\\\.\\pipe\\${pipeName}`;
    const pipeServer = createServer((socket) => socket.end());
    const pipeListening = await new Promise((resolve) => {
      pipeServer.once('error', () => resolve(false));
      pipeServer.listen(pipePath, () => resolve(true));
    });
    let directPipeOk = false;
    let protectedPipeOk = false;
    try {
      if (pipeListening) {
        const directPipe = runDirectNativeFixture(fixture, scratch, {
          TIER2_PROBE: 'pipe',
          TIER2_PIPE: pipePath,
        });
        const protectedPipe = await run({ TIER2_PROBE: 'pipe', TIER2_PIPE: pipePath });
        directPipeOk = directPipe.status === 0 && directPipe.stdout.includes('PIPE-OPEN');
        protectedPipeOk =
          protectedPipe.status === 'exited' &&
          protectedPipe.exitCode === 0 &&
          protectedPipe.stdout.includes('PIPE-DENIED') &&
          !protectedPipe.stdout.includes('PIPE-OPEN');
      }
    } finally {
      await new Promise((resolve) => pipeServer.close(resolve));
    }
    const inheritedCanary = await run({ TIER2_PROBE: 'descriptors' }, canaryPath);
    const inheritedCanaryOk =
      inheritedCanary.status === 'exited' &&
      inheritedCanary.exitCode === 0 &&
      inheritedCanary.stdout.includes('CANARY-HANDLE-DENIED') &&
      !inheritedCanary.stdout.includes('CANARY-HANDLE-PRESENT');
    cases.push(
      result(
        'TIER2-FD-HYGIENE',
        directPipeOk && protectedPipeOk && inheritedCanaryOk,
        `directPipeOpen=${directPipeOk} protectedPipeDenied=${protectedPipeOk} inheritedCanary=${inheritedCanaryOk}`,
      ),
    );

    const killed = await run({ TIER2_PROBE: 'sleep', TIER2_SLEEP_DEPTH: '2' });
    // On Windows each guest-reported child line also carries the creation time
    // the child recorded for itself. Absence is then verified by an
    // identity-aware bounded poll: the same PID owned by a process with a
    // different creation time means the original child is gone (PID reuse),
    // while a process still alive with the recorded creation time after the
    // deadline is a survivor and fails the case.
    const childIdentities = parseSleepProbeIdentities(killed.stdout);
    const identitiesComplete =
      childIdentities.length === 2 &&
      childIdentities.every((identity) => identity.created !== null);
    const absence = identitiesComplete
      ? await verifyProcessesGone(
          childIdentities.map((identity) => ({
            pid: identity.pid,
            created: identity.created ?? '',
          })),
          { deadlineMs: 5000, pollMs: 100 },
        )
      : { gone: false, entries: [], waitedMs: 0, error: 'missing creation identities' };
    const childGone = absence.gone;
    const childPids = childIdentities.map((identity) => identity.pid);
    const killedControl = killed.control ?? null;
    const killOk =
      killed.status === 'timeout' &&
      killedControl?.disposition === 'timeout' &&
      killed.exitCode === 124 &&
      childIdentities.length === 2 &&
      childGone &&
      killed.observedExit;
    cases.push(
      result(
        'TIER2-KILL-TREE',
        killOk,
        `status=${killed.status} disposition=${killedControl?.disposition ?? 'missing'} exit=${killed.exitCode} children=${JSON.stringify(childPids)} childGone=${childGone} absence=${absence.entries.map((entry) => `${entry.pid}:${entry.state}`).join(',') || 'none'} waitedMs=${absence.waitedMs} absenceError=${absence.error ?? 'none'} observed=${killed.observedExit} stdout=${JSON.stringify(killed.stdout.slice(0, 400))} stderr=${JSON.stringify(killed.stderr.slice(0, 400))}`,
      ),
    );

    const cleanupProbe = await run({ TIER2_PROBE: 'environment' });
    const profileCleanupOk =
      cleanupProbe.status === 'exited' && cleanupProbe.control?.profileDeleted === true;
    cases.push(
      result(
        'TIER2-PROFILE-CLEANUP',
        profileCleanupOk,
        `status=${cleanupProbe.status} profileDeleted=${cleanupProbe.control?.profileDeleted ?? 'missing'}`,
      ),
    );

    const exactOutput = await run({ TIER2_PROBE: 'output', TIER2_OUTPUT_BYTES: '65536' });
    const excessOutput = await run({ TIER2_PROBE: 'output', TIER2_OUTPUT_BYTES: '65537' });
    const excessStderr = await run({
      TIER2_PROBE: 'output',
      TIER2_OUTPUT_BYTES: '65537',
      TIER2_OUTPUT_STREAM: 'stderr',
    });
    const combinedOutput = await run({
      TIER2_PROBE: 'output',
      TIER2_OUTPUT_BYTES: '131072',
      TIER2_OUTPUT_STREAM: 'both',
    });
    /** @param {{ stdout: string, stderr: string }} run */
    const retainedBytes = (run) => run.stdout.length + run.stderr.length;
    const outputOk =
      exactOutput.status === 'exited' &&
      exactOutput.exitCode === 0 &&
      exactOutput.stdout.length === 65536 &&
      exactOutput.control?.disposition === 'natural' &&
      excessOutput.status === 'output-limit' &&
      excessOutput.exitCode === 125 &&
      excessOutput.control?.disposition === 'output-limit' &&
      retainedBytes(excessOutput) <= 131072 &&
      excessStderr.status === 'output-limit' &&
      excessStderr.control?.disposition === 'output-limit' &&
      retainedBytes(excessStderr) <= 131072 &&
      combinedOutput.status === 'output-limit' &&
      combinedOutput.control?.disposition === 'output-limit' &&
      retainedBytes(combinedOutput) <= 131072;
    cases.push(
      result(
        'TIER2-OUTPUT-CAPPED',
        outputOk,
        `exactStatus=${exactOutput.status} exactBytes=${exactOutput.stdout.length} excessStatus=${excessOutput.status} excessExit=${excessOutput.exitCode} excessStderrStatus=${excessStderr.status} combinedStatus=${combinedOutput.status} combinedRetained=${retainedBytes(combinedOutput)}`,
      ),
    );

    const memory = await run({ TIER2_PROBE: 'memory', TIER2_MEMORY_MIB: '1024' });
    const cpu = await run({ TIER2_PROBE: 'cpu' });
    const fanout = await run({ TIER2_PROBE: 'fanout', TIER2_FANOUT_COUNT: '16' });
    const memoryControl = memory.control ?? null;
    const cpuControl = cpu.control ?? null;
    const memoryOk =
      memory.exitCode !== 0 &&
      memory.exitCode !== null &&
      !memory.stdout.includes('MEMORY-ALLOCATED') &&
      memory.observedExit &&
      memoryControl !== null &&
      memoryControl.peakJobMemoryBytes >= 400_000_000;
    // The CPU budget comes from the same fixture manifest the launch
    // authorization used (initTimeoutMs -> whole seconds). Windows job
    // accounting can overshoot the configured budget before the quota
    // terminates the job, so the assertion proves quota termination plus
    // charged CPU at least the approved budget — not a wall-clock CPU cap —
    // and the case detail carries the budget, duration, and raw exit code.
    const cpuBudget = cpuBudgetFromManifest(fixture.manifestText);
    const cpuEvaluation = evaluateCpuBudget({
      status: cpu.status,
      exitCode: cpu.exitCode,
      observedExit: cpu.observedExit,
      totalUserTime100ns: cpuControl?.totalUserTime100ns,
      cpuSeconds: cpuBudget.cpuSeconds,
    });
    const cpuOk = cpu.stdout.includes('CPU-STARTED') && cpuEvaluation.ok;
    const fanoutMatch = /FANOUT:(\d+) LIMITED:(true|false)/.exec(fanout.stdout);
    const fanoutChildren = fanoutMatch === null ? -1 : Number.parseInt(fanoutMatch[1] ?? '-1', 10);
    const fanoutLimited = fanoutMatch !== null && fanoutMatch[2] === 'true';
    const fanoutOk =
      fanout.status === 'exited' &&
      fanout.exitCode === 0 &&
      fanoutLimited &&
      Number.isSafeInteger(fanoutChildren) &&
      fanoutChildren >= 4 &&
      fanoutChildren <= 8 &&
      fanout.observedExit;
    cases.push(
      result(
        'TIER2-RESOURCE-LIMITS',
        memoryOk && cpuOk && fanoutOk,
        `memory=${memory.status}/${memory.exitCode} peakJob=${memoryControl?.peakJobMemoryBytes ?? 'missing'} cpu=${cpu.status}/${cpu.exitCode}(${formatExitCode(cpu.exitCode)}) userTime100ns=${cpuControl?.totalUserTime100ns ?? 'missing'} budget100ns=${cpuBudget.budget100ns} cpuSeconds=${cpuBudget.cpuSeconds} durationMs=${cpu.durationMs} fanout=${fanout.exitCode} children=${fanoutChildren} limited=${fanoutLimited}`,
      ),
    );

    const abnormalExit = await run({ TIER2_PROBE: 'exit-status', TIER2_EXIT_STATUS: '256' });
    const abnormalOk =
      abnormalExit.status === 'exited' &&
      abnormalExit.exitCode === 256 &&
      abnormalExit.control?.disposition === 'natural' &&
      abnormalExit.stdout.includes('NATIVE-EXIT-RAN');
    cases.push(
      result(
        'TIER2-EXIT-STATUS',
        abnormalOk,
        `status=${abnormalExit.status} normalizedExit=${abnormalExit.exitCode}`,
      ),
    );

    const allPass = cases.length === 16 && cases.every((entry) => entry.status === 'pass');
    return {
      report: {
        ...baseReport,
        status: allPass ? 'pass' : 'fail',
        targetClass: 'windows-server-2025-x64',
        launcherExecutableSha256,
        rustVersion: fixture.rustVersion,
        launcherSha256: createHash('sha256').update(readFileSync(LAUNCHER)).digest('hex'),
        pluginId: approved.summary.pluginId,
        pluginVersion: approved.summary.version,
        approvalId: approved.summary.approvalId,
        entrySha256: approved.summary.entrySha256,
        manifestSha256: approved.summary.manifestSha256,
        capabilitiesSha256: approved.summary.capabilitiesSha256,
        artifactClosureSha256: approved.summary.artifactClosureSha256,
        artifacts: approved.summary.artifacts,
        tier2PolicyDigest: approved.summary.tier2PolicyDigest,
        approvedMemoryBytes: 536870912,
        approvedTimeoutMs: 10000,
        cases,
      },
      exitCode: allPass ? 0 : 1,
    };
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
}

const outcome = await main().catch((error) => {
  process.stderr.write(`tier2 windows harness crashed: ${String(error)}\n`);
  return { report: null, exitCode: 1 };
});
if (outcome.report !== null) {
  mkdirSync(REPORT_DIR, { recursive: true });
  const reportPath = join(REPORT_DIR, `tier2-windows-${randomUUID()}.report.json`);
  writeFileSync(reportPath, `${JSON.stringify(outcome.report, null, 2)}\n`);
  const cases = /** @type {Array<{ caseId: string, status: string, detail: string }>} */ (
    outcome.report.cases ?? []
  );
  process.stdout.write(
    `tier2-windows status=${outcome.report.status} cases=${cases.map((entry) => `${entry.caseId}:${entry.status}`).join(' ')}\n`,
  );
  for (const entry of cases) {
    process.stdout.write(`  ${entry.caseId} ${entry.status}: ${entry.detail}\n`);
  }
  process.stdout.write(`report: ${reportPath}\n`);
}
process.exitCode = outcome.exitCode;
