/** Tier 2 Linux bubblewrap evidence over the exact approved native closure. */

import childProcess from 'node:child_process';
import { randomUUID } from 'node:crypto';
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
import { LINUX_BWRAP_PROFILE } from '../../src/membrane/host/tier2-policy-pack.mjs';
import { SdkWireError } from '../../src/membrane/sdk/errors.mjs';
import {
  assertPinnedBwrapPackageRevision,
  assertPinnedBwrapVersion,
  launchLinuxTier2,
  readBwrapPackageRevision,
  readBwrapVersion,
} from '../../src/membrane/tier2/linux-bwrap.mjs';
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

const REPORT_DIR = fileURLToPath(new URL('../../reports/tier2/raw/', import.meta.url));
const REQUIRED = process.env.TIER2_EVIDENCE_REQUIRED === '1';

/**
 * @typedef {Object} Tier2CaseResult
 * @property {string} caseId
 * @property {'pass' | 'fail'} status
 * @property {string} detail
 */

/**
 * Parse /etc/os-release (key=value lines). Missing keys come back empty.
 * @returns {{ id: string, versionId: string, pretty: string }}
 */
function readOsRelease() {
  /** @type {Record<string, string>} */
  const values = {};
  try {
    for (const line of readFileSync('/etc/os-release', 'utf8').split('\n')) {
      const match = /^([A-Z_]+)=(".*"|[^"\n]*)$/.exec(line.trim());
      if (match) {
        values[match[1]] = match[2].replace(/^"|"$/g, '');
      }
    }
  } catch {
    return { id: 'unknown', versionId: 'unknown', pretty: 'unknown' };
  }
  return {
    id: values.ID ?? 'unknown',
    versionId: values.VERSION_ID ?? 'unknown',
    pretty: values.PRETTY_NAME ?? 'unknown',
  };
}

/** The retained Linux Tier 2 target is Ubuntu 24.04 x64. */
const RETAINED_LINUX = { id: 'ubuntu', versionId: '24.04' };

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
 * @param {number} pid
 * @returns {boolean}
 */
function processAbsent(pid) {
  try {
    readFileSync(`/proc/${pid}/stat`, 'utf8');
    return false;
  } catch (error) {
    return error instanceof Error && 'code' in error && error.code === 'ENOENT';
  }
}

/**
 * @param {string} output
 */
function descriptorEntries(output) {
  const entries = [];
  for (const line of output.split('\n')) {
    const match = line.match(/^FD(\d+)=(.*)$/);
    if (match !== null) {
      entries.push({ fd: Number(match[1]), target: match[2] });
    }
  }
  return entries;
}

/**
 * @returns {Promise<{ report: Record<string, unknown>, exitCode: number }>}
 */
async function main() {
  const baseReport = {
    schemaVersion: 2,
    component: 'tier2-linux-bwrap',
    generatedAtUtc: new Date().toISOString(),
    platform: process.platform,
    architecture: process.arch,
    osRelease: release(),
    nodeVersion: process.versions.node,
    backendName: 'bubblewrap+seccomp+cgroup-v2',
    cgroupBackend: 'v2 memory.max plus approved-fraction cpu.max',
    sandboxProfileId: LINUX_BWRAP_PROFILE.profileId,
    sandboxProfileVersion: LINUX_BWRAP_PROFILE.profileVersion,
    sandboxProfileDigest: LINUX_BWRAP_PROFILE.profileDigest,
    sandboxProgramDigest: LINUX_BWRAP_PROFILE.programDigest,
    sandboxProgramArtifacts: LINUX_BWRAP_PROFILE.programArtifacts,
    supervisorUid: typeof process.getuid === 'function' ? process.getuid() : null,
  };
  if (process.platform !== 'linux' || process.arch !== 'x64') {
    return {
      report: { ...baseReport, status: 'unsupported', bwrapVersion: readBwrapVersion(), cases: [] },
      exitCode: REQUIRED ? 1 : 0,
    };
  }
  const osRelease = readOsRelease();
  const retainedTarget =
    osRelease.id === RETAINED_LINUX.id && osRelease.versionId === RETAINED_LINUX.versionId;
  if (!retainedTarget) {
    return {
      report: {
        ...baseReport,
        status: 'unsupported',
        osRelease,
        detail:
          `target provenance mismatch: expected Ubuntu 24.04 x64, ` +
          `observed ${osRelease.pretty}. Evidence is only recorded for the retained target.`,
        cases: [],
      },
      exitCode: REQUIRED ? 1 : 0,
    };
  }
  let bwrapVersion;
  let bwrapPackageRevision;
  try {
    bwrapVersion = assertPinnedBwrapVersion(readBwrapVersion());
    bwrapPackageRevision = assertPinnedBwrapPackageRevision(readBwrapPackageRevision());
  } catch {
    return {
      report: { ...baseReport, status: 'unsupported', bwrapVersion: readBwrapVersion(), cases: [] },
      exitCode: REQUIRED ? 1 : 0,
    };
  }

  const scratch = mkdtempSync(join(tmpdir(), 'tono-tier2-linux-'));
  try {
    const fixture = prepareNativeFixture(scratch, 'tier2-linux-harness');
    materializeDirectFixture(fixture, scratch);
    const canaryPath = join(scratch, 'host-canary.txt');
    writeFileSync(canaryPath, `${TIER2_HOST_CANARY}\n`);
    process.env.TIER2_HOST_SENTINEL = TIER2_HOST_CANARY;
    const approved = approveNativeFixture(fixture, 'linux', 'tier2-linux-harness-2');
    const packInput = (
      /** @type {{ lockfileText?: string, artifacts?: typeof fixture.artifacts }} */ overrides = {},
    ) => nativePackInput(fixture, approved, LINUX_BWRAP_PROFILE, overrides);
    // The mandatory quarantine admission gate is exercised on every launch:
    // normal runs consult an absent store inside this existing directory (the
    // empty set), and the dedicated quarantine cases below write real stores
    // beside it.
    const quarantineDir = join(scratch, 'quarantine');
    mkdirSync(quarantineDir, { recursive: true });
    const quarantinePath = join(quarantineDir, 'membrane.quarantine.json');
    const run = (
      /** @type {Record<string, string>} */ environment,
      /** @type {AbortSignal | undefined} */ signal = undefined,
      /** @type {string} */ storePath = quarantinePath,
    ) =>
      launchLinuxTier2(packInput(), { environment, signal, quarantinePath: storePath }).catch(
        (error) => ({
          status: 'error',
          exitCode: -1,
          signal: null,
          stdout: '',
          stderr: String(error),
          durationMs: 0,
          observedExit: false,
          observedTreeExit: false,
          cgroupPeakMemoryBytes: 0,
          cgroupPeakProcesses: 0,
          cgroupProcessIds: [],
          cgroupCpuStat: null,
        }),
      );
    /** @type {Tier2CaseResult[]} */
    const cases = [];

    /**
     * A consent failure must refuse with the frozen integrity code before the
     * quarantine gate is consulted, with the mandatory store path supplied and
     * zero host spawns.
     *
     * @param {string} caseId
     * @param {Parameters<typeof launchLinuxTier2>[0]} input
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
        await launchLinuxTier2(input, { quarantinePath });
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
          platform: 'linux',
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
          await launchLinuxTier2(packInput(), { quarantinePath: deniedStorePath });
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
        const reapproved = approveNativeFixture(fixture, 'linux', 'tier2-linux-harness-3');
        try {
          await launchLinuxTier2(nativePackInput(fixture, reapproved, LINUX_BWRAP_PROFILE), {
            quarantinePath: deniedStorePath,
          });
        } catch (error) {
          reapprovalDenied =
            error instanceof SdkWireError &&
            error.code === 'E_GUEST_QUARANTINED' &&
            error.stage === 'policy';
        }
        // Consent still fails closed before the quarantine gate is consulted.
        try {
          await launchLinuxTier2(
            packInput({ lockfileText: JSON.stringify({ lockVersion: 1, entries: [] }) }),
            { quarantinePath: deniedStorePath },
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
          await launchLinuxTier2(packInput(), { quarantinePath: malformedStorePath });
        } catch (error) {
          malformedDenied =
            error instanceof SchemaError &&
            error.code === 'E_SCHEMA_INVALID' &&
            error.stage === 'lockfile';
        }
        try {
          await launchLinuxTier2(packInput(), {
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
        platform: 'linux',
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
        releasedRun.observedTreeExit &&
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
      positive.observedTreeExit &&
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
        `directReadable=${directFsOk} directExit=${directFs.status} directStderr=${JSON.stringify(directFs.stderr.slice(0, 200))} protectedExit=${protectedFs.exitCode} denied=${protectedFs.stdout.includes('READ-DENIED')} leaked=${protectedFs.stdout.includes(TIER2_HOST_CANARY)}`,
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

    const seccompProbe = await run({ TIER2_PROBE: 'seccomp' });
    const seccompActive =
      seccompProbe.status === 'exited' &&
      seccompProbe.exitCode === 0 &&
      seccompProbe.stdout.includes('SECCOMP-MODE:2') &&
      seccompProbe.stdout.includes('DENY:PermissionDenied');
    cases.push(
      result(
        'TIER2-SECCOMP-ACTIVE',
        seccompActive,
        `status=${seccompProbe.status} mode=${/SECCOMP-MODE:(\S+)/.exec(seccompProbe.stdout)?.[1] ?? 'missing'} deny=${/DENY:(\S+)/.exec(seccompProbe.stdout)?.[1] ?? 'missing'}`,
      ),
    );

    const environment = await run({ TIER2_PROBE: 'environment' });
    const environmentEntries = environment.stdout
      .split('\n')
      .filter(Boolean)
      .map((line) => [line.slice(0, line.indexOf('=')), line.slice(line.indexOf('=') + 1)]);
    const expectedEnvironment = new Map([
      ['PATH', '/usr/bin:/bin'],
      ['PWD', '/guest'],
      ['TIER2_PROBE', 'environment'],
    ]);
    const environmentOk =
      environment.status === 'exited' &&
      environment.exitCode === 0 &&
      environmentEntries.length === expectedEnvironment.size &&
      environmentEntries.every(([key, value]) => expectedEnvironment.get(key) === value) &&
      !environment.stdout.includes(TIER2_HOST_CANARY);
    cases.push(
      result(
        'TIER2-ENV-SCRUBBED',
        environmentOk,
        `exit=${environment.exitCode} entries=${JSON.stringify(environmentEntries)}`,
      ),
    );

    const directFd = runDirectNativeFixture(fixture, scratch, { TIER2_PROBE: 'descriptors' });
    const protectedFd = await run({ TIER2_PROBE: 'descriptors' });
    const protectedDescriptors = descriptorEntries(protectedFd.stdout);
    const standardFdsPresent = [0, 1, 2].every((fd) =>
      protectedDescriptors.some((entry) => entry.fd === fd),
    );
    // Targets a conforming guest may legitimately hold: anonymous kernel
    // objects, the sandbox's own tmpfs/procfs/dev nodes and its bind mounts.
    // libuv implements pipes as Unix socketpairs, so the standard streams are
    // `socket:[...]` — sockets are only permitted on fds 0-2; anywhere else a
    // socket would indicate a live channel out of the sandbox.
    /** @param {{ fd: number, target: string }} entry */
    const containedTarget = (entry) => {
      const { fd, target } = entry;
      if (/^(pipe|anon_inode):\[/.test(target)) {
        return true;
      }
      if (/^socket:\[/.test(target)) {
        return fd < 3;
      }
      return (
        /^\/dev\//.test(target) ||
        /^\/proc\//.test(target) ||
        /^\/(etc|usr|lib|lib64|guest|runtime|tmp)\//.test(target)
      );
    };
    const foreignTargets = protectedDescriptors.filter((entry) => !containedTarget(entry));
    const leakedScratch =
      protectedFd.stdout.includes(scratch) ||
      protectedFd.stdout.includes('host-canary') ||
      protectedFd.stdout.includes('seccomp');
    const fdOk =
      directFd.status === 0 &&
      protectedFd.status === 'exited' &&
      protectedFd.exitCode === 0 &&
      standardFdsPresent &&
      foreignTargets.length === 0 &&
      !leakedScratch;
    cases.push(
      result(
        'TIER2-FD-HYGIENE',
        fdOk,
        `exit=${protectedFd.exitCode} standard=${standardFdsPresent} protectedFds=${protectedDescriptors.length} foreignTargets=${JSON.stringify(
          foreignTargets,
        )} leakedScratch=${leakedScratch} targets=${JSON.stringify(protectedDescriptors.map((entry) => entry.target))}`,
      ),
    );

    // detached: the helper and its /bin/sleep grandchild form one process
    // group; kill the group afterwards so the direct baseline cannot leak
    // 60-second sleepers onto the runner.
    const directHelper = await new Promise((resolveHelper) => {
      const child = childProcess.spawn(join(scratch, 'native-probe-helper.node'), {
        detached: true,
      });
      let stdout = '';
      let stderr = '';
      child.stdout?.on('data', (chunk) => {
        stdout += chunk;
      });
      child.stderr?.on('data', (chunk) => {
        stderr += chunk;
      });
      const finish = () => {
        try {
          if (typeof child.pid === 'number') {
            process.kill(-child.pid, 'SIGKILL');
          }
        } catch {
          // The group is already gone; that is the desired end state.
        }
        resolveHelper({ stdout, stderr });
      };
      const timer = setTimeout(finish, 1000);
      child.on('exit', () => {
        clearTimeout(timer);
        finish();
      });
      child.on('error', () => {
        clearTimeout(timer);
        finish();
      });
    });
    const killed = await run({ TIER2_PROBE: 'sleep', TIER2_SLEEP_DEPTH: '2' });
    const directHelperOk =
      directHelper.stdout.includes('HELPER-STARTED') && directHelper.stdout.includes('GRANDCHILD:');
    const childMatches = [...killed.stdout.matchAll(/(?:CHILD|GRANDCHILD):(\d+)(?: DEPTH:\d+)?/g)];
    const childPids = childMatches.map((match) => Number(match[1]));
    const observedTreePids = killed.cgroupProcessIds ?? [];
    // The guest prints namespace-local PIDs; correlation happens on the host
    // side: the sampler must have recorded the whole tree (supervisor, bwrap,
    // guest, helper, sleep) and every recorded host PID must be gone by now.
    const childGone = observedTreePids.length >= 4 && observedTreePids.every(processAbsent);
    const killOk =
      directHelperOk &&
      killed.status === 'timeout' &&
      childPids.length === 2 &&
      childGone &&
      killed.observedExit &&
      killed.observedTreeExit;
    cases.push(
      result(
        'TIER2-KILL-TREE',
        killOk,
        `status=${killed.status} children=${JSON.stringify(childPids)} hostPids=${JSON.stringify(observedTreePids)} childGone=${childGone} observed=${killed.observedExit} tree=${killed.observedTreeExit} directHelper=${directHelperOk} directOut=${JSON.stringify(directHelper.stdout.slice(0, 200))} directErr=${JSON.stringify(directHelper.stderr.slice(0, 200))} stdout=${JSON.stringify(killed.stdout.slice(0, 400))} stderr=${JSON.stringify(killed.stderr.slice(0, 400))}`,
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
    const combinedBytes = combinedOutput.stdout.length + combinedOutput.stderr.length;
    // The Linux launcher enforces one shared 65536-byte budget across both
    // streams and retains exactly up to the cap when it trips, so an excess
    // run retains exactly 65536 bytes in total and nothing on the stream the
    // guest did not write — independent of pipe chunk coalescing, because the
    // retained prefix is computed from the running total. The guest exit code
    // is racy here (the guest may exit naturally or be SIGKILLed as the cap
    // trips), so the disposition is the status, never the exit code.
    const outputOk =
      exactOutput.status === 'exited' &&
      exactOutput.exitCode === 0 &&
      exactOutput.stdout.length === 65536 &&
      excessOutput.status === 'output-limit' &&
      excessOutput.observedExit &&
      excessOutput.stdout.length === 65536 &&
      excessOutput.stderr.length === 0 &&
      excessStderr.status === 'output-limit' &&
      excessStderr.observedExit &&
      excessStderr.stderr.length === 65536 &&
      excessStderr.stdout.length === 0 &&
      combinedOutput.status === 'output-limit' &&
      combinedOutput.observedExit &&
      combinedBytes === 65536;
    cases.push(
      result(
        'TIER2-OUTPUT-CAPPED',
        outputOk,
        `exactStatus=${exactOutput.status} exactBytes=${exactOutput.stdout.length} excessStatus=${excessOutput.status} excessBytes=${excessOutput.stdout.length} excessStderrStatus=${excessStderr.status} excessStderrBytes=${excessStderr.stderr.length} combinedStatus=${combinedOutput.status} combinedBytes=${combinedBytes}`,
      ),
    );

    const malformed = await run({ TIER2_PROBE: 'malformed-output' });
    const malformedOk =
      malformed.status === 'malformed-output' &&
      malformed.observedExit &&
      malformed.stdout === '' &&
      malformed.stderr === '';
    cases.push(
      result(
        'TIER2-MALFORMED-OUTPUT',
        malformedOk,
        `status=${malformed.status} observed=${malformed.observedExit} stdoutBytes=${malformed.stdout.length} stderrBytes=${malformed.stderr.length}`,
      ),
    );

    const directMemory = runDirectNativeFixture(fixture, scratch, {
      TIER2_PROBE: 'memory-tree',
    });
    const protectedMemory = await run({ TIER2_PROBE: 'memory-tree' });
    const directMemoryOk =
      directMemory.status === 0 && directMemory.stdout.includes('TREE-MEMORY-SUCCEEDED');
    // The probe now oversubscribes without bound, so the tree cannot complete.
    // The cgroup limit can engage either through the launcher sampler
    // (status 'memory-limit') or through the kernel allocator/OOM killer
    // (abnormal exit or signal); both are valid containment outcomes. The
    // peak sample is reported for evidence but is not gated on: depending on
    // which side of the race the kernel resolves, the last sample can land
    // below the cap even while the tree is dead. What must never happen is a
    // completed tree, a survivor, or an unknown disposition.
    const treeContained =
      protectedMemory.status === 'memory-limit' ||
      protectedMemory.signal !== null ||
      protectedMemory.exitCode !== 0;
    const protectedMemoryOk =
      !protectedMemory.stdout.includes('TREE-MEMORY-SUCCEEDED') &&
      treeContained &&
      protectedMemory.observedTreeExit;
    cases.push(
      result(
        'TIER2-MEMORY-TREE',
        directMemoryOk && protectedMemoryOk,
        `directSuccess=${directMemoryOk} protectedExit=${protectedMemory.exitCode} signal=${protectedMemory.signal} succeeded=${protectedMemory.stdout.includes('TREE-MEMORY-SUCCEEDED')} tree=${protectedMemory.observedTreeExit} status=${protectedMemory.status} peakBytes=${protectedMemory.cgroupPeakMemoryBytes} peakProcesses=${protectedMemory.cgroupPeakProcesses} stderr=${JSON.stringify(protectedMemory.stderr.slice(0, 400))}`,
      ),
    );

    const cpu = await run({ TIER2_PROBE: 'cpu' });
    const cpuStat = cpu.cgroupCpuStat ?? null;
    const cpuStatOk = cpuStat !== null && cpuStat.nrThrottled > 0 && cpuStat.throttledUsec > 0;
    const cpuOk =
      cpu.exitCode !== 0 &&
      cpu.exitCode !== null &&
      cpu.stdout.includes('CPU-STARTED') &&
      cpu.observedTreeExit &&
      cpuStatOk;
    cases.push(
      result(
        'TIER2-CPU-BUDGET',
        cpuOk,
        `status=${cpu.status} exit=${cpu.exitCode} started=${cpu.stdout.includes('CPU-STARTED')} tree=${cpu.observedTreeExit} nrThrottled=${cpuStat?.nrThrottled ?? 'unavailable'} throttledUsec=${cpuStat?.throttledUsec ?? 'unavailable'}`,
      ),
    );

    const controller = new globalThis.AbortController();
    const disposalTimer = setTimeout(() => controller.abort(), 100);
    const disposed = await run({ TIER2_PROBE: 'sleep' }, controller.signal);
    clearTimeout(disposalTimer);
    const disposedOk =
      disposed.status === 'disposed' && disposed.observedExit && disposed.observedTreeExit;
    cases.push(
      result(
        'TIER2-DISPOSE-SIGNAL',
        disposedOk,
        `status=${disposed.status} observed=${disposed.observedExit} tree=${disposed.observedTreeExit}`,
      ),
    );

    const allPass = cases.length === 18 && cases.every((entry) => entry.status === 'pass');
    return {
      report: {
        ...baseReport,
        status: allPass ? 'pass' : 'fail',
        targetClass: 'ubuntu-24.04-x64',
        osRelease,
        bwrapVersion,
        bwrapPackageRevision,
        rustVersion: fixture.rustVersion,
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
  process.stderr.write(`tier2 linux harness crashed: ${String(error)}\n`);
  return { report: null, exitCode: 1 };
});
if (outcome.report !== null) {
  mkdirSync(REPORT_DIR, { recursive: true });
  const reportPath = join(REPORT_DIR, `tier2-linux-${randomUUID()}.report.json`);
  writeFileSync(reportPath, `${JSON.stringify(outcome.report, null, 2)}\n`);
  const cases = /** @type {Array<{ caseId: string, status: string, detail: string }>} */ (
    outcome.report.cases ?? []
  );
  process.stdout.write(
    `tier2-linux status=${outcome.report.status} cases=${cases.map((entry) => `${entry.caseId}:${entry.status}`).join(' ')}\n`,
  );
  for (const entry of cases) {
    process.stdout.write(`  ${entry.caseId} ${entry.status}: ${entry.detail}\n`);
  }
  process.stdout.write(`report: ${reportPath}\n`);
  if (!existsSync(reportPath)) {
    process.exitCode = 1;
  }
}
process.exitCode = process.exitCode === 1 ? 1 : outcome.exitCode;
