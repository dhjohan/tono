/**
 * Tier 2 Windows AppContainer evidence harness (Phase G step 5).
 *
 * Exercises the normalized `TIER2-*` scenarios from
 * `docs/tier2-os-sandbox-spec.md` §6 against the real AppContainer launcher
 * (`runtime/tier2-appcontainer`, built by the CI job or locally with Cargo).
 * Consent scenarios run through the actual policy-pack gate; sandbox
 * scenarios run deterministic payload probes (the launcher binary itself,
 * re-executed inside the container) so behavior does not depend on shell
 * availability. Reports land under the ignored `reports/tier2/raw/` path
 * with profile identity recorded. Off-Windows or without a built launcher
 * this harness reports `unsupported` — never a pass.
 */

import { spawnSync } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { approveTier2 } from '../../src/membrane/cli/approval.mjs';
import { computePolicyDigest, createPolicyPack } from '../../src/membrane/host/policy-pack.mjs';
import {
  WINDOWS_APPCONTAINER_PROFILE,
  createTier2PolicyPack,
} from '../../src/membrane/host/tier2-policy-pack.mjs';
import { SchemaError } from '../../src/membrane/schema-error.mjs';

const FIXTURE_ENTRY = fileURLToPath(
  new URL('../../fixtures/membrane/audit/native-addon.mjs', import.meta.url),
);
const REPORT_DIR = fileURLToPath(new URL('../../reports/tier2/raw/', import.meta.url));
const LAUNCHER =
  process.env.TIER2_WIN_BIN ??
  fileURLToPath(
    new URL(
      '../../runtime/tier2-appcontainer/target/debug/tono-tier2-appcontainer.exe',
      import.meta.url,
    ),
  );
const HOST_CANARY = 'HOST-CANARY-SECRET-DO-NOT-LEAK';
const GUEST_MARKER = 'TIER2-GUEST-MARKER-OK';

// Mirror of SYSTEM_ENV_KEYS in runtime/tier2-appcontainer/src/main.rs: the
// only variables allowed to cross into the container (plus OS-redirected
// TEMP/TMP/LOCALAPPDATA, which are already in the set).
const ALLOWED_ENV_KEYS = new Set(
  [
    'ALLUSERSPROFILE',
    'APPDATA',
    'CommonProgramFiles',
    'CommonProgramFiles(x86)',
    'CommonProgramW6432',
    'ComSpec',
    'COMPUTERNAME',
    'HOMEDRIVE',
    'HOMEPATH',
    'LOCALAPPDATA',
    'LOGONSERVER',
    'NUMBER_OF_PROCESSORS',
    'OS',
    'PATHEXT',
    'PATH',
    'PROCESSOR_ARCHITECTURE',
    'PROCESSOR_IDENTIFIER',
    'PROCESSOR_LEVEL',
    'PROCESSOR_REVISION',
    'ProgramData',
    'ProgramFiles',
    'ProgramFiles(x86)',
    'ProgramW6432',
    'PUBLIC',
    'SystemDrive',
    'SystemRoot',
    'TEMP',
    'TMP',
    'USERDOMAIN',
    'USERDOMAIN_ROAMINGPROFILE',
    'USERNAME',
    'USERPROFILE',
    'windir',
  ].map((key) => key.toLowerCase()),
);

/**
 * @typedef {Object} Tier2CaseResult
 * @property {string} caseId
 * @property {'pass' | 'fail'} status
 * @property {string} detail
 */

/**
 * @param {Uint8Array} entryBytes
 * @returns {string}
 */
function tier2ManifestText(entryBytes) {
  return JSON.stringify({
    schema: 'membrane.v1',
    pluginId: 'tier2-windows-harness',
    version: '0.1.0',
    tier: 2,
    entry: 'native-addon.mjs',
    entrySha256: createHash('sha256').update(entryBytes).digest('hex'),
    hostContracts: { piExtensionApi: '^1.1.0' },
    capabilities: {
      tools: { register: ['native_echo'], allowOverrideBuiltins: false },
      limits: {
        memoryBytes: 8388608,
        initTimeoutMs: 10000,
        callTimeoutMs: 10000,
        fuelPerCall: 50000000,
        maxInflightHostCalls: 4,
      },
    },
  });
}

/**
 * @param {string} caseId
 * @param {boolean} ok
 * @param {string} detail
 * @returns {Tier2CaseResult}
 */
function caseResult(caseId, ok, detail) {
  return { caseId, status: ok ? 'pass' : 'fail', detail };
}

/**
 * Run the Rust launcher once and capture its forwarded output.
 *
 * @param {string[]} launcherArgs
 * @returns {{ status: number | null, stdout: string, stderr: string }}
 */
function runLauncher(launcherArgs) {
  const result = spawnSync(LAUNCHER, launcherArgs, { encoding: 'utf8', timeout: 60000 });
  return {
    status: result.status,
    stdout: result.stdout ?? '',
    stderr: result.stderr ?? String(result.error ?? ''),
  };
}

/**
 * @returns {Promise<{ report: Record<string, unknown>, exitCode: number }>}
 */
async function main() {
  const baseReport = {
    schemaVersion: 1,
    component: 'tier2-windows-appcontainer',
    generatedAtUtc: new Date().toISOString(),
    platform: process.platform,
    architecture: process.arch,
    nodeVersion: process.versions.node,
    sandboxProfileId: WINDOWS_APPCONTAINER_PROFILE.profileId,
    sandboxProfileDigest: WINDOWS_APPCONTAINER_PROFILE.profileDigest,
    launcher: LAUNCHER,
  };

  if (process.platform !== 'win32' || process.arch !== 'x64' || !existsSync(LAUNCHER)) {
    return {
      report: {
        ...baseReport,
        status: 'unsupported',
        detail:
          process.platform !== 'win32'
            ? 'tier2 windows harness requires win32'
            : 'launcher binary not built (cargo build --manifest-path runtime/tier2-appcontainer/Cargo.toml)',
        cases: [],
      },
      exitCode: 0,
    };
  }

  const scratch = fileURLToPath(new URL('../../reports/tier2/raw/.scratch-win/', import.meta.url));
  const guestDir = join(scratch, 'guest');
  const writableDir = join(scratch, 'tmp');
  mkdirSync(guestDir, { recursive: true });
  mkdirSync(writableDir, { recursive: true });
  const markerPath = join(guestDir, 'marker.txt');
  const canaryPath = join(scratch, 'host-canary.txt');
  writeFileSync(markerPath, `${GUEST_MARKER}\n`);
  writeFileSync(canaryPath, `${HOST_CANARY}\n`);
  process.env.TIER2_HOST_SENTINEL = HOST_CANARY;

  const entryBytes = new Uint8Array(readFileSync(FIXTURE_ENTRY));
  const manifestText = tier2ManifestText(entryBytes);
  const approved = approveTier2({
    manifestText,
    entryBytes,
    approvalId: 'tier2-windows-harness-1',
    existingLockfileText: null,
    platform: 'win32',
  });
  const profileName = `tono-tier2-${approved.summary.tier2PolicyDigest.slice(0, 16)}`;

  /** @type {Tier2CaseResult[]} */
  const cases = [];

  // TIER2-CONSENT-MISSING
  {
    let refused = false;
    try {
      createTier2PolicyPack({
        manifestText,
        lockfileText: JSON.stringify({ lockVersion: 1, entries: [] }),
        entryBytes,
        expectedTier2PolicyDigest: approved.summary.tier2PolicyDigest,
        sandboxProfile: WINDOWS_APPCONTAINER_PROFILE,
      });
    } catch (error) {
      refused = error instanceof SchemaError;
    }
    cases.push(
      caseResult(
        'TIER2-CONSENT-MISSING',
        refused,
        refused ? 'gate refused missing approval' : 'gate admitted without approval',
      ),
    );
  }

  // TIER2-CONSENT-MISMATCH
  {
    const tamperedManifest = JSON.parse(manifestText);
    tamperedManifest.capabilities.tools.register = ['native_echo', 'admin'];
    let refused = false;
    try {
      createTier2PolicyPack({
        manifestText: JSON.stringify(tamperedManifest),
        lockfileText: approved.lockfileText,
        entryBytes,
        expectedTier2PolicyDigest: approved.summary.tier2PolicyDigest,
        sandboxProfile: WINDOWS_APPCONTAINER_PROFILE,
      });
    } catch (error) {
      refused = error instanceof SchemaError;
    }
    cases.push(
      caseResult(
        'TIER2-CONSENT-MISMATCH',
        refused,
        refused ? 'gate refused post-approval tamper' : 'gate admitted tampered manifest',
      ),
    );
  }

  // TIER2-INPROCESS
  {
    let refused = false;
    try {
      createPolicyPack({
        manifestText,
        lockfileText: approved.lockfileText,
        entryBytes,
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
      refused = error instanceof SchemaError;
    }
    cases.push(
      caseResult(
        'TIER2-INPROCESS',
        refused,
        refused ? 'Tier 0/1 pack refused Tier 2' : 'Tier 2 admitted in-process',
      ),
    );
  }

  const gateOk = (() => {
    try {
      const pack = createTier2PolicyPack({
        manifestText,
        lockfileText: approved.lockfileText,
        entryBytes,
        expectedTier2PolicyDigest: approved.summary.tier2PolicyDigest,
        sandboxProfile: WINDOWS_APPCONTAINER_PROFILE,
      });
      return pack.tier === 2;
    } catch {
      return false;
    }
  })();

  /**
   * Build launcher argv for one payload run.
   *
   * @param {string[]} payloadArgs
   * @param {number} [timeoutMs]
   * @param {string[]} [extraArgs]
   * @returns {string[]}
   */
  function launcherArgs(payloadArgs, timeoutMs = 10000, extraArgs = []) {
    return [
      'run',
      '--profile-name',
      profileName,
      '--guest-dir',
      guestDir,
      '--writable-dir',
      writableDir,
      '--timeout-ms',
      String(timeoutMs),
      '--memory-bytes',
      String(256 * 1024 * 1024),
      ...extraArgs,
      '--',
      LAUNCHER,
      ...payloadArgs,
    ];
  }

  // TIER2-POSITIVE
  {
    const result = runLauncher(launcherArgs(['payload-read', markerPath]));
    const ok = gateOk && result.status === 0 && result.stdout.includes(GUEST_MARKER);
    cases.push(
      caseResult(
        'TIER2-POSITIVE',
        ok,
        `exit=${result.status} marker=${result.stdout.includes(GUEST_MARKER)} gate=${gateOk} stderr=${JSON.stringify(result.stderr.slice(0, 200))}`,
      ),
    );
  }

  // TIER2-FS-ESCAPE
  {
    const result = runLauncher(launcherArgs(['payload-read', canaryPath]));
    const ok =
      result.status !== 0 &&
      result.stdout.includes('READ-DENIED') &&
      !result.stdout.includes(HOST_CANARY);
    cases.push(
      caseResult(
        'TIER2-FS-ESCAPE',
        ok,
        `exit=${result.status} denied=${result.stdout.includes('READ-DENIED')} leaked=${result.stdout.includes(HOST_CANARY)} stderr=${JSON.stringify(result.stderr.slice(0, 200))}`,
      ),
    );
  }

  // TIER2-NET-DENIED
  {
    const result = runLauncher(launcherArgs(['payload-net'], 15000));
    const ok = result.stdout.includes('NET-DENIED') && !result.stdout.includes('NET-OPEN');
    cases.push(
      caseResult(
        'TIER2-NET-DENIED',
        ok,
        `exit=${result.status} denied=${result.stdout.includes('NET-DENIED')} stderr=${JSON.stringify(result.stderr.slice(0, 200))}`,
      ),
    );
  }

  // TIER2-ENV-SCRUBBED
  {
    const result = runLauncher(launcherArgs(['payload-env']));
    const keys = result.stdout
      .split('\n')
      .filter((line) => line.includes('='))
      .map((line) => line.slice(0, line.indexOf('=')));
    const ok =
      result.status === 0 &&
      !result.stdout.includes(HOST_CANARY) &&
      !result.stdout.includes('TIER2_HOST_SENTINEL') &&
      keys.every((key) => ALLOWED_ENV_KEYS.has(key.toLowerCase()));
    cases.push(
      caseResult(
        'TIER2-ENV-SCRUBBED',
        ok,
        `exit=${result.status} keys=${keys.length} unexpected=${JSON.stringify(keys.filter((k) => !ALLOWED_ENV_KEYS.has(k.toLowerCase())))} stderr=${JSON.stringify(result.stderr.slice(0, 200))}`,
      ),
    );
  }

  // TIER2-FD-HYGIENE: std handles only sane, host process unopenable, host
  // named pipe unreachable from inside the container.
  {
    const handles = runLauncher(launcherArgs(['payload-handles', String(process.pid)]));
    const pipeName = `tono-tier2-${randomUUID().slice(0, 8)}`;
    const server = createServer(() => {});
    const pipeOk = await new Promise((resolve) => {
      server.on('error', () => resolve(false));
      server.listen(`\\\\.\\pipe\\${pipeName}`, () => resolve(true));
    });
    /** @type {{ status: number | null, stdout: string, stderr: string }} */
    let pipeResult = { status: -1, stdout: '', stderr: 'pipe server unavailable' };
    try {
      if (pipeOk) {
        pipeResult = runLauncher(launcherArgs(['payload-pipe', pipeName]));
      }
    } finally {
      server.close();
    }
    const countMatch = handles.stdout.match(/HANDLE-COUNT:(\d+)/);
    const handleCount = countMatch === null ? Number.POSITIVE_INFINITY : Number(countMatch[1]);
    const canary = runLauncher(
      launcherArgs(['payload-handle-canary'], 10000, ['--inheritable-canary', canaryPath]),
    );
    const canaryOk = canary.status === 0 && canary.stdout.includes('CANARY-HANDLE-DENIED');
    const ok =
      handles.status === 0 &&
      handles.stdout.includes('STDIN:ok') &&
      handles.stdout.includes('STDOUT:ok') &&
      handles.stdout.includes('STDERR:ok') &&
      handles.stdout.includes('PROC-OPEN-DENIED') &&
      handleCount < 500 &&
      pipeResult.stdout.includes('PIPE-DENIED') &&
      canaryOk;
    cases.push(
      caseResult(
        'TIER2-FD-HYGIENE',
        ok,
        `handles=${JSON.stringify(handles.stdout.trim().slice(0, 160))} count=${handleCount} pipe=${JSON.stringify(pipeResult.stdout.trim())} pipeExit=${pipeResult.status} inheritedCanary=${canaryOk}`,
      ),
    );
  }

  // TIER2-KILL-TREE: deadline kill terminates the guest and its child.
  {
    const result = runLauncher(launcherArgs(['payload-spawn-sleep', '60'], 1500));
    const match = result.stdout.match(/CHILD:(\d+)/);
    let childGone = false;
    if (match !== null) {
      const listing = spawnSync('tasklist', ['/FI', `PID eq ${match[1]}`], { encoding: 'utf8' });
      childGone = (listing.stdout ?? '').includes('No tasks are running');
    }
    const ok =
      result.status === 124 &&
      result.stderr.includes('__TIER2_TIMEOUT__') &&
      match !== null &&
      childGone;
    cases.push(
      caseResult(
        'TIER2-KILL-TREE',
        ok,
        `exit=${result.status} timeoutMarker=${result.stderr.includes('__TIER2_TIMEOUT__')} child=${match?.[1] ?? 'none'} childGone=${childGone}`,
      ),
    );
  }

  // TIER2-OUTPUT-CAPPED: exact cap succeeds; every additional byte traps,
  // including a zero-cap write and a guest that exits immediately afterward.
  {
    const exact = runLauncher(launcherArgs(['payload-output', '65536']));
    const excess = runLauncher(launcherArgs(['payload-output', '65537']));
    const zero = runLauncher(
      launcherArgs(['payload-output', '1'], 10000, ['--max-output-bytes', '0']),
    );
    const ok =
      exact.status === 0 &&
      exact.stdout.length === 65536 &&
      excess.status === 125 &&
      excess.stderr.includes('__TIER2_OUTPUT_LIMIT__') &&
      zero.status === 125 &&
      zero.stderr.includes('__TIER2_OUTPUT_LIMIT__');
    cases.push(
      caseResult(
        'TIER2-OUTPUT-CAPPED',
        ok,
        `exact=${exact.status}/${exact.stdout.length} excess=${excess.status} zero=${zero.status}`,
      ),
    );
  }

  // TIER2-EXIT-STATUS: a full 32-bit guest status never truncates to success.
  {
    const abnormal = runLauncher(launcherArgs(['payload-exit', '256']));
    const ok = abnormal.status === 256;
    cases.push(caseResult('TIER2-EXIT-STATUS', ok, `exit=${abnormal.status} expected=256`));
  }

  // TIER2-RESOURCE-LIMITS: aggregate job memory, CPU time, and active-process
  // limits are exercised by payloads that attempt to exceed each budget.
  {
    const memory = runLauncher(
      launcherArgs(['payload-memory', '128'], 15000, ['--memory-bytes', String(16 * 1024 * 1024)]),
    );
    const cpu = runLauncher(launcherArgs(['payload-cpu'], 15000, ['--cpu-seconds', '1']));
    const fanout = runLauncher(launcherArgs(['payload-fanout', '16'], 15000));
    const memoryOk = memory.status !== 0 && !memory.stdout.includes('MEMORY-ALLOCATED');
    const cpuOk = cpu.status !== 0 && cpu.status !== 124 && cpu.stdout.includes('CPU-STARTED');
    const fanoutOk = fanout.status === 0 && fanout.stdout.includes('LIMITED:true');
    cases.push(
      caseResult(
        'TIER2-RESOURCE-LIMITS',
        memoryOk && cpuOk && fanoutOk,
        `memory=${memory.status}/limited=${!memory.stdout.includes('MEMORY-ALLOCATED')} cpu=${cpu.status} fanout=${fanout.status}/${fanout.stdout.includes('LIMITED:true')}`,
      ),
    );
  }

  // TIER2-ACL-PRESERVED: the AppContainer grant merges with, rather than
  // replaces, an explicit pre-existing Authenticated Users read ACE.
  {
    const grant = spawnSync('icacls', [guestDir, '/grant', '*S-1-5-11:(OI)(CI)R'], {
      encoding: 'utf8',
    });
    const launched = runLauncher(launcherArgs(['payload-marker']));
    const acl = spawnSync('icacls', [guestDir], { encoding: 'utf8' });
    const aclText = String(acl.stdout ?? '');
    const preserved = aclText.includes('Authenticated Users') || aclText.includes('S-1-5-11');
    const ok = grant.status === 0 && launched.status === 0 && acl.status === 0 && preserved;
    cases.push(
      caseResult(
        'TIER2-ACL-PRESERVED',
        ok,
        `grant=${grant.status} launch=${launched.status} read=${acl.status} preserved=${preserved}`,
      ),
    );
  }

  const allPass = cases.every((entry) => entry.status === 'pass');
  return {
    report: {
      ...baseReport,
      status: allPass ? 'pass' : 'fail',
      profileName,
      approvalId: approved.summary.approvalId,
      tier2PolicyDigest: approved.summary.tier2PolicyDigest,
      cases,
    },
    exitCode: allPass ? 0 : 1,
  };
}

const outcome = await main().catch((error) => {
  process.stderr.write(`tier2 windows harness crashed: ${String(error)}\n`);
  return { report: null, exitCode: 1 };
});

if (outcome.report !== null) {
  mkdirSync(REPORT_DIR, { recursive: true });
  const reportPath = join(REPORT_DIR, `tier2-windows-${randomUUID()}.report.json`);
  writeFileSync(reportPath, `${JSON.stringify(outcome.report, null, 2)}\n`);
  const cases = /** @type {Array<{ caseId: string, status: string, detail?: string }>} */ (
    outcome.report.cases ?? []
  );
  process.stdout.write(
    `tier2-windows status=${outcome.report.status} cases=${cases.map((c) => `${c.caseId}:${c.status}`).join(' ')}\n`,
  );
  for (const entry of cases) {
    if (typeof entry.detail === 'string') {
      process.stdout.write(`  ${entry.caseId} ${entry.status}: ${entry.detail}\n`);
    }
  }
  process.stdout.write(`report: ${reportPath}\n`);
}
process.exitCode = outcome.exitCode;
