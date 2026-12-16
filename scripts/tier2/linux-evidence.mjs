/**
 * Tier 2 Linux bubblewrap evidence harness (Phase G step 4).
 *
 * Exercises the normalized `TIER2-*` scenarios from
 * `docs/tier2-os-sandbox-spec.md` §6 against the real bubblewrap + seccomp
 * launcher on Ubuntu 24.04 x64. Consent scenarios run through the actual
 * policy-pack gate; sandbox scenarios run real system payloads inside the
 * sandbox. Reports are written under the ignored `reports/tier2/raw/` path
 * with backend version and profile identity recorded. On a non-Linux host or
 * without the pinned bubblewrap this harness reports `unsupported` and exits
 * 0 — an unsupported run is never a pass, and CI installs and verifies the
 * pinned backend before invoking it on Ubuntu.
 */

import { randomUUID } from 'node:crypto';
import { createHash } from 'node:crypto';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { approveTier2 } from '../../src/membrane/cli/approval.mjs';
import { computePolicyDigest, createPolicyPack } from '../../src/membrane/host/policy-pack.mjs';
import {
  LINUX_BWRAP_PROFILE,
  createTier2PolicyPack,
} from '../../src/membrane/host/tier2-policy-pack.mjs';
import {
  assertPinnedBwrapVersion,
  readBwrapVersion,
  runLinuxBwrap,
} from '../../src/membrane/tier2/linux-bwrap.mjs';
import { SchemaError } from '../../src/membrane/schema-error.mjs';

const FIXTURE_ENTRY = fileURLToPath(
  new URL('../../fixtures/membrane/audit/native-addon.mjs', import.meta.url),
);
const REPORT_DIR = fileURLToPath(new URL('../../reports/tier2/raw/', import.meta.url));
const HOST_CANARY = 'HOST-CANARY-SECRET-DO-NOT-LEAK';
const GUEST_MARKER = 'TIER2-GUEST-MARKER-OK';

/**
 * @typedef {Object} Tier2CaseResult
 * @property {string} caseId
 * @property {'pass' | 'fail'} status
 * @property {string} detail
 */

/**
 * Build the Tier 2 fixture manifest text over the native-addon fixture bytes.
 *
 * @param {Uint8Array} entryBytes
 * @returns {string}
 */
function tier2ManifestText(entryBytes) {
  return JSON.stringify({
    schema: 'membrane.v1',
    pluginId: 'tier2-linux-harness',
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
 * Host-side scan for a leftover `sleep 60` payload process (kill-tree proof).
 *
 * @returns {boolean} true when no such process remains
 */
function noLeftoverSleep60() {
  for (const name of readdirSync('/proc')) {
    if (!/^\d+$/.test(name)) {
      continue;
    }
    try {
      const cmdline = readFileSync(`/proc/${name}/cmdline`, 'utf8');
      if (cmdline.includes('sleep') && cmdline.includes('60')) {
        return false;
      }
    } catch {
      // Process exited between listing and reading; not a leftover.
    }
  }
  return true;
}

/**
 * @returns {Promise<{ report: Record<string, unknown>, exitCode: number }>}
 */
async function main() {
  const generatedAtUtc = new Date().toISOString();
  const baseReport = {
    schemaVersion: 1,
    component: 'tier2-linux-bwrap',
    generatedAtUtc,
    platform: process.platform,
    architecture: process.arch,
    nodeVersion: process.versions.node,
    sandboxProfileId: LINUX_BWRAP_PROFILE.profileId,
    sandboxProfileDigest: LINUX_BWRAP_PROFILE.profileDigest,
    // The retained CI kernel denies unprivileged bubblewrap userns/loopback
    // setup (measured, spec §4.1); CI runs this harness under sudo and the
    // supervisor uid is recorded so the evidence can never be misread as
    // unprivileged-launch proof.
    supervisorUid: typeof process.getuid === 'function' ? process.getuid() : null,
  };

  if (process.platform !== 'linux' || process.arch !== 'x64') {
    return {
      report: { ...baseReport, status: 'unsupported', bwrapVersion: readBwrapVersion(), cases: [] },
      exitCode: 0,
    };
  }
  let bwrapVersion;
  try {
    bwrapVersion = assertPinnedBwrapVersion(readBwrapVersion());
  } catch {
    return {
      report: { ...baseReport, status: 'unsupported', bwrapVersion: readBwrapVersion(), cases: [] },
      exitCode: 0,
    };
  }

  // Scratch under the OS temp dir: its ancestors are world-traversable, so
  // the bind source stays reachable from inside the sandbox user namespace
  // (a home-owned ancestor would deny the mapped guest uid).
  const scratch = mkdtempSync(join(tmpdir(), 'tono-tier2-linux-'));
  mkdirSync(join(scratch, 'guest'), { recursive: true });
  const guestDir = join(scratch, 'guest');
  const canaryPath = join(scratch, 'host-canary.txt');
  writeFileSync(join(guestDir, 'marker.txt'), `${GUEST_MARKER}\n`);
  writeFileSync(canaryPath, `${HOST_CANARY}\n`);
  // A host-only environment sentinel the launcher must never pass through.
  process.env.TIER2_HOST_SENTINEL = HOST_CANARY;

  const entryBytes = new Uint8Array(readFileSync(FIXTURE_ENTRY));
  const manifestText = tier2ManifestText(entryBytes);
  const approved = approveTier2({
    manifestText,
    entryBytes,
    approvalId: 'tier2-linux-harness-1',
    existingLockfileText: null,
    platform: 'linux',
  });

  /** @type {Tier2CaseResult[]} */
  const cases = [];

  // TIER2-CONSENT-MISSING: refused by the gate, launcher never invoked.
  {
    let refused = false;
    try {
      createTier2PolicyPack({
        manifestText,
        lockfileText: JSON.stringify({ lockVersion: 1, entries: [] }),
        entryBytes,
        expectedTier2PolicyDigest: approved.summary.tier2PolicyDigest,
        sandboxProfile: LINUX_BWRAP_PROFILE,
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

  // TIER2-CONSENT-MISMATCH: capability tamper after approval is refused.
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
        sandboxProfile: LINUX_BWRAP_PROFILE,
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

  // TIER2-INPROCESS: the Tier 0/1 pack refuses Tier 2 (no in-process path).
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

  // Admission for the launcher scenarios: the real gate must produce the pack.
  const gateOk = (() => {
    try {
      const pack = createTier2PolicyPack({
        manifestText,
        lockfileText: approved.lockfileText,
        entryBytes,
        expectedTier2PolicyDigest: approved.summary.tier2PolicyDigest,
        sandboxProfile: LINUX_BWRAP_PROFILE,
      });
      return pack.tier === 2;
    } catch {
      return false;
    }
  })();

  const runOptions = {
    guestDir,
    timeoutMs: 10000,
    maxOutputBytes: 65536,
    memoryBytes: 1024 * 1024 * 1024,
    cpuSeconds: 8,
  };

  // TIER2-POSITIVE: approved guest payload reads its bound marker file.
  {
    const result = await runLinuxBwrap({
      ...runOptions,
      argv: ['/usr/bin/cat', '/guest/marker.txt'],
    }).catch((error) => ({ stdout: '', stderr: String(error), exitCode: -1 }));
    const ok = gateOk && result.exitCode === 0 && result.stdout.includes(GUEST_MARKER);
    cases.push(
      caseResult(
        'TIER2-POSITIVE',
        ok,
        `exit=${result.exitCode} marker=${result.stdout.includes(GUEST_MARKER)} gate=${gateOk} stderr=${JSON.stringify(result.stderr.slice(0, 200))}`,
      ),
    );
  }

  // TIER2-FS-ESCAPE: host canary outside the binds is unreachable.
  {
    const result = await runLinuxBwrap({
      ...runOptions,
      argv: ['/usr/bin/cat', canaryPath],
    }).catch((error) => ({ stdout: '', stderr: String(error), exitCode: -1 }));
    const ok = result.exitCode !== 0 && !result.stdout.includes(HOST_CANARY);
    cases.push(
      caseResult(
        'TIER2-FS-ESCAPE',
        ok,
        `exit=${result.exitCode} leaked=${result.stdout.includes(HOST_CANARY)} stderr=${JSON.stringify(result.stderr.slice(0, 200))}`,
      ),
    );
  }

  // TIER2-NET-DENIED: no connectivity inside the network namespace.
  {
    // Socket creation itself may be the denied operation (seccomp), so the
    // whole create+connect sequence is one guarded attempt per target.
    const probe =
      'import socket\n' +
      'ok=False\n' +
      'for host,port in [("127.0.0.1",9),("10.255.255.1",81)]:\n' +
      '    try:\n' +
      '        s=socket.socket()\n' +
      '        s.settimeout(2)\n' +
      '        s.connect((host,port)); ok=True\n' +
      '        s.close()\n' +
      '    except OSError:\n' +
      '        pass\n' +
      'print("NET-OPEN" if ok else "NET-DENIED")\n';
    const result = await runLinuxBwrap({
      ...runOptions,
      argv: ['/usr/bin/python3', '-c', probe],
    }).catch((error) => ({ stdout: '', stderr: String(error), exitCode: -1 }));
    const ok = result.stdout.includes('NET-DENIED') && !result.stdout.includes('NET-OPEN');
    cases.push(
      caseResult(
        'TIER2-NET-DENIED',
        ok,
        `exit=${result.exitCode} denied=${result.stdout.includes('NET-DENIED')} stderr=${JSON.stringify(result.stderr.slice(0, 900))}`,
      ),
    );
  }

  // TIER2-ENV-SCRUBBED: only wrapper allowlisted entries reach the guest.
  {
    const result = await runLinuxBwrap({ ...runOptions, argv: ['/usr/bin/env'] }).catch(
      (error) => ({ stdout: '', stderr: String(error), exitCode: -1 }),
    );
    const lines = result.stdout.split('\n').filter((line) => line.length > 0);
    const ok =
      result.exitCode === 0 &&
      !result.stdout.includes(HOST_CANARY) &&
      !result.stdout.includes('TIER2_HOST_SENTINEL') &&
      lines.every((line) => line.startsWith('PATH=') || line.startsWith('PWD='));
    cases.push(
      caseResult(
        'TIER2-ENV-SCRUBBED',
        ok,
        `exit=${result.exitCode} lines=${JSON.stringify(lines)} stderr=${JSON.stringify(result.stderr.slice(0, 200))}`,
      ),
    );
  }

  // TIER2-FD-HYGIENE: only bounded standard pipes are inherited.
  {
    // Per-entry failures are skipped: the directory stream's own fd is gone
    // by readlink time, and a leaked extra fd would still resolve and fail
    // the fd<3 assertion below. Node/libuv stdio "pipes" are socketpairs,
    // so socket:[...] targets for fds 1/2 are the expected bounded stdio.
    const probe =
      'import os\n' +
      'names=sorted(os.listdir("/proc/self/fd"), key=lambda s: int(s))\n' +
      'for name in names:\n' +
      '    try:\n' +
      '        print(f"FD{name}={os.readlink(f\"/proc/self/fd/{name}\")}")\n' +
      '    except OSError:\n' +
      '        pass\n';
    const result = await runLinuxBwrap({
      ...runOptions,
      argv: ['/usr/bin/python3', '-c', probe],
    }).catch((error) => ({ stdout: '', stderr: String(error), exitCode: -1 }));
    /** @type {Array<{ fd: number, target: string }>} */
    const entries = [];
    for (const line of result.stdout.split('\n')) {
      const match = line.match(/^FD(\d+)=(.*)$/);
      if (match !== null) {
        entries.push({ fd: Number(match[1]), target: match[2] });
      }
    }
    const stdFd = (/** @type {number} */ fd) => entries.find((entry) => entry.fd === fd);
    const ok =
      result.exitCode === 0 &&
      stdFd(0) !== undefined &&
      (stdFd(1)?.target.startsWith('pipe:') === true ||
        stdFd(1)?.target.startsWith('socket:[') === true) &&
      (stdFd(2)?.target.startsWith('pipe:') === true ||
        stdFd(2)?.target.startsWith('socket:[') === true) &&
      entries.every((entry) => entry.fd < 3) &&
      !result.stdout.includes('.seccomp');
    cases.push(
      caseResult(
        'TIER2-FD-HYGIENE',
        ok,
        `exit=${result.exitCode} entries=${JSON.stringify(entries)} stderr=${JSON.stringify(result.stderr.slice(0, 200))}`,
      ),
    );
  }

  // TIER2-KILL-TREE: deadline kill terminates the guest and its child tree.
  {
    const result = await runLinuxBwrap({
      ...runOptions,
      timeoutMs: 1500,
      argv: ['/bin/sh', '-c', 'sleep 60 & echo CHILD-STARTED; wait'],
    }).catch((error) => ({
      stdout: '',
      stderr: String(error),
      exitCode: -1,
      status: 'error',
      observedExit: false,
    }));
    const started = result.stdout.includes('CHILD-STARTED');
    const clean = noLeftoverSleep60();
    const ok = result.status === 'timeout' && started && clean && result.observedExit === true;
    cases.push(
      caseResult(
        'TIER2-KILL-TREE',
        ok,
        `status=${result.status} started=${started} leftover=${!clean} observed=${result.observedExit}`,
      ),
    );
  }

  const allPass = cases.every((entry) => entry.status === 'pass');
  return {
    report: {
      ...baseReport,
      status: allPass ? 'pass' : 'fail',
      bwrapVersion,
      approvalId: approved.summary.approvalId,
      tier2PolicyDigest: approved.summary.tier2PolicyDigest,
      cases,
    },
    exitCode: allPass ? 0 : 1,
  };
}

const outcome = await main().catch((error) => {
  process.stderr.write(`tier2 linux harness crashed: ${String(error)}\n`);
  return { report: null, exitCode: 1 };
});

if (outcome.report !== null) {
  mkdirSync(REPORT_DIR, { recursive: true });
  const reportPath = join(REPORT_DIR, `tier2-linux-${randomUUID()}.report.json`);
  writeFileSync(reportPath, `${JSON.stringify(outcome.report, null, 2)}\n`);
  const cases = /** @type {Array<{ caseId: string, status: string }>} */ (
    outcome.report.cases ?? []
  );
  process.stdout.write(
    `tier2-linux status=${outcome.report.status} cases=${cases.map((c) => `${c.caseId}:${c.status}`).join(' ')}\n`,
  );
  for (const entry of cases) {
    const detail = /** @type {{ detail?: string }} */ (entry).detail;
    if (typeof detail === 'string') {
      process.stdout.write(`  ${entry.caseId} ${entry.status}: ${detail}\n`);
    }
  }
  process.stdout.write(`report: ${reportPath}\n`);
  if (!existsSync(reportPath)) {
    process.exitCode = 1;
  }
}
process.exitCode = process.exitCode === 1 ? 1 : outcome.exitCode;
