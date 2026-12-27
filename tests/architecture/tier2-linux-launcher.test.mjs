import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

const launcher = readFileSync(
  new URL('../../src/membrane/tier2/linux-bwrap.mjs', import.meta.url),
  'utf8',
);
const seccomp = readFileSync(
  new URL('../../src/membrane/tier2/seccomp-filter.mjs', import.meta.url),
  'utf8',
);
const harness = readFileSync(
  new URL('../../scripts/tier2/linux-evidence.mjs', import.meta.url),
  'utf8',
);
const workflow = readFileSync(
  new URL('../../.github/workflows/tier2-linux.yml', import.meta.url),
  'utf8',
);

test('the Linux Tier 2 launcher pins bubblewrap and unshares every namespace class', () => {
  assert.match(launcher, /BWRAP_PINNED_VERSION = '0\.9\.0'/);
  assert.match(launcher, /--die-with-parent/);
  assert.match(launcher, /--new-session/);
  for (const flag of [
    '--unshare-user',
    '--unshare-pid',
    '--unshare-net',
    '--unshare-ipc',
    '--unshare-uts',
  ]) {
    assert.ok(launcher.includes(flag), `launcher missing ${flag}`);
  }
  assert.match(launcher, /--clearenv/);
  assert.match(launcher, /--seccomp/);
  assert.match(launcher, /observedExit/);
});

test('the seccomp filter is default-deny and excludes namespace creation', () => {
  assert.match(seccomp, /SECCOMP_RET_ERRNO_EPERM = 0x00050001/);
  assert.match(seccomp, /SECCOMP_DATA_ARG0_LOW_OFFSET = 16/);
  assert.match(seccomp, /SECCOMP_RET_ALLOW = 0x7fff0000/);
  assert.match(seccomp, /AUDIT_ARCH_X86_64 = 0xc000003e/);
  // 272 = unshare, 308 = setns: namespace creation must stay denied.
  assert.doesNotMatch(seccomp, /^\s*272,/m);
  assert.doesNotMatch(seccomp, /^\s*308,/m);
  // 41 = socket .. 55 = getsockopt: the whole socket family must stay denied
  // (the slice-1 network boundary on the retained CI kernel).
  assert.doesNotMatch(seccomp, /^\s*41, \/\/ socket/m);
  assert.doesNotMatch(seccomp, /^\s*42, \/\/ connect/m);
  assert.doesNotMatch(seccomp, /^\s*53, \/\/ socketpair/m);
  // The network namespace is unshared AND sockets are seccomp-denied; the
  // spec records the measured AppArmor constraint on the retained kernel.
  assert.match(launcher, /'--unshare-net'/);
});

test('the Linux harness covers every normalized Tier 2 scenario and stays honest off-Linux', () => {
  for (const caseId of [
    'TIER2-CONSENT-MISSING',
    'TIER2-CONSENT-MISMATCH',
    'TIER2-QUARANTINE-DENIED',
    'TIER2-QUARANTINE-MALFORMED',
    'TIER2-QUARANTINE-RELEASED',
    'TIER2-INPROCESS',
    'TIER2-POSITIVE',
    'TIER2-FS-ESCAPE',
    'TIER2-NET-DENIED',
    'TIER2-ENV-SCRUBBED',
    'TIER2-FD-HYGIENE',
    'TIER2-KILL-TREE',
    'TIER2-SECCOMP-ACTIVE',
  ]) {
    assert.ok(harness.includes(caseId), `harness missing ${caseId}`);
  }
  assert.match(harness, /status: 'unsupported'/);
  assert.match(harness, /supervisorUid/);
  assert.match(workflow, /bubblewrap 0\.9\.0/);
  assert.match(workflow, /sudo -n .*linux-evidence\.mjs/);
});
