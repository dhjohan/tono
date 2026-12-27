import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

const launcher = readFileSync(
  new URL('../../runtime/tier2-appcontainer/src/main.rs', import.meta.url),
  'utf8',
);
const harness = readFileSync(
  new URL('../../scripts/tier2/windows-evidence.mjs', import.meta.url),
  'utf8',
);
const workflow = readFileSync(
  new URL('../../.github/workflows/tier2-windows.yml', import.meta.url),
  'utf8',
);
const cargoToml = readFileSync(
  new URL('../../runtime/tier2-appcontainer/Cargo.toml', import.meta.url),
  'utf8',
);

test('the Windows Tier 2 launcher is a dependency-free AppContainer boundary', () => {
  assert.match(launcher, /CreateAppContainerProfile/);
  assert.match(launcher, /PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES/);
  assert.match(launcher, /CreateJobObjectW/);
  assert.match(launcher, /JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE/);
  assert.match(launcher, /PROC_THREAD_ATTRIBUTE_JOB_LIST/);
  assert.match(launcher, /PROC_THREAD_ATTRIBUTE_HANDLE_LIST/);
  assert.match(launcher, /GetNamedSecurityInfoW/);
  assert.match(launcher, /scrub_own_environment/);
  assert.match(launcher, /SYSTEM_ENV_KEYS/);
  assert.match(launcher, /TIER2_HOST_SENTINEL/);
  assert.match(launcher, /DeleteAppContainerProfile/);
  assert.match(launcher, /JOB_OBJECT_EXTENDED_LIMIT_INFORMATION/);
  assert.match(launcher, /HRESULT_ALREADY_EXISTS/);
  assert.match(launcher, /profileDeleted/);
  assert.match(harness, /TIER2-PROFILE-CLEANUP/);
  assert.match(harness, /profileDeleted/);
  // No fetched dependency: the crate binds OS APIs directly.
  assert.doesNotMatch(cargoToml, /^\[dependencies\]/m);
  assert.doesNotMatch(cargoToml, /windows\s*=/);
});

test('the Windows harness covers every normalized Tier 2 scenario', () => {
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
    'TIER2-PROFILE-CLEANUP',
  ]) {
    assert.ok(harness.includes(caseId), `harness missing ${caseId}`);
  }
  assert.match(harness, /status: 'unsupported'/);
  assert.match(
    workflow,
    /cargo build --locked --manifest-path runtime\/tier2-appcontainer\/Cargo\.toml/,
  );
  assert.match(workflow, /tier2:windows/);
  assert.match(workflow, /1\.100\.1/);
});
