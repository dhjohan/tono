import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

const spec = readFileSync(new URL('../../docs/tier2-os-sandbox-spec.md', import.meta.url), 'utf8');
const adr = readFileSync(
  new URL('../../docs/adr/0005-tier2-os-sandbox-and-consent.md', import.meta.url),
  'utf8',
);
const threatModel = readFileSync(new URL('../../docs/threat-model.md', import.meta.url), 'utf8');
const roadmap = readFileSync(new URL('../../docs/membrane-roadmap.md', import.meta.url), 'utf8');

test('Tier 2 spec freezes the wrapper consent principal and approved identity', () => {
  assert.match(spec, /membrane approve/);
  assert.match(spec, /membrane\.lock/);
  assert.match(spec, /exact approved plugin identity/);
  assert.match(spec, /pluginId \+ version \+ tier/);
  assert.match(spec, /entrySha256 \+ manifestSha256 \+ capabilitiesSha256/);
  assert.match(spec, /hostContracts/);
  assert.match(spec, /sandbox profile/);
  assert.match(spec, /membrane\.tier2-policy-pack\.v2/);
  assert.match(spec, /before `host_spawn`/);
  assert.match(spec, /never initiates, grants, or widens approval/);
  assert.match(spec, /no per-session prompts/i);
  assert.match(spec, /no per-capability prompts/i);
});

test('Tier 2 spec pins both sandbox profiles and the Linux-first order', () => {
  assert.match(spec, /linux-bwrap-seccomp-v2/);
  assert.match(spec, /bubblewrap 0\.9\.0/);
  assert.match(spec, /0\.9\.0-1ubuntu0\.3/);
  assert.match(spec, /seccomp/);
  assert.match(spec, /windows-appcontainer-v2/);
  assert.match(spec, /AppContainer/);
  assert.match(spec, /Ubuntu 24\.04 x64/);
  assert.match(spec, /Windows 11 x64/);
  assert.match(spec, /cannot close until both retained platforms pass/);
  assert.match(adr, /bubblewrap\s+0\.9\.0/);
  assert.match(adr, /AppContainer/);
  assert.match(adr, /No generic cross-platform sandbox abstraction/);
});

test('Tier 2 evidence cases stay bound to the frozen MI-TIER cases', () => {
  for (const caseId of ['MI-TIER-001', 'MI-TIER-002', 'TM-TIER-001', 'TM-TIER-002']) {
    assert.ok(spec.includes(caseId), `Tier 2 spec missing ${caseId}`);
  }
  for (const scenarioId of [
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
    assert.ok(spec.includes(scenarioId), `Tier 2 spec missing ${scenarioId}`);
  }
  assert.match(threatModel, /TM-TIER-001/);
  assert.match(threatModel, /TM-TIER-002/);
  assert.match(threatModel, /tier2-os-sandbox-spec\.md/);
  assert.match(roadmap, /tier2-os-sandbox-spec\.md/);
});

test('Tier 2 status records harness evidence without support claims', () => {
  const agents = readFileSync(new URL('../../AGENTS.md', import.meta.url), 'utf8');
  const supported = readFileSync(
    new URL('../../docs/supported-host-targets.md', import.meta.url),
    'utf8',
  );
  assert.match(spec, /supervisorUid: 0/);
  assert.match(spec, /unprivileged Linux launch remains `not-run`/);
  assert.match(agents, /supervisorUid: 0/);
  assert.match(agents, /Tier 2 harness evidence only/);
  assert.match(threatModel, /proven for harness fixtures/);
  assert.match(threatModel, /unprivileged `not-run`/);
  assert.match(supported, /does\r?\nnot declare Tier 2 supported/);
  assert.match(roadmap, /supervisorUid: 0/);
});

test('Tier 2 spec keeps Phase D modules host-side and claims nothing runtime', () => {
  assert.match(spec, /egress-firewall/);
  assert.match(spec, /phantom-secret-proxy/);
  assert.match(spec, /ui-frame-guard/);
  assert.match(spec, /stay \*\*outside\*\* the OS/);
  assert.match(spec, /remain `not-run`/);
  assert.match(spec, /`not-run` and `unsupported` never\s+count as passes/);
  assert.match(spec, /identical manifest schema/);
});
