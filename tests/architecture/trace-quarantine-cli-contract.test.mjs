import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

const spec = readFileSync(
  new URL('../../docs/trace-quarantine-cli-spec.md', import.meta.url),
  'utf8',
);
const adr = readFileSync(
  new URL('../../docs/adr/0007-trace-and-quarantine-cli.md', import.meta.url),
  'utf8',
);
const tier2Spec = readFileSync(
  new URL('../../docs/tier2-os-sandbox-spec.md', import.meta.url),
  'utf8',
);
const tier2Adr = readFileSync(
  new URL('../../docs/adr/0005-tier2-os-sandbox-and-consent.md', import.meta.url),
  'utf8',
);
const roadmap = readFileSync(new URL('../../docs/membrane-roadmap.md', import.meta.url), 'utf8');
const architecture = readFileSync(new URL('../../ARCHITECTURE.md', import.meta.url), 'utf8');
const agents = readFileSync(new URL('../../AGENTS.md', import.meta.url), 'utf8');

test('trace CLI contract freezes both JSONL schemas without status upgrades', () => {
  assert.match(spec, /membrane trace --schema <bootstrap-trace\|host-evidence> --file <path>/);
  assert.match(spec, /src\/bootstrap\/trace\.mjs/);
  assert.match(spec, /membrane\.host\.evidence\.v1/);
  for (const eventType of [
    'host_spawn',
    'canary_import',
    'canary_factory',
    'plugin_mount',
    'adapter_import',
    'membrane_ready',
    'adapter_dispose',
    'host_ready',
    'host_tool_denied',
    'host_hook_denied',
    'ui_frame_rendered',
    'host_dispose',
  ]) {
    assert.ok(spec.includes(eventType), `trace spec missing event type ${eventType}`);
  }
  assert.match(spec, /duplicate-key-rejecting/i);
  assert.match(spec, /never\s+treated as an empty trace/);
  assert.match(spec, /no auto-detection/);
  assert.match(spec, /Read-only behavior/);
  assert.match(spec, /does not authenticate the trace/);
  assert.match(spec, /Schema-valid traces never upgrade `MI-\*` status/);
  assert.match(spec, /E_SCHEMA_INVALID/);
  assert.match(spec, /stage `rpc`/);
});

test('quarantine CLI contract freezes the separate store and exact identity', () => {
  assert.match(spec, /membrane quarantine --action quarantine/);
  assert.match(spec, /membrane quarantine --action release/);
  assert.match(spec, /membrane\.quarantine\.v1/);
  assert.match(spec, /--quarantine <path>/);
  assert.match(spec, /--reason <text>/);
  assert.match(spec, /pluginId \+ version \+ tier/);
  assert.match(spec, /entrySha256 \+ manifestSha256 \+ capabilitiesSha256/);
  assert.match(spec, /hostContracts/);
  assert.match(spec, /`approvalId` is deliberately not part of the match/);
  assert.match(spec, /frozen manifest and lockfile schemas are unchanged/);
  assert.match(spec, /is never repaired, truncated, or overwritten/);
  assert.match(spec, /serialized per resolved store path/);
  assert.match(spec, /E_INTEGRITY_MISMATCH/);
  assert.match(spec, /reason` is 1–256 characters/);
  assert.match(spec, /wrapper-configuration failure, never the absent-store empty set/);
  assert.match(spec, /crashes while holding the replacement mutex leaves the mutex in place/);
  assert.match(spec, /stale mutex does not block launch admission/);
});

test('quarantine contract freezes pre-spawn refusal and non-interference', () => {
  assert.match(spec, /before creating any guest process or emitting\s+`host_spawn`/);
  assert.match(spec, /E_GUEST_QUARANTINED/);
  assert.match(spec, /stage `policy`/);
  assert.match(spec, /absence of `host_spawn`/);
  assert.match(spec, /An absent store is an empty quarantine/);
  assert.match(spec, /malformed or unreadable existing store refuses before spawn/);
  assert.match(spec, /never signals, attaches to, or mutates\s+a running instance/);
  assert.match(spec, /can never be invoked by a guest/);
  assert.match(spec, /never modifies the lockfile or grants\s+approval/);
  assert.match(spec, /No new code or stage is\s+introduced/);
  assert.match(spec, /misconfiguration, not the absent-store empty set/);
  assert.match(spec, /never silently disables enforcement/);
});

test('trace/quarantine contract records implementation and evidence status honestly', () => {
  assert.match(spec, /implemented as CLI\/store\/launch-gate slices/);
  assert.match(spec, /no runtime quarantine enforcement/);
  assert.match(spec, /`membrane trace` is\s+implemented as a read-only strict/);
  assert.match(spec, /`membrane quarantine` is\s+implemented as a CLI\/store\/launch-gate slice/);
  assert.match(spec, /unit tests are not runtime containment/);
  assert.match(spec, /This is\s+CLI\/schema-layer evidence only/);
  assert.match(spec, /src\/membrane\/quarantine\/quarantine-store\.mjs/);
  assert.match(spec, /tests\/membrane\/cli-quarantine\.test\.mjs/);
  assert.match(spec, /tests\/membrane\/quarantine-launch-gate\.test\.mjs/);
  assert.match(spec, /tests\/architecture\/quarantine-cli-boundary\.test\.mjs/);
  assert.match(
    spec,
    /`membrane quarantine`\s+slice evidence is the CLI\/store\/launch-gate coverage in §4\.2/,
  );
  assert.equal(
    spec.includes('has not been implemented'),
    false,
    'the §4 preamble must not still describe quarantine as unimplemented',
  );
  assert.equal(
    (spec.match(/Runtime quarantine enforcement, refusal before/g) ?? []).length,
    1,
    'the §5 runtime-enforcement non-claim must appear exactly once',
  );
  assert.match(adr, /contract freeze with `membrane trace` implemented/);
  assert.match(adr, /`membrane quarantine` implemented as a CLI\/store\/launch-gate slice/);
  assert.match(adr, /docs\/trace-quarantine-cli-spec\.md/);
  assert.match(adr, /proves nothing by\s+itself/);
  assert.match(adr, /Sole-maintainer review is not independent security approval/);
  assert.match(
    roadmap,
    /docs\/trace-quarantine-cli-spec\.md/,
    'roadmap must reference the trace/quarantine CLI spec',
  );
  assert.match(roadmap, /ADR 0007/);
  assert.match(roadmap, /`membrane trace` is now implemented/);
  assert.match(
    roadmap,
    /`membrane\s+quarantine` is now implemented as a CLI\/store\/launch-gate slice/,
  );
  assert.match(roadmap, /runtime quarantine enforcement on a specific host/);
  assert.match(
    tier2Spec,
    /docs\/trace-quarantine-cli-spec\.md/,
    'tier2 spec must reference the trace/quarantine CLI spec',
  );
  assert.match(
    tier2Spec,
    /Implementation status\s+\(2026-12-26\): `membrane trace` is\s+implemented/,
  );
  assert.match(
    tier2Spec,
    /`membrane quarantine`\s+is\s+implemented as a CLI\/store\/launch-gate slice/,
  );
  assert.match(tier2Adr, /their minimal contracts are now frozen in ADR 0007/);
  assert.match(architecture, /trace-quarantine-cli-spec\.md/);
  assert.match(architecture, /ADR 0001–0008/);
  assert.match(architecture, /0007-trace-and-quarantine-cli\.md/);
  assert.match(architecture, /membrane -- trace --schema/);
  assert.match(agents, /membrane -- trace --schema/);
  assert.match(agents, /membrane -- quarantine --action/);
  assert.match(agents, /`membrane quarantine`\s+is implemented as a CLI\/store\/launch-gate slice/);
});
