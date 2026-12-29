# Trace and quarantine CLI specification

- Status: Frozen Phase G contract; `membrane trace` and `membrane quarantine` implemented as CLI/store/launch-gate slices; the quarantine gate is mandatory on both wired Tier 2 launchers and its pre-spawn refusal is proven on the two retained Tier 2 harnesses (2026-12-27); the Tier 0/1 managed host-adapter launch path now consults the same gate (2026-12-28) and its real-pi `PI-HOST-ADAPTER-QUARANTINE` CI case is wired to both retained workflows and passes on the retained targets/backends (2026-12-29, §4.4); enforcement on any other host/platform/launcher/Tier 2 backend remains `not-run`
- Date: 2026-12-26
- Roadmap: `docs/membrane-roadmap.md` Phase G
- Decision: `docs/adr/0007-trace-and-quarantine-cli.md`
- Companion documents: `docs/tier2-os-sandbox-spec.md`,
  `docs/host-policy-spec.md`, `docs/host-adapter-spec.md`,
  `docs/bootstrap-verification-contract.md`, `docs/capability-lock-format.md`,
  `docs/capability-manifest-spec.md`, `docs/threat-model.md`

This specification freezes the minimal contracts for `membrane trace` and
`membrane quarantine`. It implements nothing by itself. Implementation status
(2026-12-26): `membrane trace` is implemented as a read-only strict
validator/summarizer with CLI/schema-layer tests only. `membrane quarantine` is
implemented as a CLI/store/launch-gate slice (pure store schema/matching, atomic
serialized replacement, the two CLI actions, and a pre-spawn gate on the wired
Tier 2 launchers) with automated unit/process and spawn-recorder coverage.
Implementation status (2026-12-27): the quarantine gate is mandatory on both
wired Tier 2 launchers (a required absolute wrapper-owned `quarantinePath`; the
gate cannot be skipped) and target-specific pre-spawn refusal evidence is
recorded in §4.3 for the two retained Tier 2 harnesses (Ubuntu 24.04 x64
under `sudo` and Windows Server 2025 x64). Implementation status (2026-12-28):
the same durable quarantine admission gate now covers Tier 0/1 managed
host-adapter launches (`createProtectedPlan` requires an absolute wrapper-owned
`quarantinePath` when a policy pack is supplied and consults the gate after pack
admission before run-root creation or `host_spawn`; `loadAdapterConfig` requires
the closed `TONO_QUARANTINE_FILE` value and re-checks the store before backend
creation). The real-pi `PI-HOST-ADAPTER-QUARANTINE` CI case is wired into both
retained workflows and its target-specific host-adapter evidence passes on the
retained targets/backends (2026-12-29, §4.4). Beyond those two Tier 2 harnesses
and the fixture-scoped Tier 0/1 host-adapter evidence in §4.4, no runtime quarantine enforcement
claim is made; `not-run` and `unsupported` remain never
passes. No trace authenticity or evidence-status upgrade is claimed.

## 1. Shared CLI conventions

Both commands extend the existing `membrane` CLI (`scripts/cli/membrane.mjs`,
`npm run membrane -- ...`) as thin argv/file adapters over pure text/bytes cores
under `src/membrane/cli/`. They keep the conventions established by `membrane
approve` and `membrane inspect` (`docs/tier2-os-sandbox-spec.md` §7):

- Flags are `--name value` pairs. Unknown, missing, or duplicated flags, an
  unknown action or schema name, and a missing required value are usage errors:
  plain-text usage on stderr, exit code `2`, no stdout summary, and no file
  writes.
- Validation and ingestion failures emit one structured `schema-fail` JSON object
  on stderr and exit code `1`, with no stdout summary and no partial write:

  ```json
  {
    "membrane": "schema-fail",
    "code": "E_SCHEMA_INVALID",
    "stage": "rpc",
    "expected": "<expected condition>",
    "actual": "<bounded structural condition>"
  }
  ```

  Only the frozen schema-error codes and stages are used; no new code or stage is
  introduced. `expected` names the condition, and `actual` is a bounded structural
  description (such as a line number or type name) that never echoes raw record
  content, guest payloads, secrets, environment values, or host absolute paths.

- Successful runs print a single JSON summary on stdout with the closed key set
  defined for that command and exit code `0`.
- Commands are operator actions run from a trusted local tool. They never connect
  to a socket or network, never listen for requests, never spawn a guest or host
  process, never load or execute guest code, and can never be invoked by a guest.
  CLI paths are operator-supplied arguments; trusted launchers receive the
  quarantine store path as wrapper-owned configuration.
- A CLI summary is not an evidence report. Neither command has a `status` field
  and neither can change, create, or upgrade an evidence status; `not-run` and
  `unsupported` remain never passes.

## 2. `membrane trace`

### 2.1 Command

```text
membrane trace --schema <bootstrap-trace|host-evidence> --file <path>
```

- `--schema` is required exactly once and accepts only the closed values
  `bootstrap-trace` and `host-evidence`. Each value selects one existing
  wrapper-owned strict JSONL trace schema; the CLI performs no auto-detection and
  no schema migration.
- `--file` is required exactly once and must name an existing, readable regular
  file. A missing, unreadable, or non-regular path is a failure and is never
  treated as an empty trace.
- `--schema bootstrap-trace` validates every line as a bootstrap trace record
  (`src/bootstrap/trace.mjs`: the closed record fields and the seven event types
  `host_spawn`, `canary_import`, `canary_factory`, `plugin_mount`, `adapter_import`,
  `membrane_ready`, `adapter_dispose`).
- `--schema host-evidence` validates every line as a
  `membrane.host.evidence.v1` record (`src/membrane/host/host-evidence.mjs`: the
  closed record shapes and the five event types `host_ready`, `host_tool_denied`,
  `host_hook_denied`, `ui_frame_rendered`, `host_dispose`).

### 2.2 Validation semantics

- The existing strict validators are reused unchanged: duplicate-key-rejecting
  strict JSON ingestion per line, the same closed key sets and field grammars, and
  the same event vocabularies. Records from the other schema, unknown events,
  unknown or missing fields, wrong types, duplicate keys, invalid digests or
  identifiers, non-JSON lines, and truncated lines all fail closed.
- Nothing is normalized, repaired, stripped, inferred, or skipped to make an
  invalid trace pass. An existing empty file parses to zero records; an absent file
  fails.
- Malformed content is reported as `E_SCHEMA_INVALID` at existing stage `rpc`
  (the stage already used by strict JSONL ingestion in both trace readers), with
  the failing line number in `expected`/`actual` as appropriate and no raw line
  content echoed.

### 2.3 Output summary

The stdout JSON object has exactly these keys:

```json
{
  "command": "trace",
  "schema": "bootstrap-trace",
  "recordCount": 7,
  "eventCounts": {
    "host_spawn": 1,
    "canary_import": 0,
    "canary_factory": 0,
    "plugin_mount": 0,
    "adapter_import": 0,
    "membrane_ready": 1,
    "adapter_dispose": 1
  }
}
```

- `command` is the literal `"trace"`; `schema` is the selected schema name.
- `recordCount` is the number of validated records.
- `eventCounts` always contains every event key of the selected schema's closed
  vocabulary, including zero counts, and every value is a non-negative integer;
  the counts sum to `recordCount`.
- The summary never contains record contents, identities, run IDs, source paths,
  PIDs, timestamps, digests, or raw lines.

### 2.4 Read-only behavior and non-claims

`membrane trace` opens the input file read-only and creates, modifies, or removes
no file; it spawns no process, opens no network connection, and changes no
approval, lockfile, or quarantine state. It validates schema conformance of
operator-supplied sanitized records only: it does not authenticate the trace's
origin, prove completeness or ordering, verify signatures or hashes, prevent a
hand-crafted file from containing permitted fields, or indicate that any case
passed. Raw traces remain gitignored; the summary is not committed evidence.

The following are outside this minimal slice and require a contract update before
being added: kernel evidence or parity report JSONL, Tier 2 report JSON, bootstrap
or kernel evidence report JSON, directory aggregation, filtering, narrative
rendering, and several files per invocation.

## 3. `membrane quarantine`

### 3.1 Store schema (`membrane.quarantine.v1`)

Quarantine state lives in a separate wrapper-owned file addressed by an explicit
operator-supplied `--quarantine <path>` path. It is not a manifest field and not a
`membrane.lock` field: the frozen manifest and lockfile schemas are unchanged
(`docs/capability-manifest-spec.md` §7, `docs/capability-lock-format.md` §3).
Launchers are configured with the exact same store path as wrapper-owned trusted
configuration; a guest or caller can never supply, read, or modify it.

The store is canonical JSON in the same canonicalization discipline as the
lockfile (sorted keys, no whitespace, trailing newline) and is ingested with the
strict duplicate-key-rejecting parser. Its top-level key set is closed:

```json
{
  "schema": "membrane.quarantine.v1",
  "entries": [
    {
      "pluginId": "tier2-cli-fixture",
      "version": "0.1.0",
      "tier": 2,
      "entrySha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      "manifestSha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      "capabilitiesSha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      "hostContracts": { "piExtensionApi": "^1.1.0" },
      "reason": "operator quarantine after incident",
      "quarantinedAtUtc": "2026-12-26T00:00:00.000Z"
    }
  ]
}
```

- `schema` must equal the literal `membrane.quarantine.v1`; any other value or a
  missing/extra top-level key is rejected.
- `entries` is an array (empty allowed). Each entry has exactly the nine closed
  keys shown; unknown or missing keys are rejected. Entries are ordered by
  `pluginId@version` using the lockfile's key grammar; duplicate content identities
  are rejected.
- `pluginId`, `version`, `tier`, the three digests, and `hostContracts` use the
  exact manifest/lock grammars and value domains (`tier` enum `0`, `1`, `2`;
  lowercase 64-character SHA-256 hex digests).
- `reason` is 1–256 characters with no line breaks or control characters; it is
  operator-supplied, never guest-derived, and stored verbatim.
- `quarantinedAtUtc` is a valid ISO-8601 date-time supplied by the wrapper clock
  when the entry is written or refreshed.
- A malformed or unreadable existing store fails closed with `E_SCHEMA_INVALID` at
  the existing stage `lockfile`; it is never repaired, truncated, or overwritten.
  An absent store is an empty quarantine set for admission and can be created by
  `--action quarantine`. A configured store path whose parent directory does not
  exist is a wrapper-configuration failure, never the absent-store empty set: the
  CLI reports it as `E_INTEGRITY_MISMATCH` at stage `lockfile` before any store
  read or write, and the launch admission gate refuses it as `E_SCHEMA_INVALID` at
  stage `lockfile` before any spawn.

### 3.2 Quarantine identity

A store entry binds one **approved content identity**, matched with the lockfile's
exact-equality rules on:

```text
pluginId + version + tier
entrySha256 + manifestSha256 + capabilitiesSha256
hostContracts
```

Every field must match exactly; there is no fuzzy matching, wildcard, suffix
match, or version range. `approvalId` is deliberately not part of the match:
`membrane approve` processes are explicit, but re-approving the same content
identity must not silently clear an operator quarantine. A changed manifest,
capability set, entry byte digest, tier, host contract, or artifact closure must
still obtain a new explicit approval, and an old quarantine entry for a different
content identity never blocks the new identity. Only `membrane quarantine --action
release` removes the matching quarantine entry; removing the lockfile entry
remains the separate revocation action (`docs/capability-lock-format.md` §7) and
does not edit or mask the quarantine store.

### 3.3 Commands

```text
membrane quarantine --action quarantine --manifest <path> --entry <path> --lock <path> --quarantine <path> --reason <text> [--artifact <path>]...
membrane quarantine --action release --manifest <path> --entry <path> --lock <path> --quarantine <path> [--artifact <path>]...
```

- `--action` is required exactly once and accepts only `quarantine` or `release`.
- `--manifest`, `--entry`, `--lock`, and `--quarantine` are required exactly once
  each; `--artifact` is repeatable; `--reason` is required exactly once for
  `--action quarantine` and forbidden for `--action release`. Unknown or duplicate
  flags are usage errors.
- Both actions first run the same read-only Tier 2 preflight as `membrane inspect`
  (strict manifest and lock ingestion, exact manifest–lock match, entry byte
  digest, explicit artifact closure, static audit, tier classification, sandbox
  profile selection, and Tier 2 policy digest inputs; `docs/tier2-os-sandbox-spec.md`
  §3, §7). Any missing, mismatched, revoked, unapproved, or non-Tier 2 identity
  fails closed with the existing structured errors before the store is read or
  written. The minimal quarantine slice therefore covers the exact Tier 2 approved
  identities the existing CLI validates; the store schema is tier-neutral and
  later tiers follow the same exact identity rules when their approval CLI and
  admission paths gain them.
- `--action quarantine` reads and validates the existing store (or starts with an
  empty store when absent), upserts exactly one entry for the validated content
  identity (replacing an existing entry for that identity with the new reason and
  timestamp and preserving every other entry), and atomically replaces the store.
  An absent store is created by this action.
- `--action release` requires an existing valid store containing an exact matching
  entry; absent store, malformed store, or no matching entry fails closed with no
  write (`E_SCHEMA_INVALID` at stage `lockfile` for malformed store,
  `E_INTEGRITY_MISMATCH` at stage `lockfile` for an absent store or missing entry).
  It removes exactly that entry, preserves all others, writes the canonical store
  (including a valid zero-entry store), and never modifies the lockfile or grants
  approval.
- Replacement is serialized per resolved store path and uses the same
  crash-consistent recipe as approval replacement (`docs/tier2-os-sandbox-spec.md`
  §7): a unique wrapper-created temporary directory next to the store path, fsync
  of the replacement file, atomic rename into place, and POSIX directory fsync of
  the containing directory; Windows has the recorded metadata-journaling
  limitation. A pre-positioned quarantine mutex/symlink fails closed and is never
  followed, truncated, or removed by the failing process. A failure at any step
  leaves the previous store intact and never reports success. A process that
  crashes while holding the replacement mutex leaves the mutex in place: later CLI
  store mutations fail closed after the wait budget rather than removing a mutex
  they do not own, and an operator must remove the stale mutex to resume
  mutations. The launch gate reads the store read-only and never takes the mutex,
  so a stale mutex does not block launch admission.
- Success prints a closed JSON summary and exits `0`:

  ```json
  {
    "command": "quarantine",
    "action": "quarantine",
    "pluginId": "tier2-cli-fixture",
    "version": "0.1.0",
    "tier": 2,
    "entrySha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    "manifestSha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    "capabilitiesSha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    "quarantineEntryCount": 1
  }
  ```

  The keys are exactly `command`, `action`, `pluginId`, `version`, `tier`,
  `entrySha256`, `manifestSha256`, `capabilitiesSha256`, and
  `quarantineEntryCount`; `action` echoes the selected action and the summary never
  includes the reason, timestamp, artifacts, or other stored entries.

### 3.4 Launch admission effect

Every wrapper-owned managed launch path that accepts an approved `membrane.lock`
entry consults the wrapper-configured quarantine store after approval, identity,
closure, and profile validation and before creating any guest process or emitting
`host_spawn`:

- If a valid store entry matches the approved content identity by the exact rules
  of §3.2, admission refuses fail-closed with the already-frozen
  `E_GUEST_QUARANTINED` code at stage `policy`, using the host-policy decision
  record discipline (`docs/host-policy-spec.md` §6, §10). No new code or stage is
  introduced. The refusal is a host policy block: it is not a capability denial,
  not a schema validation error, not guest-visible, and never retryable. Launch
  evidence for a refused case must prove the absence of `host_spawn`, matching the
  bootstrap rejection rule.
- A malformed or unreadable existing store refuses before spawn with
  `E_SCHEMA_INVALID` at stage `lockfile`. An absent store is an empty quarantine
  set and admission proceeds through the normal approval checks; a missing or
  mismatched lock entry still refuses under `docs/tier2-os-sandbox-spec.md` §2.3
  even when no quarantine entry exists. A store path whose parent directory does
  not exist is a misconfiguration, not the absent-store empty set: the gate
  refuses it with `E_SCHEMA_INVALID` at stage `lockfile` before any spawn, so a
  misconfigured path never silently disables enforcement.
- Quarantine matching is per content identity: one plugin's quarantine never
  blocks another plugin, and an unmatched identity proceeds only after all other
  approval checks pass.
- The CLI is an offline operator action: it never signals, attaches to, or mutates
  a running instance, and it does not replace the in-memory per-instance breaker
  quarantine of ADR 0006 (`E_GUEST_QUARANTINED` / scope `ui.quarantine`). The
  durable store applies at the next admission. Installing the CLI, creating an
  empty store, removing a lock entry, or running `membrane approve` never lifts a
  quarantine; only an explicit `--action release` does.

On the Tier 0/1 managed host-adapter path the same gate is enforced twice. `createProtectedPlan`
requires an absolute wrapper-owned `quarantinePath` when a policy pack is supplied and refuses an
exact content-identity match or a malformed/missing-parent store after pack admission and before
creating any run-root artifact or emitting `host_spawn`. The wrapper passes that path to the
adapter as the closed `TONO_QUARANTINE_FILE` environment value, and `loadAdapterConfig` requires a
non-empty absolute value and re-checks the store after pack admission and before any kernel
backend, supervisor, or pi tool is created. The frozen codes and stages are unchanged
(`E_GUEST_QUARANTINED` at stage `policy` with a `dec-*` decision id and a scope naming the
quarantined `pluginId@version`, or `E_SCHEMA_INVALID` at stage `lockfile`). An absent store in an
existing parent is the empty quarantine set, and no-op bootstrap canary launches that admit no
approved policy pack are unaffected and do not carry the key.

## 4. Evidence required for the implementation slices

Each implementation slice lands separately with its own short-lived branch and PR;
no enforcement claim is made until its evidence exists. The `membrane trace`
slice evidence is the CLI/schema-layer coverage in §4.1; the `membrane quarantine`
slice evidence is the CLI/store/launch-gate coverage in §4.2, extended by the
target-specific Tier 2 harness evidence in §4.3.

### 4.1 `membrane trace` slice

Status (2026-12-26): implemented in `src/membrane/cli/trace.mjs`,
`scripts/cli/membrane.mjs`, and `tests/membrane/cli-trace.test.mjs` with the
source guard in `tests/architecture/trace-cli-boundary.test.mjs`. This is
CLI/schema-layer evidence only; no `MI-*` case, host, platform, or evidence-pass
claim follows.

- Automated `node --test` coverage for both schemas: positive summaries with
  exact closed output and zero-filled event vocabularies, multiple event types, and
  a zero-record file.
- Negative controls that fail closed with the structured error and no stdout
  summary: malformed JSON, duplicate keys, unknown or missing fields, wrong types
  and grammars, unknown events, wrong or mixed schema selection, truncated lines,
  and non-regular/unreadable paths, plus unknown/duplicate/missing flags with exit
  code `2`.
- Proof of read-only behavior (no files created or modified and no process spawned)
  and of bounded sanitized output (successful summary keys are only the closed
  set; failures never echo raw record content, paths, or secrets).
- No `MI-*` case semantics change and no host/platform claim; the slice is
  CLI/schema-layer evidence only. Raw trace files stay gitignored.

### 4.2 `membrane quarantine` slice

Status (2026-12-26): implemented as a CLI/store/launch-gate slice in
`src/membrane/quarantine/quarantine-store.mjs` (pure schema/identity/upsert/release),
`src/membrane/quarantine/quarantine-io.mjs` (atomic replacement, serialized mutex,
symlink/pre-positioned refusals), `src/membrane/cli/quarantine-command.mjs`
(preflight-then-store orchestration),
`src/membrane/tier2/quarantine-gate.mjs` (admission decision), the
`membrane quarantine` CLI branch in `scripts/cli/membrane.mjs`, and the gate calls
in `launchLinuxTier2`/`launchWindowsTier2`. Local coverage: 23 tests in
`tests/membrane/cli-quarantine.test.mjs`, 5 spawn-recorder launch-gate tests in
`tests/membrane/quarantine-launch-gate.test.mjs`, and 7 source/boundary guards in
`tests/architecture/quarantine-cli-boundary.test.mjs`; the full local
`node --test` gate and its actual output are recorded with the implementation PR.

Status (2026-12-27): the gate is now mandatory on both integrated launchers.
`launchLinuxTier2`/`launchWindowsTier2` require an absolute wrapper-owned
`quarantinePath` (missing, empty, non-string, or relative refuses
`E_SCHEMA_INVALID` at stage `policy` before the store is read, the authorization
is consumed, or any spawn occurs) and consult the gate unconditionally after
pack admission. An omitted or null options record is refused the same structured
way. The gate and its store closure (`quarantine-gate.mjs`,
`quarantine-store.mjs`, `quarantine-io.mjs`) are bound into both sandbox
profiles' `programArtifacts`, so a quarantine-logic change rotates the profile
digest; previously recorded Tier 2 policy digests are therefore stale and
require a fresh `membrane approve` before launch. The spawn-recorder
launch-gate suite now carries 7 tests; the target-specific runtime evidence is
recorded in §4.3.

Status (2026-12-28): the gate is generalized to Tier 0/1 managed host-adapter
launches without changing the store schema, identity rules, or wire discipline.
`src/bootstrap/membrane-pi.mjs` (`createProtectedPlan`) requires an absolute
`quarantinePath` when a policy pack is supplied and consults
`quarantine-gate.mjs` after `loadPolicyPack` and before any run-root artifact is
created or `host_spawn` is emitted; `src/membrane/host/adapter.mjs` adds the
closed `TONO_QUARANTINE_FILE` environment value (required non-empty absolute)
and re-checks the store after policy-pack admission and verified entry bytes,
before any kernel backend, supervisor, or pi tool is created. Each
`quarantineIdentityFromPack` match uses the same seven exact identity fields
(tier 2 packs keep the `tier2 policy pack` label; Tier 0/1 packs use
`host policy pack`), with `approvalId` excluded. All adapter bundles were
regenerated for the closure change. Local coverage: protected-plan tests in
`tests/bootstrap/policy-pack-launch.test.mjs` (missing/relative
`quarantinePath`, exact quarantine, malformed store, missing parent, and the
unaffected no-policy-pack canary launch; refusal occurs before the run root or
trace exists), adapter config tests in
`tests/membrane/host-adapter-quarantine.test.mjs` (exact match, malformed
store, missing parent, absent/non-matching/released store, re-approval with a
new `approvalId`, and a backend factory that must not run on refusal), and pure
evaluator tests in `tests/bootstrap/host-adapter-quarantine.test.mjs`. The
real-pi `PI-HOST-ADAPTER-QUARANTINE` CI case is wired into both retained
workflows and its target-specific evidence is recorded in §4.4. These
unit/config tests are not runtime containment.

- Automated coverage for the store schema and canonical ingestion, reason bounds,
  exact content-identity matching (including `approvalId` independence), upsert and
  release preserving other entries, refusal on absent/malformed/missing-entry
  cases without writes, atomic replacement ordering and failure propagation, and
  serialized concurrent replacement plus pre-positioned-mutex refusal.
- CLI process coverage for both actions, all required/forbidden flag rules,
  preflight refusal before any store write for every identity/closure/audit/tier
  mismatch, closed JSON summaries, structured schema/integrity failures, and exit
  codes.
- Immutable admission-matcher coverage: absent store allowed, malformed store fails
  closed, exact match refuses with `E_GUEST_QUARANTINED` at stage `policy`,
  non-matching identity allowed, re-approval of identical content remains
  quarantined until explicit release, and one plugin's quarantine never gates
  another.
- Launch-gate coverage on the wired wrapper path proving refusal occurs before any
  `host_spawn` using a spawn recorder, with positive and negative controls, on
  both the Linux and Windows launcher entry points, including the mandatory
  path validation (missing/empty/relative `quarantinePath` and missing store
  parent refuse fail-closed). Any claim that quarantine is
  enforced on a specific host, platform, launcher, or Tier 2 backend requires
  target-specific passing evidence on that target, per
  `docs/tier2-os-sandbox-spec.md` §6 and the bootstrap contract; §4.3 records
  that evidence for the two retained Tier 2 launcher harnesses, and enforcement
  on any other target remains `not-run`. Store/CLI/launch-gate unit tests alone
  prove no runtime containment and never widen an existing case.

Both slices record actual test outputs and honest statuses; sole-maintainer review
is not independent security approval.

### 4.3 Target-specific quarantine enforcement evidence (2026-12-27)

Status (2026-12-27): the mandatory quarantine gate landed in PR #125 (merge
`67fa91b`), and the two retained Tier 2 evidence harnesses recorded the
target-specific pre-spawn refusal evidence on that head under the full CI gate:

- Ubuntu 24.04 x64 (`tier2-linux`, GitHub Actions `ubuntu-24.04`, Node 22.19.0,
  `sudo -n` with `TIER2_EVIDENCE_REQUIRED=1`; the report records
  `supervisorUid: 0`): `tier2-linux status=pass` with 18 case entries,
  including `TIER2-QUARANTINE-DENIED` (a real `membrane.quarantine.v1` store
  built through the quarantine CLI core refuses the exact approved identity
  with `E_GUEST_QUARANTINED` at stage `policy` and a `dec-*` decision id, zero
  `host_spawn`; re-approval with a new `approvalId` still refuses; consent
  still fails first with `E_INTEGRITY_MISMATCH` before the gate is consulted),
  `TIER2-QUARANTINE-MALFORMED` (a malformed store and a missing store parent
  directory refuse with `E_SCHEMA_INVALID` at stage `lockfile`, zero
  `host_spawn`), and `TIER2-QUARANTINE-RELEASED` (release through the CLI core
  clears the gate and the exact same approved identity then launches with the
  exit observed).
- Windows Server 2025 x64 (`tier2-windows`, GitHub Actions `windows-latest`,
  Node 22.19.0; the pinned launcher binary is verified without re-pin):
  `tier2-windows status=pass` with 16 case entries, including the same three
  quarantine cases.

This proves, on exactly those two retained Tier 2 launcher harnesses: the
quarantine store path is mandatory and absolute; an exact content-identity
match refuses before authorization consumption, backend staging, and any spawn;
a malformed store or missing store parent directory fails closed at stage
`lockfile`; re-approval of identical content does not bypass the gate; and
consent failures precede the gate.

It does not prove quarantine enforcement on any other host, platform, launcher,
or Tier 2 backend. The gate is enforced by the two integrated launch entry
points `launchLinuxTier2` and `launchWindowsTier2`; the lower-level Windows
backend stage `runWindowsAppContainer` consumes a branded one-use authorization
directly and is not a managed launch entry point. The Tier 0/1 managed
host-adapter path also consults the same durable store through the shared gate
and passes its fixture-scoped real-pi evidence on the retained matrix
(2026-12-29; §4.4). Other launch paths remain `not-run`.
Windows 11 x64 and unprivileged Linux launch remain `not-run` and
Server 2025 evidence does not transfer to Windows 11. Cleanup or termination
of running or quarantined instances and automatic revocation remain unproven
everywhere. This is harness evidence only; no Tier 2 guest compatibility,
supported-host, or production confinement claim follows.

### 4.4 Tier 0/1 host-adapter quarantine admission (2026-12-28; evidence 2026-12-29)

Status (2026-12-28): the durable quarantine admission gate is implemented for the
Tier 0/1 managed host-adapter launch path in `src/bootstrap/membrane-pi.mjs`
(`createProtectedPlan` requires an absolute wrapper-owned `quarantinePath` when a
policy pack is supplied and refuses an exact content-identity match with
`E_GUEST_QUARANTINED` at stage `policy` and a `dec-*` decision id, or a
malformed/missing-parent store with `E_SCHEMA_INVALID` at stage `lockfile`,
after pack admission and before any run-root artifact is created or `host_spawn`
is emitted) and in `src/membrane/host/adapter.mjs` (`TONO_QUARANTINE_FILE` is a
required non-empty absolute closed environment value; the adapter re-checks the
store after pack admission and verified entry bytes, before any kernel backend,
supervisor, or pi tool is created). `approvalId` remains outside the identity,
so re-approval with a new `approvalId` does not clear a quarantine; an absent
store in an existing parent is the empty set; a released (zero-entry) store
admits; adapter bundles were regenerated. Local coverage is the protected-plan
and adapter config/evaluator tests named in §4.2.

The real-pi CI case `PI-HOST-ADAPTER-QUARANTINE`
(`scripts/bootstrap/host-adapter-quarantine-run.mjs`, pure evaluator
`scripts/bootstrap/host-adapter-quarantine-evidence.mjs`) runs four scenarios on
the retained targets through both backends: an exact quarantine identity is
refused before any run-root artifact or trace exists; the same content
re-approved with a new `approvalId` and policy digest is still refused; a
malformed store is refused with `E_SCHEMA_INVALID` at stage `lockfile`; and a
released store launches the pinned pi host through the real adapter with a clean
startup/readiness/disposal trace and graceful exit. Its target-specific CI
evidence passes on the retained matrix (2026-12-29, implementation head
`2f8f1364d78c3146940e4a915761e6414f440b7b`): Ubuntu CI QuickJS
`PI-HOST-ADAPTER-QUARANTINE-16fc133a`, Windows QuickJS
`PI-HOST-ADAPTER-QUARANTINE-56cf1a99`, Ubuntu CI Wasmtime
`PI-HOST-ADAPTER-QUARANTINE-4f833669`, and Windows Wasmtime
`PI-HOST-ADAPTER-QUARANTINE-7152e02d`. Additional Node.js `24.9.0` Wasmtime
runs also passed (Ubuntu `PI-HOST-ADAPTER-QUARANTINE-3d9def45`, Windows
`PI-HOST-ADAPTER-QUARANTINE-aea729c9`); these additional results do not replace
the retained Node.js `22.19.0` matrix. This case is fixture-scoped Tier 0/1
admission evidence only; it does not prove Tier 2 admission, general
host-adapter confinement, or guest cleanup.

## 5. Explicit non-claims

This specification implements nothing and proves nothing by itself. At the
2026-12-26 contract freeze neither command existed; `membrane trace` is implemented
as a CLI/schema-layer slice and `membrane quarantine` is implemented as a
CLI/store/launch-gate slice. Runtime enforcement on the two retained Tier 2
launcher harnesses is recorded in §4.3 (2026-12-27); enforcement on any other
host, platform, launcher, or Tier 2 backend remains `not-run`. It does not
implement or prove:

- Runtime quarantine enforcement, refusal before `host_spawn` on any
  host/platform/launcher/Tier 2 backend or launch path beyond the two retained
  Tier 2 launcher harnesses recorded in §4.3 and the fixture-scoped Tier 0/1
  managed host-adapter evidence recorded in §4.4: `PI-HOST-ADAPTER-QUARANTINE`
  covers only the exercised Tier 0/1 admission scenarios on the retained
  targets/backends; enforcement on other hosts, platforms, launchers, Tier 2
  backends, and the lower-level authorization-direct backend stages remains
  `not-run`; cleanup or termination of running or quarantined instances, or
  automatic revocation, are also not covered. The CLI/store/matcher/launch-gate
  unit tests are not runtime containment and never widen an existing case.
- Trace authenticity, origin attestation, completeness, ordering, tamper
  resistance, signature or hash verification, secret scanning of hand-crafted
  files, or any evidence pass from `membrane trace`.
- Schema-valid traces never upgrade `MI-*` status.
- OS-sandbox confinement, Tier 0/1/2 guest compatibility, a supported pi/DSH host,
  real network/secret/renderer mediation, DSH/Cordis, `dsh-Go`, macOS, Web/TUI, or
  production deployment.
- Any change to the frozen manifest, lockfile, wire, SDK, policy, kernel, or
  host-adapter contracts, or to existing case semantics.
