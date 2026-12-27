# ADR 0005: Tier 2 OS sandbox mechanism and consent principal

- Status: Accepted; reviewed harness false-pass remediation landed with target-specific reruns; Phase G remains open for remaining slices and evidence
- Date: 2026-12-15
- Depends on: ADR 0002 capability membrane (decisions 4 and 10), ADR 0004 kernel
  runtime and supply chain
- Roadmap: `docs/membrane-roadmap.md` Phase G
- Contract: `docs/tier2-os-sandbox-spec.md`

## Context

Phase E/F confine Tier 0/Tier 1 guests inside a kernel harness and a pi host
adapter. Native-bound plugins cannot run there: a native addon in the host
process would share the host's address space, and `node:vm`, bare workers, and
in-process plugin tricks are not security boundaries in this repository
(`TM-TIER-001`). Tier 2 therefore executes out-of-process, and an out-of-process
child without OS-level confinement is merely a subprocess, not a sandbox
(`TM-TIER-002`).

Three questions gate any Tier 2 code:

1. Who consents, to what identity, and where is that approval recorded?
2. Which OS sandbox mechanism, on which retained platforms, in which order?
3. How are the already-built Phase D decision modules
   (`egress-firewall`, `phantom-secret-proxy`, `ui-frame-guard`) treated?

The repository already answers the shape of (1): `docs/capability-lock-format.md`
defines approval as a user action bound to exact manifest and capability
digests, recorded in `membrane.lock`, shown by a future `membrane inspect`.
The manifest schema is frozen identical across tiers, so consent and sandbox
identity cannot become manifest fields without breaking that freeze.

## Decision

### 1. Consent principal is the wrapper; approval is per exact identity

One durable approval per approved plugin identity (§2.2 of the Tier 2 spec):
`pluginId + version + tier + entrySha256 + manifestSha256 +
capabilitiesSha256 + hostContracts`, extended for Tier 2 by the wrapper-owned
artifact closure and sandbox program profile bound into the Tier 2 policy digest
(`membrane.tier2-policy-pack.v2`). The `membrane.lock` entry is the persisted
artifact; the operator runs `membrane approve` explicitly. No per-session
prompts, no per-capability prompts, no host-UI authority, and no
guest-initiated approval through `tier2.consent`. Missing, mismatched,
revoked, or profile-stale approval refuses before `host_spawn`.

Rationale: this reuses the one approval system every tier already shares, so
Tier 2 gains no second consent database to drift. Binding the sandbox profile
into the policy digest (whose expected value is wrapper-owned trusted
configuration, like the existing Tier 0/1 `expectedPolicyDigest`) means a
profile or artifact-closure change invalidates approval without touching the
frozen manifest or lockfile schemas. The closure digest covers every staged
companion, including native `.node` payloads; the profile's program digest
covers the exact launcher and seccomp/build inputs.

### 2. Linux first: bubblewrap + seccomp on Ubuntu 24.04 x64

The first implementation slice targets Ubuntu 24.04 x64 with bubblewrap and a
wrapper-built seccomp filter:

```text
bubblewrap        0.9.0 (Ubuntu 24.04 noble-updates package 0.9.0-1ubuntu0.3)
seccomp           wrapper-built x86-64 default-deny filter, fd-passed
namespaces        user, mount, pid, ipc, uts, net (unshared), plus seccomp
                  socket-family denial. Measured on the retained CI kernel
                  (2026-12-16): unprivileged userns creation is denied
                  except with netns combined, whose loopback setup is then
                  denied; CI evidence therefore runs the identical launcher
                  under sudo (supervisor uid recorded), unprivileged launch
                  on Ubuntu 24.04 stays not-run
```

`bwrap --version` must equal `bubblewrap 0.9.0` and `dpkg-query` must report
`0.9.0-1ubuntu0.3`; any other version fails
admission closed, and a deliberate version change requires an ADR update with
re-reviewed provenance (publisher, license, advisory state, update path), in
line with ADR 0004's supply-chain rules. No floating `apt` install is trusted:
CI installs the pinned package and verifies the version before any evidence
run, and the full version string is recorded in each report.

Linux is first because bubblewrap gives the smallest provable boundary for the
§6 scenario set (filesystem binds, network namespace denial, environment
scrubbing, descriptor hygiene, tree kill) on a retained CI target. This is an
implementation order, not a support claim: a Linux pass is Linux harness
evidence only.

### 3. Windows second: AppContainer on Windows 11 x64

The second slice targets Windows 11 x64 with AppContainer: a per-identity
profile derived from the approved-identity digest, no broad capabilities in
the first slice, a scrubbed environment block, only bounded standard handles
inherited, and a Job Object with limits and kill-on-close. It gets its own
launcher and its own adversarial suite; until that suite passes, Windows Tier 2
remains `unsupported`. No generic cross-platform sandbox abstraction is built
before the Linux backend is proven; the normalized §6 scenarios are shared,
the launchers are per-platform, and any common interface is extracted from two
proven backends rather than designed in advance.

### 4. Phase D modules are retained and consumed host-side, later

`egress-firewall`, `phantom-secret-proxy`, and `ui-frame-guard` stay outside
the sandbox in the host mediation layer, consumed as-is by later slices with
real host IO. They are not prerequisites for the launcher slices, and their
surfaces remain `not-run` until then.

## Addendum (2026-12-17): launcher binary binding and target provenance

Independent post-merge review found that §3 binds the Windows launcher _sources_
(`main.rs`, `Cargo.toml`, `Cargo.lock`, and the JS launcher) into the sandbox
profile, but not the executable that `child_process.spawn` actually starts, and
that both harnesses trusted their configured target rather than verifying it.
The remediation, in force from this date:

- The launcher binary is bound by SHA-256 pins in
  `runtime/tier2-appcontainer/launcher.sha256.json`. Builds are
  byte-reproducible per environment (pinned Rust 1.100.1, `/Brepro` via
  `.cargo/config.toml`; verified identical across build paths on one machine),
  but different toolchain environments (developer MSVC vs the GitHub
  windows-latest image) can emit different bytes, so the pin records one
  audited digest per environment rather than one universal digest. The
  launcher verifies the pre-spawn digest on every launch and refuses to spawn
  on mismatch. CI re-verifies the freshly built binary on every run
  (`scripts/tier2/verify-launcher-pin.mjs`); adding an environment is an
  explicit, audited `scripts/tier2/pin-launcher-digest.mjs --environment
<label>` step.
- The Windows evidence harness now records `targetClass:
windows-server-2025-x64` only when the registry reports Windows Server 2025
  with build >= 26100; any other target reports `unsupported`. Windows 11 x64
  remains `not-run` and must not be claimed on Server 2025 evidence. The Linux
  harness likewise accepts only `/etc/os-release` ID=ubuntu VERSION_ID=24.04.
- The retained Windows target is therefore Windows Server 2025 x64. If the
  retained runner moves (e.g. to Windows 11), the gate must be updated in the
  same reviewed change that updates this ADR and the spec.

## Consequences

- Phase G sequence: spec/ADR (this slice) → minimal `membrane approve` /
  `membrane inspect` → Tier 2 consent gate in the policy pack → Linux
  bubblewrap launcher with evidence → Windows AppContainer launcher with
  evidence → host-mediation consumption slices → adversarial CI expansion.
- The Tier 0/1 policy pack continues to refuse Tier 2; a separate Tier 2 pack
  with its own digest schema is the only admission path for native-bound
  guests, so the two digest domains can never be confused.
- Bubblewrap becomes a reviewed runtime dependency of the Linux evidence
  environment, with the same pin-and-verify discipline as the Rust toolchain
  and the WASM artifacts; the Windows backend adds no network-fetched
  dependency (AppContainer is an OS API).
- `membrane trace` and `membrane quarantine` were deferred behind the consent
  and launcher slices; their minimal contracts are now frozen in ADR 0007 and
  `docs/trace-quarantine-cli-spec.md`. Both CLI slices have since landed:
  `membrane trace` is a read-only CLI/schema-layer validator, and the
  `membrane quarantine` admission gate is mandatory on both wired Tier 2
  launchers with target-specific pre-spawn refusal evidence on Ubuntu 24.04 x64
  and Windows Server 2025 x64 (`docs/trace-quarantine-cli-spec.md` §4.3).
  DSH/Cordis, `dsh-Go`, macOS, and production confinement remain excluded.

## Explicit non-claims

This ADR selects a mechanism and a consent principal; it proves no confinement
by itself. It does not establish Tier 2 execution, OS-sandbox confinement on
any platform, guest cleanup, a supported host, or production status. Those
require the per-platform evidence of `docs/tier2-os-sandbox-spec.md` §6.
