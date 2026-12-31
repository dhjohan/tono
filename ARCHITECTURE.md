# Architecture

This document describes how the `tono` (Membrane) repository is built, organized, and
constrained. Canonical security contracts and evidence status live in `docs/` and `AGENTS.md`;
this file is the orientation map for contributors and future agents.

**Status boundary (read before changing anything):** this repository is a fail-closed launch
wrapper, pure policy/schema layer, kernel-harness, and Tier 2 OS-sandbox harness project. It
does **not** claim a supported pi/DSH host, arbitrary guest compatibility, Tier 0/1 host
enforcement, a production confinement kernel, Windows 11 support, unprivileged Linux launch,
or production deployment. `not-run` and `unsupported` are never passes. Status claims must be
target-specific and backed by executable evidence; see `docs/membrane-roadmap.md`,
`docs/bootstrap-verification-contract.md`, `docs/host-adapter-spec.md`,
`docs/kernel-runtime-spec.md`, and `docs/tier2-os-sandbox-spec.md`.

---

## 1. Tech stack and exact dependency versions

There is no transpiler, bundler, or alternate test runner. Node executes `.mjs` sources
directly. All dependencies are pinned exactly; lifecycle scripts are disabled.

### Runtime and toolchain

| Component             | Version / pin                                      | Notes                                                              |
| --------------------- | -------------------------------------------------- | ------------------------------------------------------------------ |
| Node.js               | `>=22.19.0` (`engines`); CI matrix 22.19.0, 24.9.0 | Native ESM, `node:test`, `node:assert/strict`                      |
| npm                   | Locked by committed `package-lock.json`            | `.npmrc`: `save-exact=true`, `ignore-scripts=true`, `audit=true`   |
| JavaScript            | ESM `.mjs`, `"type": "module"`                     | No CommonJS, no build output                                       |
| Type checking         | TypeScript `7.1.2`                                 | `tsc --noEmit`; `allowJs`, `checkJs`, `strict`, `target: ES2023`   |
| Lint                  | ESLint `10.17.0`, `@eslint/js` `10.0.1`            | Flat config `eslint.config.mjs`; `no-console: error` in all `.mjs` |
| Formatting            | Prettier `3.10.3`                                  | `printWidth: 100`, `singleQuote: true`, `trailingComma: "all"`     |
| Node type definitions | `@types/node` `26.6.12`                            | Dev dependency                                                     |
| Rust toolchain        | `1.100.1`                                          | Pinned in `rust-toolchain.toml`; `clippy` and `rustfmt` components |

### Node dependencies (`package.json`)

| Package                               | Version  | Role                                               |
| ------------------------------------- | -------- | -------------------------------------------------- |
| `quickjs-emscripten-core`             | `0.32.0` | QuickJS-WASI worker host API (Phase E fallback)    |
| `@jitl/quickjs-wasmfile-release-sync` | `0.32.0` | QuickJS WASM binary for the worker                 |
| `quickjs-wasi`                        | `3.7.1`  | QuickJS reactor module used by the Wasmtime daemon |

### Rust dependencies

| Crate graph                  | Toolchain | Dependencies                                                                                                   |
| ---------------------------- | --------- | -------------------------------------------------------------------------------------------------------------- |
| `runtime/wasmtime-daemon`    | `1.100.1` | `wasmtime = "=51.0.2"` (features `cranelift`, `runtime`, `std`), `serde_json = "=1.0.157"`, `sha2 = "=0.11.3"` |
| `runtime/tier2-appcontainer` | `1.100.1` | No external crates (deliberately dependency-free; Windows AppContainer APIs bound directly)                    |

`runtime/tier2-appcontainer` is built with MSVC `/Brepro` via `.cargo/config.toml` for
reproducible Windows launcher bytes. `Cargo.lock` is committed for both crates.

### Runtime surfaces and fixtures

| Surface                 | Pin / mechanism                                                                           |
| ----------------------- | ----------------------------------------------------------------------------------------- |
| QuickJS kernel harness  | QuickJS-WASI worker (`npm run kernel:quickjs`)                                            |
| Wasmtime kernel harness | Wasmtime daemon `51.0.2` + `quickjs-wasi` `3.7.1` (`npm run kernel:wasmtime`)             |
| Linux Tier 2 sandbox    | bubblewrap + seccomp classic BPF + cgroup v2 (`linux-bwrap-seccomp-v2` profile)           |
| Windows Tier 2 sandbox  | AppContainer + Job Object + unique per-launch profile (`windows-appcontainer-v2` profile) |
| Retained Linux target   | Ubuntu 24.04 x64 (`ID=ubuntu`, `VERSION_ID="24.04"`)                                      |
| Retained Windows target | Windows Server 2025 x64 (`ProductName` Windows Server 2025, build `>= 26100`)             |
| pi fixture host         | `@earendil-works/pi-coding-agent` `1.8.0` (`fixtures/host-investigation/pi/`)             |
| Direct baseline pi      | pi `1.8.0` on Ubuntu 24.04 x64 / Windows 11 x64, Node `22.19.0` (bootstrap evidence only) |

### CI (`.github/workflows/`)

Third-party actions are pinned to full commit SHAs:

| Action               | Version  | SHA                                        |
| -------------------- | -------- | ------------------------------------------ |
| `actions/checkout`   | `v7.0.1` | `3d3c42e5aac5ba805825da76410c181273ba90b1` |
| `actions/setup-node` | `v7.2.0` | `8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce` |

Workflows: `check.yml` (format/lint/typecheck/tests/audit on Ubuntu 24.04 and `windows-latest`,
Node 22.19.0 and 24.9.0), `bootstrap-baseline.yml`, `kernel-runtime.yml` (QuickJS, Wasmtime,
Rust audit), `tier2-linux.yml` (Ubuntu 24.04), `tier2-windows.yml` (`windows-latest`),
`secret-scan.yml` (Gitleaks full history).

### Database

**There is no database, ORM, or migration system.** Durable state is plain files with strict
JSON schemas (see §6). Reports and scratch state are local and gitignored.

---

## 2. Folder structure

```text
.
├── AGENTS.md                      # Canonical repository/engineering rules (read first)
├── ARCHITECTURE.md                # This document
├── CONTRIBUTING.md                # Branch, commit, dependency, and evidence discipline
├── HANDOFF.md                     # Local-only session handoff (gitignored; never commit casually)
├── README.md                      # Public overview and status summary
├── SECURITY.md                    # Private vulnerability reporting
├── package.json / package-lock.json
├── .npmrc                         # save-exact, ignore-scripts, audit
├── .prettierrc.json / .prettierignore
├── eslint.config.mjs / tsconfig.json
├── rust-toolchain.toml            # Rust 1.100.1
├── .cargo/config.toml             # /Brepro for Windows Tier 2 launcher builds
├── .gitleaks.toml / .pre-commit-config.yaml
├── .github/workflows/             # CI matrices and guard jobs
├── docs/
│   ├── membrane-roadmap.md        # Master plan and phase status
│   ├── threat-model.md            # Threats TM-* and residual risks
│   ├── bootstrap-verification-contract.md
│   ├── capability-manifest-spec.md
│   ├── capability-lock-format.md
│   ├── capability-rpc-wire-spec.md
│   ├── capability-schema-invariants.md  # INV-* catalog
│   ├── static-audit-spec.md
│   ├── declarative-ui-spec.md
│   ├── guest-sdk-core.md / guest-sdk-pi.md / guest-sdk-cordis.md
│   ├── host-policy-spec.md        # Phase D pure policy contract
│   ├── host-adapter-spec.md       # Phase F contract and retained matrix
│   ├── kernel-runtime-spec.md     # Phase E contract and invariants
│   ├── tier2-os-sandbox-spec.md   # Phase G contract, consent, evidence cases
│   ├── trace-quarantine-cli-spec.md # Phase G trace/quarantine CLI contract
│   ├── pi-launch-policy.md / pi-canary-harness.md / dsh-protected-profile.md
│   ├── host-entry-point-analysis.md / host-extension-discovery-map.md
│   └── adr/                       # ADR 0001–0008 (architecture decisions)
├── src/
│   ├── bootstrap/                 # Launch-wrapper identity, digest, trace, evidence primitives
│   └── membrane/
│       ├── manifest/              # Canonical JSON, manifest schema, lockfile schema
│       ├── json/                  # Strict duplicate-key-rejecting ingestion
│       ├── audit/                 # Static audit, lexical scanner, tier classification
│       ├── sdk/                   # Guest SDK payload validators + fake-transport session
│       ├── rpc/                   # Wire schema + diagnostic sanitization
│       ├── policy/                # Phase D pure host-policy decision layer
│       ├── host/                  # Policy packs, pi adapter, host evidence, Tier 2 host mediation
│       ├── kernel/                # Kernel supervisor, envelope, evidence, QuickJS/Wasmtime backends
│       ├── tier2/                 # Tier 2 launch root, launcher pin, quarantine admission gate, platform sandbox configs
│       ├── quarantine/            # Pure quarantine store schema/identity + durability IO
│       ├── cli/                   # Pure approval/inspect/trace + quarantine command cores
│       ├── dns-host.mjs / ip-address.mjs / reserved-http-headers.mjs / schema-error.mjs
│       └── secret-reference.mjs
├── scripts/
│   ├── bootstrap/                 # Bootstrap/pi host-adapter runners and evidence builders
│   ├── cli/                       # `membrane` CLI entry + approval durability IO
│   ├── kernel/                    # Kernel harness runners, build scripts, parity
│   └── tier2/                     # Linux/Windows Tier 2 evidence harnesses + launcher pin tools
├── fixtures/                      # Checked-in proof fixtures; never production launcher code
│   ├── bootstrap/                 # Canaries, no-op/lifecycle adapters
│   ├── membrane/audit/            # Positive/negative static-audit fixtures
│   ├── kernel/                    # Shared `.mjs` kernel scenarios + baselines
│   ├── host-adapter/              # Policy packs and adapter bundle fixtures
│   ├── host-investigation/pi/     # Pinned pi 1.8.0 host fixture + faux provider
│   └── tier2/                     # Native probe source/entry compiled by Tier 2 harnesses
├── tests/
│   ├── architecture/              # Source/contract/boundary guards
│   ├── bootstrap/                 # Bootstrap evidence tests
│   ├── kernel/                    # Kernel harness/integration tests
│   └── membrane/                  # Schema, SDK, policy, host, Tier 2 tests
├── runtime/
│   ├── wasmtime-daemon/           # Rust Wasmtime reactor daemon
│   └── tier2-appcontainer/        # Rust Windows Tier 2 launcher + `launcher.sha256.json` pin
├── reports/                       # Generated raw evidence (gitignored per subdir)
└── .tmp/                          # Local scratch (gitignored)
```

Trusted code lives under `src/membrane/` and `runtime/`. Proof fixtures stay in `fixtures/`;
launch/harness mechanics stay in `scripts/`. Do not blur these boundaries.

---

## 3. Component flow (short version)

1. **Bootstrap / pi adapter (Phase F):** a wrapper-owned launch flow validates the manifest
   and lock, verifies adapter bundles and import closure by canonical digest, admits a
   policy pack, consults the wrapper-owned durable quarantine store before any run-root
   artifact or `host_spawn` (and the adapter re-checks it before backend creation), starts a
   persistent kernel session, registers only approved tools, and
   disposes/reloads by instance epoch. Trace events and epoched host evidence are written
   only after the corresponding stage; denials are recorded before any effect.
2. **Kernel supervisor (Phase E):** `src/membrane/kernel/supervisor.mjs` admits Tier 0/1 only,
   checks the exact backend handshake/digests, mediates policy through the pure decision
   layer, journals decisions before effects, enforces independent deadlines, and disposes
   terminal instances (no resume, no epoch reuse, zero retained resources). QuickJS worker
   and Wasmtime daemon implement the same bounded backend interface and run the same `.mjs`
   fixture corpus.
3. **Tier 2 (Phase G):** `membrane approve` validates manifest + entry bytes + artifact
   closure, derives the Tier 2 policy digest, and writes/replaces one lock entry atomically.
   At launch, `loadTier2PolicyPack` re-runs admission, verifies the pinned sandbox profile and
   launcher digest, and issues a branded one-use authorization carrying the exact approved
   bytes and limits (`deriveCpuSeconds` from `initTimeoutMs`). Host-side `tier2-*` modules
   bind launch roots/process lifecycle and mediation; the OS sandbox runs outside the host
   process (bubblewrap/seccomp on Linux, AppContainer/Job Object on Windows).
4. **Pure layers:** schema, SDK, static audit, and Phase D policy modules take plain JSON in
   and return frozen records; they perform no IO, timers, DNS, sockets, or rendering.

---

## 4. Coding conventions

- **ESM only.** Use `import`/`export` with explicit file extensions; no CommonJS, no dynamic
  `require`, no transpilation.
- **Types via JSDoc, strictly checked.** `tsconfig.json` has `allowJs`, `checkJs`, `strict`,
  and `noEmit`. Add precise JSDoc types instead of suppressions. `@ts-ignore`,
  `@ts-expect-error`, `eslint-disable`, and similar directives are prohibited; fix the
  underlying issue.
- **No `console` in `.mjs`.** ESLint forbids it everywhere. Scripts write to
  `process.stdout.write` / `process.stderr.write`.
- **Pure boundary discipline.** `src/membrane/**` schema-ingesting modules must not call raw
  `JSON.parse` (ESLint `no-restricted-syntax` + architecture tests). Use strict ingestion
  helpers (`src/membrane/json/`), canonical JSON (`src/membrane/manifest/canonical-json.mjs`),
  and `SchemaError` with structured `code` + `stage`.
- **Plain JSON across trust boundaries.** No functions, class instances, accessors, prototype
  keys, symbol keys, or host handles cross a boundary. Canonicalization sorts keys by UTF-16
  code unit and rejects `__proto__`, `constructor`, `prototype`, and control-character keys.
- **Record-before-effect ordering.** Every policy/denial decision is journaled before any
  associated effect; journal entries reject duplicate decision IDs.
- **Fail closed.** Missing, malformed, ambiguous, or unexpected input rejects with a
  structured error; never repair, truncate silently, coerce, or degrade to allow. Evidence
  status `not-run`/`unsupported` never becomes `pass`.
- **Tests:** Node's built-in `node:test` + `node:assert/strict`, one behavior per test,
  descriptive names. Negative tests assert the structured error code and stage, not merely
  "throws". Fixtures include positive and negative controls. Keep `tests/architecture/`
  guards truthful; never delete or weaken them.
- **Formatting/lint:** Prettier (`npm run format`), ESLint (`npm run lint`),
  `tsc --noEmit` (`npm run typecheck`) must pass together (`npm run check:ci` runs all plus
  tests and `npm audit`).
- **Secret/evidence hygiene:** never commit real credentials, raw sessions, raw evidence,
  absolute local paths, private URLs, or prompt scratchpads. Evidence must be reproducible and
  sanitized. `.gitleaks.toml`'s single dummy-placeholder allowlist must not be widened without
  updating its guard test.
- **Git:** never commit directly to `main`; use a short-lived `feat/`, `fix/`, `sec/`, `ci/`,
  `chore/`, or `docs/` branch and atomic Conventional Commits. Inspect `git status` and
  `git diff` before staging explicit paths (never blind `git add -A`). No force-push,
  `--no-verify`, or rebasing shared history.

---

## 5. Core invariants

The complete catalogs are in `docs/capability-schema-invariants.md`,
`docs/kernel-runtime-spec.md` §10, `docs/host-adapter-spec.md` §14, and
`docs/tier2-os-sandbox-spec.md`. The load-bearing rules are:

### Trust boundary and launch

- Protection applies only to managed `membrane-pi` and `membrane-dsh` launches. Direct host
  invocation (`pi`, `dsh`, `npx`, npm scripts, IDEs, SDK embeddings) is outside the boundary.
- No untrusted native extension/plugin executes before trusted adapter initialization.
- Invalid managed launches fail before `host_spawn`; rejection evidence proves zero
  `host_spawn`, not merely zero canary output.
- Wrapper-owned configuration, adapter identity, state directories, and launch arguments
  cannot be overridden by caller/guest input. Never patch host cores or depend on private
  host APIs; DSH/Cordis and `dsh-Go` remain unproven/excluded.

### Schema, ingestion, and evidence

- `INV-CANON-*`, `INV-INGEST-*`, `INV-FIELD-*`, `INV-DNS-001`: canonical bytes, closed
  schemas, duplicate-key rejection, no value repair, strict host/IP validation.
- Manifest and lock approval is exact by byte-identity digests (`entrySha256`,
  `manifestSha256`, `capabilitiesSha256`) and never widens scope; removing an entry revokes.
- `INV-STATIC-*`, `INV-TIER-*`: static audit analyses bytes without executing them, fails
  closed on lexical ambiguity, and tier classification never promotes a guest.
- Evidence is target-specific (`host`, Node, OS, architecture, launch surface). Never mark
  unrun/skipped/unsupported as pass; never hand-edit generated evidence; no security claim
  without positive + negative target-specific evidence.

### Policy and host adapter

- `INV-POL-001..008`: every decision is a frozen record; approved manifest+lock is the only
  scope source; reserved/owned tools are host-owned; overrides require signed lockfile
  authorization; disposer sweeps are deterministic per plugin+epoch; circuit breaker is
  fail-closed; UI limits are enforced synchronously on the host render path; secrets never
  cross into guest payloads (placeholder only, substituted at host egress); egress is exact
  allowlist with resolved-address authorization.
- `INV-HOST-001..011`: guest never receives pi/context/event-bus/tool/renderer/secret/socket/
  timer objects; boot fails unless wrapper/adapter/policy/host/kernel identities and exact
  adapter import closure + canonical bundle digest match; only approved tools register and
  denied batches commit zero tools; hook events are host-owned data; UI is declarative frames
  only; tool results are bounded and ANSI-scrubbed; trap/disposal settles pending work and
  sweeps zero registrations; stale epochs never resume.
- Tier 0/1 managed host-adapter launches admit a policy pack only after the wrapper-owned durable
  quarantine admission gate (`TONO_QUARANTINE_FILE` closed environment key): `createProtectedPlan`
  requires an absolute `quarantinePath` when a policy pack is supplied and consults the shared
  gate after pack admission before run-root creation or `host_spawn`, and `loadAdapterConfig`
  re-checks the store before any kernel backend, supervisor, or pi tool is created. An exact
  content-identity match refuses `E_GUEST_QUARANTINED` at stage `policy` with a `dec-*` decision
  id; a malformed or missing-parent store refuses `E_SCHEMA_INVALID` at stage `lockfile`;
  `approvalId` is excluded so re-approval never clears a quarantine. Fixture-scoped Tier 0/1
  quarantine admission evidence (`PI-HOST-ADAPTER-QUARANTINE`) passes on the retained targets and
  both backends (2026-12-29; records in `docs/host-adapter-spec.md` §15/§16 and
  `docs/trace-quarantine-cli-spec.md` §4.4); no general host-adapter or Tier 2 admission claim
  follows.

### Kernel

- `INV-KRN-001..010`: guest bytes execute only inside the selected kernel; exact handshake
  binds backend/version/digests/instance/epoch/plugin; Tier 2 is refused by Tier 0/1 packs;
  requests are bounded, strictly decoded, epoch-checked, host-mediated, and decisions journaled
  before effects; no host object/builtin/secret/path/env/socket/handle/timer reaches a guest;
  fuel/work, memory, and external deadlines are enforced outside guest control; trapped or
  disposed instances are terminal; disposal leaves zero retained resources and spares
  siblings; QuickJS is a labeled experimental fallback and Wasmtime is not an OS sandbox.

### Tier 2

- Tier 2 never executes in-process as Tier 0/Tier 1; OS confinement is required and proven
  per retained platform (`TM-TIER-001`, `TM-TIER-002`).
- Consent is durable per exact approved plugin identity via the `membrane.lock` entry written
  by `membrane approve` (no separate consent database, no per-session prompt). The Tier 2
  policy digest binds approval identity, artifact closure digest, sandbox profile, and
  profile/program digests; any change invalidates prior approvals.
- Launch requires a fresh admission and one-use authorization; the launcher stages exact
  approved bytes into a fresh wrapper-owned root and accepts no caller-supplied paths, argv,
  or limits.
- Target provenance gates evidence: Linux requires Ubuntu 24.04; Windows requires Windows
  Server 2025 build >= 26100. Other targets report `unsupported`. Windows evidence stands
  alone and never inherits from Linux.
- Windows CPU job-quota enforcement may overshoot the configured budget before termination;
  `TIER2-RESOURCE-LIMITS` proves quota termination + charged accounting, not a tight
  wall-clock CPU cap. `TIER2-KILL-TREE` uses a bounded identity-aware absence poll (a
  recycled PID counts as gone; a matching-creation-time survivor at the deadline fails).
- Quarantine admission is mandatory on both integrated Tier 2 launchers: the wrapper-owned
  `quarantinePath` is required and absolute, the gate runs after pack admission and before
  authorization consumption or any spawn, and the gate/store closure is bound into both
  sandbox profiles. An exact quarantined content identity refuses `E_GUEST_QUARANTINED` at
  stage `policy`; a malformed or misconfigured store refuses `E_SCHEMA_INVALID` at stage
  `lockfile`; re-approval with a new `approvalId` never bypasses it.

---

## 6. Data and durable artifact schemas (no database)

All durable formats are closed JSON schemas with canonical serialization and SHA-256 digests
of canonical bytes.

### `membrane.manifest.json` (top-level fields)

Closed key set; unknown keys rejected with `E_SCHEMA_INVALID` at stage `manifest`.

| Field           | Type   | Rules                                                                                                    |
| --------------- | ------ | -------------------------------------------------------------------------------------------------------- |
| `schema`        | string | Exactly `membrane.v1`                                                                                    |
| `pluginId`      | string | Identifier grammar                                                                                       |
| `version`       | string | Strict semver                                                                                            |
| `tier`          | number | Enum `0`, `1`, `2`                                                                                       |
| `entry`         | string | Relative POSIX entry path                                                                                |
| `entrySha256`   | string | Lowercase SHA-256 hex                                                                                    |
| `hostContracts` | record | At least one supported key                                                                               |
| `capabilities`  | record | Optional; absence means no grants; groups `tools`, `hooks`, `ui`, `fs`, `net`, `secrets`, `kv`, `limits` |

Limits ranges (`capabilities.limits`): `memoryBytes` 1..536870912, `initTimeoutMs` 1..10000,
`callTimeoutMs` 1..60000, `fuelPerCall` 1..1000000000, `maxInflightHostCalls` 1..64.

### `membrane.lock`

Located beside the manifest; closed top-level keys `lockVersion` (exactly `1`) and `entries`.
Each entry has exactly:

| Field                | Type   | Rules                                              |
| -------------------- | ------ | -------------------------------------------------- |
| `pluginId`           | string | Manifest identifier grammar                        |
| `version`            | string | Strict semver, matches manifest                    |
| `tier`               | number | Enum `0`, `1`, `2`, matches manifest               |
| `entrySha256`        | string | Lowercase SHA-256 hex, matches manifest            |
| `manifestSha256`     | string | SHA-256 of canonical manifest bytes                |
| `capabilitiesSha256` | string | SHA-256 of canonical `capabilities` object bytes   |
| `hostContracts`      | record | Same keys and exact range values as manifest       |
| `approvalId`         | string | 1..128 chars, no line breaks; stable, user-visible |

Key uniqueness: `pluginId@version`. Matching rules 1–6 in
`docs/capability-lock-format.md` §5 are exact equality; mismatches yield
`E_INTEGRITY_MISMATCH` (malformed file yields `E_SCHEMA_INVALID`), both at stage `lockfile`.

### Approval persistence

- Mutex file: `<lockPath>.approval-mutex` (exclusive `wx`, mode `0600`; pre-existing mutex
  fails closed, never followed or removed by a loser).
- Atomic replacement: a unique `mkdtemp` directory `.membrane-lock-*` beside the lock holds
  `replacement.lock`; the file is fsynced, atomically renamed onto `membrane.lock`, and on
  POSIX the parent directory is fsynced after the rename. Windows has no directory-fsync
  semantic (recorded limitation; durability rests on filesystem metadata journaling).

### `membrane.quarantine.v1` (quarantine store)

Separate wrapper-owned canonical JSON file addressed by an operator-supplied
`--quarantine <path>` (never a manifest or lockfile field; `docs/trace-quarantine-cli-spec.md`
§3, ADR 0007). Closed top-level keys `schema` (exactly `membrane.quarantine.v1`) and
`entries`; each entry has exactly `pluginId`, `version`, `tier`, `entrySha256`,
`manifestSha256`, `capabilitiesSha256`, `hostContracts`, `reason` (1–256 chars, no
control characters), and `quarantinedAtUtc` (ISO-8601 date-time). Entries are ordered by
`pluginId@version`; duplicate content identities are rejected. Matching is exact on the
seven-field approved content identity; `approvalId` is not stored and not matched, so
re-approval never clears a quarantine. Release removes exactly the matching entry and
writes the canonical store. Replacement is serialized per resolved store path with a
`<store>.quarantine-mutex` hard-link mutex and the atomic temp-dir + fsync + rename
recipe (POSIX parent-directory fsync; Windows metadata-journaling limitation). A
malformed, symlinked, or non-regular store fails closed with `E_SCHEMA_INVALID` at stage
`lockfile`; a missing store parent is a misconfiguration, never an empty set (CLI:
`E_INTEGRITY_MISMATCH`; launch gate: `E_SCHEMA_INVALID`, both at stage `lockfile`).

### Other durable/generated artifacts

| Artifact                             | Location                                                                                  | Notes                                                                              |
| ------------------------------------ | ----------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------- |
| Launcher digest pin                  | `runtime/tier2-appcontainer/launcher.sha256.json`                                         | `schemaVersion: 2`, `algorithm: sha256`, one accepted digest per build environment |
| Adapter bundle digest files          | `fixtures/host-adapter/**/*.sha256`, `fixtures/host-investigation/pi/host-package.sha256` | Canonical bundle/package identities; regenerate via build scripts, never hand-edit |
| Bootstrap/kernel/Tier 2 raw evidence | `reports/bootstrap/raw/`, `reports/kernel/raw/`, `reports/tier2/raw/`                     | Gitignored; JSON/JSONL reports; never commit or hand-edit                          |
| Host-adapter epoched evidence        | Written by host-adapter harnesses                                                         | Sanitized; monotonic epochs; redacts guest source, args, results, paths, secrets   |

---

## 7. Do not touch rules

- **Tier 2 Windows launcher pin boundary:** do not modify
  `runtime/tier2-appcontainer/src/main.rs`, `Cargo.toml`, `Cargo.lock`,
  `runtime/tier2-appcontainer/launcher.sha256.json`, or `.cargo/config.toml` `/Brepro`
  without a reviewed reason and a deliberate re-pin (`node scripts/tier2/pin-launcher-digest.mjs
--environment "<label>"`). Any launcher source change invalidates the pin; CI runs
  `node scripts/tier2/verify-launcher-pin.mjs` on every run and a mismatch must be investigated,
  never silently re-pinned.
- **Frozen contracts/specs:** do not weaken or silently rewrite `docs/*-spec.md`,
  `docs/*-contract.md`, ADRs, `INV-*` catalogs, or case matrices. Status changes require
  target-specific passing evidence; contract changes require their own review/ADR.
- **Tests and guards:** do not delete, skip, or weaken tests, negative controls, timeouts,
  assertions, `tests/architecture/**` guards, or `.gitleaks.toml`'s guarded allowlist. Fix the
  implementation or fixture root cause.
- **No suppressions or workarounds:** no `@ts-ignore`, `@ts-expect-error`, `eslint-disable`,
  dynamic `require`/`import`, or similar. Do not add a transpiler, alternate test runner, or
  build system without a concrete requirement and ADR.
- **No unsafe isolation shortcuts:** never use `node:vm`, bare `node:worker_threads`, or
  in-process plugin tricks as a security boundary; never treat `dev-unpinned`, offline mode,
  digest-on-disk alone, plugin order, or test doubles as containment proof.
- **Dependencies/actions:** do not add floating versions, enable lifecycle scripts silently,
  or add Rust/Node dependencies without exact pins, provenance/license review, updated
  lockfiles, and (for runtime deps) an ADR. Third-party GitHub Actions stay SHA-pinned.
- **Generated files/evidence:** do not hand-edit generated adapter bundles/digests or raw
  evidence; regenerate with the checked-in scripts. Do not commit `reports/*/raw/`, `.tmp/`,
  sessions, traces, local state, or `HANDOFF.md` (local-only, gitignored).
- **Hosts and boundaries:** do not patch host cores, depend on private host APIs, claim DSH/
  Cordis or `dsh-Go` support, or move proof fixtures into production launcher code.
- **Git hygiene:** do not commit directly to `main`, use `--no-verify`, force-push, amend/
  rebase pushed shared commits, or stage blindly with `git add -A`.
- **Claims:** never claim host/Node/OS support, guest capability enforcement, Tier 1/2
  kernel confinement, OS-sandbox support, or guest cleanup without target-specific passing
  evidence. No-op adapter startup/disposal evidence is not guest security or cleanup evidence.

---

## 8. Verification commands

```sh
npm ci                         # exact lockfile install; scripts disabled by .npmrc
npm run format:check           # Prettier
npm run lint                   # ESLint
npm run typecheck              # tsc --noEmit (strict checkJs)
npm test                       # node --test
npm run check:ci               # format:check + lint + typecheck + test + audit
npm run kernel:quickjs         # QuickJS direct baselines + protected evidence
npm run kernel:wasmtime        # build pinned Rust daemon + Wasmtime evidence
npm run kernel:parity          # 10-scenario cross-kernel comparison
npm run membrane -- approve --manifest <path> --entry <path> --lock <path> --approval-id <id>
npm run membrane -- inspect --manifest <path> --entry <path> --lock <path>
npm run membrane -- trace --schema <bootstrap-trace|host-evidence> --file <path>
npm run membrane -- quarantine --action <quarantine|release> --manifest <path> --entry <path> --lock <path> --quarantine <path> [--reason <text>] [--artifact <path>]...
npm run tier2:linux            # Ubuntu 24.04 x64 only
npm run tier2:windows          # Windows Server 2025 x64 only
cargo fmt --manifest-path runtime/wasmtime-daemon/Cargo.toml -- --check
cargo clippy --locked --manifest-path runtime/wasmtime-daemon/Cargo.toml --all-targets -- -D warnings
cargo test --locked --manifest-path runtime/wasmtime-daemon/Cargo.toml
cargo audit --file runtime/wasmtime-daemon/Cargo.lock
```

Initial pi bootstrap proofs (require Node `>=22.19.0` and fixture dependencies):

```sh
npm ci --prefix fixtures/host-investigation/pi --ignore-scripts
node scripts/bootstrap/run.mjs direct
node scripts/bootstrap/protected-run.mjs protected
node scripts/bootstrap/protected-run.mjs reject
node scripts/bootstrap/lifecycle-run.mjs lifecycle
node scripts/bootstrap/host-adapter-run.mjs
node scripts/bootstrap/host-adapter-tool-run.mjs
node scripts/bootstrap/host-adapter-reload-run.mjs reload
node scripts/bootstrap/host-adapter-reload-run.mjs lifecycle
node scripts/bootstrap/host-adapter-crash-run.mjs
node scripts/bootstrap/host-adapter-tool-denial-run.mjs denials
node scripts/bootstrap/host-adapter-tool-denial-run.mjs collision
node scripts/bootstrap/build-adapter-bundles.mjs  # regenerate bundles after closure changes
```

Recipe for a new session: read `AGENTS.md`, this file, and the relevant spec; run
`npm run check:ci`; never claim a target result you did not execute on it.

---

## 9. Documentation map

| Topic                                   | Canonical document(s)                                                                                                              |
| --------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| Master plan, phases A–G, support status | `docs/membrane-roadmap.md`, `docs/threat-model.md`                                                                                 |
| Repository rules                        | `AGENTS.md`, `CONTRIBUTING.md`, `SECURITY.md`                                                                                      |
| Bootstrap/pi proof                      | `docs/bootstrap-verification-contract.md`, `docs/pi-canary-harness.md`                                                             |
| Manifest/lock/RPC/SDK schemas           | `docs/capability-manifest-spec.md`, `docs/capability-lock-format.md`, `docs/capability-rpc-wire-spec.md`, `docs/guest-sdk-core.md` |
| Static audit/tiering                    | `docs/static-audit-spec.md`, `docs/adr/0003-static-audit-and-tier-classification.md`                                               |
| Pure policy layer (Phase D)             | `docs/host-policy-spec.md`, `docs/bootstrap-verification-contract.md`                                                              |
| Kernel harness (Phase E)                | `docs/kernel-runtime-spec.md`, `docs/adr/0004-kernel-runtime-and-supply-chain.md`                                                  |
| Host adapter (Phase F)                  | `docs/host-adapter-spec.md`                                                                                                        |
| Hooks/UI mediation (Phase F gate)       | `docs/adr/0006-hooks-and-ui-mediation.md`, `docs/declarative-ui-spec.md`                                                           |
| Tier 2 OS sandbox/CLI (Phase G)         | `docs/tier2-os-sandbox-spec.md`, `docs/adr/0005-tier2-os-sandbox-and-consent.md`                                                   |
| Trace/quarantine CLI (Phase G)          | `docs/trace-quarantine-cli-spec.md`, `docs/adr/0007-trace-and-quarantine-cli.md`                                                   |
| Invariant catalog                       | `docs/capability-schema-invariants.md`                                                                                             |
