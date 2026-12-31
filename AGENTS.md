# AGENTS.md

## Status and trust boundary

- Repository hardening and pi source/bootstrap/lifecycle proof are implemented. The Phase E kernel runtime and supply-chain contract is frozen in `docs/kernel-runtime-spec.md` and `docs/adr/0004-kernel-runtime-and-supply-chain.md`; the two kernel-harness backends are not a production isolation kernel or supported capability membrane. Tier 2 OS-sandbox harness evidence exists under `src/membrane/tier2/`, `runtime/tier2-appcontainer/`, and `scripts/tier2/`: `npm run tier2:linux` reports 18 case entries on Ubuntu 24.04 x64 with the supervisor recorded as `supervisorUid: 0`, and `npm run tier2:windows` reports 16 case entries on Windows Server 2025 x64; both harnesses include the mandatory quarantine admission cases (`TIER2-QUARANTINE-DENIED`, `TIER2-QUARANTINE-MALFORMED`, `TIER2-QUARANTINE-RELEASED`) proving pre-spawn refusal with zero `host_spawn`. Several resource, descriptor, lifecycle, profile, and journaling controls were found not to prove their stated property during review; the targeted fixes and target-specific reruns have landed, but these remain harness-qualification runs and are not proof of the full confinement contract. Windows 11 x64 and unprivileged Linux launch remain `not-run`. These are checked-in native/helper payload probes only. `membrane.tier2-policy-pack.v2` binds wrapper-owned `membrane approve` consent (`npm run membrane`) to the exact artifact closure and sandbox program/profile; every launch consumes a branded one-use authorization and stages approved bytes and limits in a fresh wrapper-owned root. Linux enforces tree-wide cgroup-v2 memory/CPU budgets, and Windows uses AppContainer plus Job Object limits. Approval replacement is serialized and lifecycle/mediation decisions are journaled before effects; UI ingestion is bounded before cloning and recursively sanitized with monotonic quotas. Host mediation consumption (egress firewall, phantom secret proxy, UI frame guard) exists under `src/membrane/host/tier2-mediation.mjs` and `tier2-ui-mediation.mjs` with real public egress and real renderer surfaces still `not-run`. This is Tier 2 harness evidence only — no Tier 2 guest compatibility, supported-host, or production confinement claim exists. A backend-neutral supervisor, bounded request envelope, host policy mediation, trap/disposal sequencing, traces, and evidence builder exist under `src/membrane/kernel/`. Both kernel-harness backends exist: a QuickJS-WASI worker (`npm run kernel:quickjs`) and a pinned Wasmtime `51.0.2` Rust daemon running the QuickJS-WASI reactor (`npm run kernel:wasmtime`). Their direct baselines and protected suites exercise `MI-CPU-001`, `MI-MEM-001`, and `MI-CRASH-001` on Ubuntu 24.04 x64 and the Windows x64 CI environment under Node 22.19.0/24.9.0, and `npm run kernel:parity` proves 10/10 normalized cross-kernel scenarios. This is a kernel-harness gate only. The Phase F host-adapter contract is frozen in `docs/host-adapter-spec.md`; a persistent kernel host session exists for both the QuickJS and Wasmtime harnesses under `src/membrane/kernel/`, and a real pi adapter under `src/membrane/host/` covers wrapper-owned policy-pack admission, full adapter import-closure verification, digest binding, protected startup, tool registration after `session_start`, shutdown disposal, and a real public-provider model-issued tool call. The startup and tool-call smoke cases run through both the QuickJS and Wasmtime backends. On Windows Server 2025 x64 and Ubuntu 24.04 x64 under Node 22.19.0, both backends also pass the fixture-scoped `PI-HOST-ADAPTER-RELOAD-ORDER` smoke case, requiring a fresh post-reload turn and epoched host evidence with observed backend exit, zero retained supervisor resources, and no stale `kernel_echo` registration visible to the new adapter epoch. Both backends likewise pass `PI-HOST-ADAPTER-LIFECYCLE-RELOAD` for two consecutive reloads. Both backends also pass `PI-HOST-ADAPTER-CRASH` on those targets: the approved guest registers `kernel_echo`, traps during a real model-issued invocation after readiness, returns only terminal `E_TRAP_DESTROYED` denials (including after reload), and both epochs report observed backend exit, zero retained supervisor resources, and no stale `kernel_echo` at the next epoch; this completes the host-adapter scope of `MI-CRASH-001` for the exercised tool registration and is not general guest cleanup evidence. Both backends also pass `PI-HOST-ADAPTER-TOOL-DENIALS` and `PI-HOST-ADAPTER-TOOL-COLLISION` on those targets: wrapper-owned denial evidence records reserved, out-of-scope, mixed-batch, and override denials with only approved `kernel_echo` registered and callable, and a sibling-owned pi name is denied with `E_TOOL_OWNERSHIP` with zero adapter registrations; together these complete the host-adapter scope of `MI-TOOL-001` for the exercised registration boundary. Both backends also pass `PI-HOST-ADAPTER-RESULT-BOUND` on those targets: a real public-provider model-issued hostile tool result is sanitized before pi sees it, a scrubbed-key collision is rejected with `E_SCHEMA_INVALID` and exact bounded error text, and the exact final assistant text, complete adapter lifecycle trace, and graceful host exit are verified; this is fixture-scoped result-bound evidence for the exercised path only and is not general guest cleanup or hook/UI/network evidence. Both backends also pass `PI-HOST-ADAPTER-ENV-PROBE` on those targets: a real public-provider model-issued environment probe reports no forbidden guest globals or Function-constructor types, unreadable `process.env`, host process unreachable from the guest Function constructor, and denied `fs`/`secrets` capability requests returning `E_CAP_DENIED`, with exact bounded result shape, complete adapter lifecycle trace, and graceful host exit; this is fixture-scoped environment-probe evidence for the exercised path only and is not general environment isolation, hook/UI/network, or general guest cleanup evidence. Both backends also pass the fixture-scoped `PI-HOST-ADAPTER-ENV-DIAG` (`MI-ENV-002` raw-diagnostic sanitization boundary) on those targets: a hostile-error-frame guest carrying a secret, absolute host path, environment value, and forbidden control bytes is discarded by the host in favor of the exact bounded `E_CAP_DENIED` fixed text, with no raw secret, path, environment value, or control byte reaching the transcript, report, or trace; this is fixture-scoped raw-diagnostic evidence for the exercised bounded-failure path only and is not general raw-diagnostic sanitization, hook/UI/network, or general guest cleanup evidence. Both backends also pass the fixture-scoped `PI-HOST-ADAPTER-HOOK-MUTATION` (`MI-HOOK-001`) and `PI-HOST-ADAPTER-HOOK-FORGED-SENDER` (`MI-HOOK-002`) cases on those targets: the host ignores a guest mutation intent and journals a durable denial, and rejects a forged hook sender/subscribe with a host-owned sender; `PI-HOST-ADAPTER-UI-ESCAPE` (`MI-UI-001`), `PI-HOST-ADAPTER-UI-QUOTA` (`MI-UI-002`), and `PI-HOST-ADAPTER-RATE-QUARANTINE` (`MI-RATE-001`) cover the exercised declarative escape-rejection, quota-drop/accounting, and flood-quarantine boundaries only (every `ui_frame_drop` reason class records one breaker strike; the adapter failure threshold is 5, tripping quarantine on the fifth strike and denying later requests `E_GUEST_QUARANTINED`/`ui.quarantine` without disposing on trip). The bootstrap-layer `PI-LIFECYCLE-RELOAD` case passes on both retained targets; the Phase F host-adapter-scope reload cases are recorded separately and remain as documented below. The tool-call smoke case is not `MI-TOOL-001`: registration denials are proven separately above, while network (`MI-NET-001`/`MI-NET-002`) and general guest cleanup remain `not-run`. No general host-adapter support is claimed, and no supported-host, Tier 0/1 compatibility, Tier 2, OS-sandbox, or production confinement claim exists. A manifest/lockfile schema layer with strict ingestion and a pre-flight static audit plus tier classification exist under `src/membrane/` as analysis only; they enforce nothing at runtime. A guest SDK payload/schema layer now also exists under `src/membrane/sdk/` as analysis only, providing the documented vocabulary, payload validators, and a fake-transport session with bidirectional frame validation. Its schema-layer tests cover payloads only; it is not a guest runtime and enforces nothing at runtime. A host policy pure decision layer now also exists under `src/membrane/policy/` as analysis only, covering all seven Phase D slices: frozen decision records and a duplicate-rejecting journal, capability group evaluation, fixed-order tool registration authorization, deterministic epoch disposal, a fail-closed circuit breaker, synchronous UI frame quotas, phantom secret injection plans, and two-phase exact-match egress authorization with pure IP classification. Its `MI-POL-001..010` cases execute under `node --test`, with architecture and composition guards; these tests use test doubles only. It is not a guest runtime, kernel, host adapter, renderer, DNS/egress sender, secret store, or cleanup mechanism, and it enforces nothing at runtime. A read-only `membrane trace` CLI now validates and summarizes only the existing bootstrap-trace and host-evidence JSONL schemas as CLI/schema-layer analysis; it is not trace authentication, an evidence pass, or an `MI-*` status upgrade. `membrane quarantine` is implemented as a CLI/store/launch-gate slice (pure store schema/matching, atomic serialized replacement, both CLI actions, and a mandatory pre-spawn gate on the wired Tier 2 launchers: `launchLinuxTier2`/`launchWindowsTier2` require an absolute wrapper-owned `quarantinePath` and cannot skip the gate, with the gate and its store closure bound into both sandbox profiles' `programArtifacts`) with 24 core/IO/CLI tests, 7 spawn-recorder launch-gate tests, and 7 architecture guards; target-specific pre-spawn refusal evidence (`TIER2-QUARANTINE-DENIED`, `TIER2-QUARANTINE-MALFORMED`, `TIER2-QUARANTINE-RELEASED`) is recorded for the two retained Tier 2 harnesses only (Ubuntu 24.04 x64 under `sudo` with `supervisorUid: 0` and Windows Server 2025 x64, 2026-12-27), while enforcement on any other host/platform/launcher/Tier 2 backend remains `not-run`, and the unit/process tests are not runtime containment. The same durable quarantine admission gate is implemented for Tier 0/1 managed host-adapter launches (`createProtectedPlan` requires an absolute wrapper-owned `quarantinePath` when a policy pack is supplied and consults the gate after pack admission before run-root creation or `host_spawn`; `loadAdapterConfig` requires the closed absolute `TONO_QUARANTINE_FILE` value and re-checks the store before backend creation, with `approvalId` excluded from matching); the real-pi `PI-HOST-ADAPTER-QUARANTINE` CI case (denied, re-approved, malformed, released) is wired into both retained workflows and its fixture-scoped target-specific evidence passes on the retained matrix (Ubuntu 24.04 x64 and Windows Server 2025 x64, Node 22.19.0, QuickJS and Wasmtime; 2026-12-29, main@`2f8f136`). No durable quarantine enforcement claim exists outside that target-specific evidence; enforcement on any other host/platform/launcher/Tier 2 backend, the lower-level authorization-direct backend stage, and cleanup or automatic revocation remain `not-run` or unproven.
- Protection applies only to `membrane-pi` and `membrane-dsh`; direct host invocation is outside the boundary. DSH/Cordis and `dsh-Go` remain unproven and excluded.
- Never claim host/Node/OS support, guest capability enforcement, Tier-1/2 kernel confinement, or guest cleanup without target-specific passing evidence.
- No-op adapter startup and disposal evidence is not guest security or cleanup evidence.

## Exact commands

Requirements: Node.js 22.19.0 or newer. The Phase E Wasmtime daemon also requires Rust
1.100.1 as pinned by the root `rust-toolchain.toml`. pi and DSH later require their own exact
Node/runtime matrix.

```sh
npm ci                       # install the committed lockfile; scripts disabled by .npmrc
npm run format               # format all supported files
npm run format:check         # formatting validation
npm run lint                 # strict ESLint validation
npm run typecheck            # strict TypeScript checking of JavaScript; no emit
npm test                     # all Node built-in unit/integration tests
npm run audit                # fail on high/critical dependency advisories
npm run check                # format, lint, types, and tests
npm run check:ci             # complete required local verification
npm run kernel:quickjs       # QuickJS direct baselines and admitted runtime evidence
npm run kernel:wasmtime      # build the pinned Rust daemon and run Wasmtime evidence
npm run kernel:parity        # compare normalized decisions/effects across both kernels
npm run membrane -- approve --manifest <path> --entry <path> --lock <path> --approval-id <id>
npm run membrane -- inspect --manifest <path> --entry <path> --lock <path>
npm run membrane -- trace --schema <bootstrap-trace|host-evidence> --file <path>
npm run membrane -- quarantine --action <quarantine|release> --manifest <path> --entry <path> --lock <path> --quarantine <path> [--reason <text>] [--artifact <path>]...
npm run tier2:linux          # Tier 2 bubblewrap+seccomp evidence (Ubuntu 24.04 x64 only; unsupported elsewhere)
npm run tier2:windows        # Tier 2 AppContainer evidence (Windows Server 2025 x64 only; unsupported elsewhere)
cargo fmt --manifest-path runtime/wasmtime-daemon/Cargo.toml -- --check
cargo clippy --locked --manifest-path runtime/wasmtime-daemon/Cargo.toml --all-targets -- -D warnings
cargo test --locked --manifest-path runtime/wasmtime-daemon/Cargo.toml
cargo audit --file runtime/wasmtime-daemon/Cargo.lock
```

The Node sources have no transpile step; Node executes `.mjs` directly. The Phase E Rust daemon is built by Cargo from the pinned lockfile and toolchain. Do not add a transpiler, alternate Node test runner, or additional build system without a concrete requirement and ADR.

Initial pi proof harness commands require exact Node 22.19.0 or newer:

```sh
npm ci --prefix fixtures/host-investigation/pi --ignore-scripts
node scripts/bootstrap/run.mjs direct
node scripts/bootstrap/protected-run.mjs protected
node scripts/bootstrap/protected-run.mjs reject
node scripts/bootstrap/lifecycle-run.mjs lifecycle
node scripts/bootstrap/host-adapter-run.mjs
node scripts/bootstrap/host-adapter-tool-run.mjs
node scripts/bootstrap/host-adapter-result-bound-run.mjs
node scripts/bootstrap/host-adapter-env-probe-run.mjs
node scripts/bootstrap/host-adapter-env-diag-run.mjs
node scripts/bootstrap/host-adapter-reload-run.mjs reload
node scripts/bootstrap/host-adapter-reload-run.mjs lifecycle
node scripts/bootstrap/host-adapter-crash-run.mjs
node scripts/bootstrap/host-adapter-tool-denial-run.mjs denials
node scripts/bootstrap/host-adapter-tool-denial-run.mjs collision
node scripts/bootstrap/host-adapter-quarantine-run.mjs
node scripts/bootstrap/build-adapter-bundles.mjs # regenerate committed adapter bundles after import-closure changes
```

Optional pre-commit secret checks require `pre-commit` installed in an isolated environment:

```sh
pre-commit install
pre-commit run --all-files
```

CI also runs Gitleaks over complete history. Run `git status` and `git diff` before staging.

## Architecture and evidence boundaries

- `scripts/bootstrap/` will own launcher/harness mechanics; `fixtures/bootstrap/` will own canaries and no-op adapters. Keep proof fixtures out of production launcher code.
- Each host has an independent adapter and exact-version compatibility evidence. Do not share assumptions between pi and Cordis/DSH APIs.
- Trusted configuration, adapter identity, state directories, and launch arguments are wrapper-owned. Caller input cannot override them.
- `reports/bootstrap/raw/`, traces, host homes, sessions, and other generated/local state are never committed.
- Curated evidence must be reproducible and sanitized. Never hand-edit generated evidence to obtain a pass; `not-run` and `unsupported` are not passes.
- Every protected canary requires a working direct-launch negative baseline. Rejection cases must prove no `host_spawn`, not merely no canary output.
- Do not patch host cores, depend on private host APIs, or treat DSH plugin row order as a trust boundary.
- Future capability code will live under `src/membrane/` for host controller policy/runtime concerns. Keep proof fixtures in `fixtures/bootstrap/` and launch/harness mechanics in `scripts/bootstrap/`; do not blur trusted adapter code with proof fixtures.
- Tier 0/Tier 1 guests use the capability membrane. Tier 2 native-bound guests use a separate external OS-sandboxed subprocess contract; they must never execute native code in-process.
- Approved manifests/lockfiles are security boundaries. Guests receive no host capability, node builtin, secret, socket, handle, timer, or function unless explicitly granted.
- Rust/QuickJS runtime dependencies require a dedicated dependency and supply-chain ADR before implementation.

## Hard prohibitions

- **Don't** use `@ts-ignore`, `@ts-expect-error`, `eslint-disable`, broad allowlists, or relaxed compiler/linter settings. **Instead** fix the underlying type/rule violation. **Because** suppressions hide safety regressions.
- **Don't** swallow exceptions or convert failed/unrun checks into passes. **Instead** propagate structured failures and report `not-run` honestly. **Because** managed launches must fail closed.
- **Don't** weaken/delete tests, negative controls, timeouts, or assertions to make CI green. **Instead** repair the implementation or fixture root cause. **Because** vacuous tests create false security claims.
- **Don't** use `--no-verify`, force-push, amend/rebase pushed shared commits, or commit directly to `main`. **Instead** use a focused branch and fix the blocking check. **Because** public history and guardrails must remain auditable.
- **Don't** commit secrets, real sessions, private URLs, personal emails, absolute local paths, or prompt scratchpads. **Instead** use dummy fixtures and sanitized evidence. **Because** this repository and its history are public.
- **Don't** add floating dependencies/actions or enable dependency lifecycle scripts silently. **Instead** verify registry provenance/license, pin exactly, update the lockfile, and document any reviewed exception. **Because** installation is an execution boundary.
- **Don't** use `node:vm`, bare worker threads, dynamic require/import, or in-process plugin tricks as security isolation. **Instead** use the approved capability kernel and OS sandbox with adversarial proofs. **Because** these mechanisms are not effective security boundaries for hostile plugins.
- **Don't** let guests read host credentials, mutate tool arguments silently, shadow tools, render raw terminal escapes, flood UI/events, bypass caps, or retain registrations. **Instead** default deny, namespace tools, sanitize UI, enforce quotas, and sweep host resources by plugin/instance epoch. **Because** a compromised guest must have bounded blast radius.
- **Don't** treat `dev-unpinned`, offline mode, `node:vm`, digest-on-disk alone, plugin order, or offline mode as proof of containment. **Instead** record explicit trust state, TOCTOU-aware integrity checks, and target-specific passing tests. **Because** these do not meet the required security boundary.

## Git and PR rules

- Use one short-lived `chore/`, `feat/`, `fix/`, `sec/`, `ci/`, or `docs/` branch per plan step or reviewable sub-step.
- Use atomic Conventional Commits. Stage explicit paths after inspecting status and diffs; never blindly use `git add -A` around scratch state.
- Keep `AGENTS.md` canonical. Do not create conflicting tool-specific copies.
- Sole-maintainer review is not independent security approval; record that limitation explicitly.

## Definition of done

Before every PR, run `npm run check:ci` and the secret scan, inspect the final diff, and report actual outputs. Every new security claim needs its required positive and negative evidence. All retained host/platform combinations must be classified honestly, with unsupported targets excluded.
