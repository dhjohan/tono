# Membrane roadmap

- Status: Approved roadmap
- Date: 2026-12-09
- Foundational evidence: `docs/adr/0001-trust-bootstrap.md`, `docs/bootstrap-verification-contract.md`, `docs/pi-canary-harness.md`
- Proof status: Experimental — bootstrap, rejection, and lifecycle proof passes for the retained matrix (pinned pi host `1.8.0`, exact Node.js `22.19.0`, tested Ubuntu 24.04 x64, and Windows 11 x64)

This roadmap is the final strengthened version of the original Membrane plan. It preserves the bootstrap-first ordering and adds the production capability membrane required to protect guests after they execute.

Nothing in this roadmap claims capability-membrane support until its implementation gate and evidence pass. The current experimental proof does not establish capability enforcement, guest confinement, Tier 1/2 compatibility, support for any Tier 0/1/2 guest, DSH/Cordis or `dsh-Go` support, macOS support, Web/TUI support, guest cleanup, or production deployment. Protected launch proof for pi is established at the bootstrap layer only, and no support beyond the retained tested matrix is claimed.

---

# 1. Master objective

For every supported host launch, Membrane must establish:

1. No untrusted native extension executes before trusted adapter initialization.
2. Invalid managed launches fail before host spawn.
3. A loaded guest cannot read host secrets, escape CPU/memory confinement, mutate host tool arguments silently, shadow tools, flood the host UI, inject terminal escapes, or retain host resources after reload/crash/termination.
4. Tier 0/Tier 1 logic/UI plugins and Tier 2 native-bound plugins have separate, explicit confinement contracts.
5. Support claims require target-specific executable evidence and never inherit between host, Node.js, OS, architecture, or launch surface.

---

# 2. Existing foundation

Already implemented and proven at the bootstrap layer:

```text
Repository hardening
Trusted-launch policy
Strict trace schema
Direct pi canary baselines
Protected pi startup with zero external canaries
Protected rejection before host_spawn
pi lifecycle invariants
```

The following foundation slices are merged:

```text
feat/manifest-schema            schema slice: merged
fix/membrane-canonical-ingestion canonical ingestion remediation: merged
fix/bootstrap-evidence-contract bootstrap evidence contract: merged
```

The `feat/guest-sdk-core` guest SDK schema slice is merged into `main`
(`sec/membrane-regression-hardening`, PR #19).

Current bootstrap-layer lifecycle evidence covers:

```text
PI-LIFECYCLE-NEW
PI-LIFECYCLE-RESUME
PI-LIFECYCLE-IMPORT
PI-LIFECYCLE-FORK
PI-LIFECYCLE-RELOAD
```

Current limitations:

- No host capability policy is enforced after adapter readiness.
- A two-backend kernel-harness guest runtime now exists, but no production isolation
  kernel or host-adapter guest integration exists.
- The guest SDK payload/schema layer remains analysis only; the kernel harness executes
  checked-in fixture source, not an arbitrary supported guest bundle.
- Tier 0/1 fixture scenarios execute in the kernel harness; no Tier 0/1 guest compatibility,
  host support, or Tier 2 runtime claim exists.
- No real plugin guests are loaded.
- DSH/Cordis remain excluded until runtime composition is proven.
- `dsh-Go` is a separate uninvestigated target.
- macOS remains excluded.
- pi TUI and DSH Web/TUI surfaces are not claimed.

---

# 3. Final architecture

```text
Host process
  ├── Unpatched host core
  ├── Membrane host adapter
  ├── Host Controller
  │   ├── Capability Policy Engine
  │   ├── Tool Namespace Guard
  │   ├── Disposer Arena
  │   ├── Phantom Secret Proxy
  │   ├── Egress Firewall
  │   ├── UI Frame Sanitizer
  │   └── Circuit Breaker
  └── Trusted Membrane adapter
        │
        │ capability RPC
        ├── Tier 0/1 guest
        └── Tier 2 external OS sandbox
```

Security-critical rule:

> A guest never receives a real Node.js object, native object, host secret, host filesystem handle, host socket, host timer reference, or raw UI writer.

Tier semantics:

| Tier   | Purpose                                            | Kernel                                         | Status                       |
| ------ | -------------------------------------------------- | ---------------------------------------------- | ---------------------------- |
| Tier 0 | Logic, tools, hooks, routers, declarative settings | Capability membrane                            | Planned                      |
| Tier 1 | Host-safe custom UI                                | Capability membrane plus declarative UI bridge | Planned                      |
| Tier 2 | OS/native-bound legacy plugins                     | External OS-sandboxed subprocess               | Deferred until separate gate |

The Tier 0/Tier 1 rows remain support-unclaimed: the Phase E kernel harness executes fixture
scenarios through both kernels, but no pi/DSH host adapter or arbitrary plugin compatibility
is claimed.

---

# 4. Phases and gates

## Phase A — Plan reconciliation and threat model

Purpose: freeze the strengthened plan.

Deliverables:

- `docs/membrane-roadmap.md`
- `docs/threat-model.md`
- `docs/adr/0002-capability-membrane.md`
- Updated target status and verification contract.
- Updated `AGENTS.md` future boundaries without claiming implementation.

Gate:

- Every threat maps to a phase and test ID.
- Existing bootstrap proof remains labeled bootstrap-only.
- No current doc claims capability enforcement.

---

## Phase B — Capability schema and static pre-flight

Purpose: define guest identity, grants, and incompatible-pattern detection.

Deliverables:

- `docs/capability-manifest-spec.md`
- `docs/capability-lock-format.md`
- `docs/capability-rpc-wire-spec.md`
- `docs/declarative-ui-spec.md`

Implementation slices:

1. Manifest schema.
2. Lockfile integrity fields and lock verification.
3. Static audit for forbidden Node imports, dynamic code, and native dependency signals.
4. Tier classification with explainable output.

Gate:

- Tests reject malformed manifests.
- Tests reject entry-hash mismatch.
- Tests reject capability escalation not present in approved lockfile.
- Static audit has positive and negative test fixtures.
- Tier 2 detection has real positive fixture.

Status (2026-12-09, updated 2026-12-10): implementation slices 1 and 2 are merged in
`feat/manifest-schema`. The manifest, lockfile, and RPC wire schemas are frozen in
`docs/capability-manifest-spec.md`, `docs/capability-lock-format.md`, and
`docs/capability-rpc-wire-spec.md`, with strict validators under `src/membrane/`
and failing-closed tests under `tests/membrane/`. Slices 3 and 4 are merged in
`feat/static-audit`: the static audit (`src/membrane/audit/`) and tier classification
are implemented as pre-flight analysis only, governed by
`docs/static-audit-spec.md` and `docs/adr/0003-static-audit-and-tier-classification.md`,
and `docs/declarative-ui-spec.md` is frozen for Phase D. The Phase B gate is met for
its test-based criteria. Nothing in this phase enforces capabilities, confines guests,
runs guest code, or establishes host support: analysis is not enforcement.

---

## Phase C — Guest SDK and RPC core

Purpose: define the guest API before kernel selection.

Deliverables:

- `docs/guest-sdk-core.md`
- `docs/guest-sdk-pi.md`
- `docs/guest-sdk-cordis.md`

### Implemented status

The frozen guest SDK vocabulary is documented in `docs/guest-sdk-core.md`, with the
pi surface mapping in `docs/guest-sdk-pi.md` and the Cordis exclusion sketch in
`docs/guest-sdk-cordis.md`. Under `src/membrane/sdk/`, the SDK payload validator layer
covers capability requests and decisions, tool registration batches, fetch, VFS, KV,
abort, console capture, UI frames, and the deterministic boot batch. The fake-transport
`src/membrane/sdk/session.mjs` validates every outgoing request and every incoming
response with `validateFrame` in both directions.

The schema-layer integration tests `tests/membrane/sdk-session.test.mjs` and
`tests/membrane/sdk-schemas.test.mjs` cover `MI-SDK-001..010`. The boundary guard
`tests/architecture/sdk-boundary.test.mjs` covers the source-layer separation.

The Phase C gate criteria are met at the schema layer only: no SDK method exposes a
real host object; no dynamic capability escalation path exists in the payload layer;
registration batches are atomic or fail-closed; and raw functions, class instances,
and host handles never cross `validateFrame` in either direction.

Implementation slices:

1. Capability-denied errors and error codes.
2. Sandboxed `fetch` proxy API.
3. Virtual filesystem API.
4. KV storage API.
5. AbortController and cancellation propagation.
6. Console capture.
7. UI frame commit API.
8. Deterministic registration batch boot.

Gate:

- No SDK method exposes a real host object.
- No dynamic capability escalation path.
- Registration batch is atomic or fail-closed.
- Guest cannot pass raw functions across RPC.

### Non-claims

This phase is analysis/schema-layer work only: it provides no guest runtime, no
isolation kernel, no capability enforcement, no guest confinement, and no Tier 1/2
runtime behavior or tier enforcement. It establishes no host support for the SDK and
no DSH/Cordis or `dsh-Go` support. DSH/Cordis remains `unsupported`, and its runtime
evidence is `not-run`; neither status is a pass. There is no macOS support, no
Web/TUI surfaces, and no production deployment.

---

## Phase D — Host-side safety systems

Purpose: enforce policy before any guest runtime is trusted.

Implementation slices:

1. Capability Policy Engine.
2. Tool Namespace Guard.
3. Disposer Arena.
4. Circuit Breaker.
5. UI Frame Sanitizer.
6. Phantom Secret Proxy.
7. Egress Firewall.

Gate:

- Denied capabilities produce `E_CAP_DENIED` traces.
- Tool overriding fails without signed lockfile authorization.
- Reload and crash sweeps registrations deterministically.
- Frame limits are enforced synchronously on the host render path.
- Secret headers are injected only at the host egress boundary.

### Implemented status

The contract is frozen in `docs/host-policy-spec.md`, with the policy invariants
`INV-POL-001..008` in `docs/capability-schema-invariants.md` §6.7 and the
`MI-POL-001..010` case matrix in `docs/bootstrap-verification-contract.md`.

All seven slices are implemented at the **pure host-policy decision layer**:

| Slice                    | Implementation                                                                                         |
| ------------------------ | ------------------------------------------------------------------------------------------------------ |
| Capability Policy Engine | `src/membrane/policy/decision.mjs`, `group-evaluation.mjs` (merged PR #22, tip `4995d27`)              |
| Tool Namespace Guard     | `src/membrane/policy/tool-namespace.mjs` (merged PR #22, tip `4995d27`)                                |
| Disposer Arena           | `src/membrane/policy/disposer-arena.mjs` (`e6595e0`, `dbfd854`)                                        |
| Circuit Breaker          | `src/membrane/policy/circuit-breaker.mjs` (`e6805e2`)                                                  |
| UI Frame Sanitizer       | `src/membrane/policy/ui-frame-guard.mjs`, `ui-decision.mjs` (`f37bdf7`, `4d098b5`)                     |
| Phantom Secret Proxy     | `src/membrane/policy/phantom-secret-proxy.mjs`, shared `src/membrane/secret-reference.mjs` (`f66dd2c`) |
| Egress Firewall          | `src/membrane/policy/egress-firewall.mjs`, `src/membrane/ip-address.mjs` (`4054c3a`)                   |

Decision durability, duplicate-ID rejection, and the evaluation-first records for
the merged slices are implemented with `src/membrane/policy/decision-journal.mjs`
and the supporting policy updates (`ddeb5d8`, `57da1cb`). The layer remains pure:
structured plain-JSON inputs in, frozen records out, no IO, timers, DNS, sockets,
renderer, secret store, or guest evaluation. The approved manifest and lockfile
remain the only scope source; policy code can narrow but never widen them.

The `MI-POL-001..010` cases execute in `node --test` under
`tests/membrane/policy-*.test.mjs`. The architecture guard
`tests/architecture/policy-case-matrix.test.mjs` requires every frozen case ID to
have exactly one non-skipped executable declaration. Cross-component ordering and
zero-side-effect denial paths are covered by
`tests/membrane/policy-composition.test.mjs` using test doubles only.

The Phase D gate above is not fully satisfied at runtime. It is interpreted here
as two distinct evidence levels:

| Gate criterion                                                  | Pure-layer evidence                                                        | Runtime status                                                                                                                                     |
| --------------------------------------------------------------- | -------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------- |
| Denied capabilities produce `E_CAP_DENIED` traces               | Frozen decision records, journal, `MI-POL-001`                             | Scoped host-adapter denial evidence for exercised paths: pass; broader runtime capability enforcement: `not-run`                                   |
| Tool overriding fails without signed lockfile authorization     | Fixed-order authorization and zero-commit evidence, `MI-POL-002`/`003`     | Scoped host-adapter registration boundary: pass; broader registry integration: `not-run`                                                           |
| Reload and crash sweeps register deterministically              | Deterministic epoch sweep and isolation evidence, `MI-POL-004`/`005`       | Kernel-harness crash cleanup: pass; host-adapter cleanup for the exercised tool registration: pass; broader resource classes: `not-run`            |
| Frame limits are enforced synchronously on the host render path | Stage-`ui` guard, quota tests, fake-render ordering, `MI-POL-007`          | Scoped host-adapter UI boundary (escape rejection, quota drops, flood quarantine): pass; real renderer surfaces and broader integration: `not-run` |
| Secret headers are injected only at the host egress boundary    | Placeholder-only plans, read denials, fake-egress resolution, `MI-POL-008` | Real secret store and egress sender: `not-run`                                                                                                     |

Passing the pure-layer tests does not establish capability enforcement,
confinement, host support, or a completed Phase D runtime gate.

### Non-claims

The implemented slices are pure decision-layer work. They provide no host adapter,
renderer, DNS resolver, network sender, or secret store, and they do not by themselves
establish capability enforcement on a supported host, guest confinement, host-level guest
cleanup, Tier 1/2 compatibility, or tier enforcement. The Phase E kernel harness separately
provides fixture-level crash disposal evidence, but the Phase D host-adapter runtime rows
remain `not-run`. The project establishes no host support and no DSH/Cordis or `dsh-Go`
support; DSH/Cordis remains `unsupported` and its runtime evidence is `not-run`, and neither
status is a pass. There is no macOS support, no Web/TUI surfaces, and no production
deployment. A passing policy schema test means a decision record, drop, plan, or sweep
record is well-formed for the boundary, and nothing more.

---

## Phase E — Kernel implementation and tier gates

Purpose: isolate guests without pretending in-process isolation is sufficient.

Status (2026-12-13): the runtime and supply-chain contract is frozen in
`docs/kernel-runtime-spec.md` and `docs/adr/0004-kernel-runtime-and-supply-chain.md`.
The backend-neutral supervisor, bounded envelope, policy mediation, terminal disposal
ordering, trace records, and evidence builder are implemented. Both backends execute the
same admitted `.mjs` scenario corpus:

- `npm run kernel:quickjs` runs a QuickJS-WASI worker with host interrupt, heap/stack limits,
  external deadlines, and observed termination.
- `npm run kernel:wasmtime` builds the pinned Rust daemon and runs the QuickJS-WASI reactor
  under Wasmtime `51.0.2`, with fuel, epoch deadlines, store/JS memory limits, and observed
  process termination.

Both harnesses run sacrificial direct baselines plus admitted protected cases and write
ignored raw evidence. `npm run kernel:parity` runs 10 paired scenarios through both kernels
and compares normalized decisions, scopes, effects, trace sequence, trap class, and disposal.

**Kernel-harness gate (2026-12-13): met on the retained matrix** at parity tip `c2745e0`.
The exact commands passed on Ubuntu 24.04 x64 and the Windows x64 CI environment under Node
22.19.0 and 24.9.0, with Rust 1.100.1 for the daemon:

```text
npm run kernel:quickjs
npm run kernel:wasmtime
npm run kernel:parity
```

Parity result: 10/10 scenario keys. The QuickJS and Wasmtime protected suites each cover
`MI-CPU-001`, `MI-MEM-001`, and `MI-CRASH-001`; every protected case has a direct negative
baseline, and the Rust dependency graph passes RustSec `cargo audit`. Trap-class labels are
best-effort diagnostics rather than authenticated cause evidence: the Wasmtime daemon infers
`memory` from guest-controlled exception text containing `"out of memory"`, and the QuickJS
worker's run-path checks are also message-based. The memory ceiling and terminal
trap-disposal containment do not depend on the label, so `MI-MEM-001` does not authenticate
the cause of every `memory` label.

This gate is kernel-harness evidence only. It does not establish pi/DSH host support,
arbitrary plugin compatibility, real rendering/network/secret/filesystem behavior, Tier 2,
OS-sandbox confinement, production deployment, or any retained host as `supported`.

Order:

1. QuickJS-WASI worker fallback first.
2. Wasmtime Rust daemon second.

Non-negotiable runtime rules:

- `node:vm` is never used as a security boundary.
- Bare `node:worker_threads` is never claimed as sufficient isolation.
- A trapped guest instance is destroyed and never resumed.
- Fuel, epoch, and memory deadlines are enforced outside guest JS control.
- Tier 1 UI frames remain declarative and host-validated.

Gate:

- QuickJS worker passes `MI-CPU-001`, `MI-MEM-001`, and `MI-CRASH-001`.
- Wasmtime daemon passes the same tests with trap-destroy disposal.
- Both kernels produce the same capability decisions.
- Both failures are fail-closed.

### Non-claims

The QuickJS worker remains an experimental fallback and is not hardware or OS isolation.
The Wasmtime daemon is a separate process plus the Wasmtime sandbox, not an OS sandbox and
not a Tier 2 contract. The kernel-harness backends are not themselves an arbitrary guest
bundle, real host IO, a pi/DSH adapter, Tier 1 UI rendering, or a supported host target.
Phase F fixture-scoped host-adapter evidence is recorded separately; network, raw-diagnostic
environment, and general guest cleanup cases remain `not-run`.

---

## Phase F — Host adapters

Purpose: bridge checked guests to pi and Cordis/DSH without patching hosts.

Status (2026-12-13): the Phase F host-adapter contract is frozen in
`docs/host-adapter-spec.md`. It pins the allowed public pi `1.8.0` surfaces, wrapper-owned
adapter inputs, persistent kernel session, policy-before-effect ordering, tool/event/UI/egress
bridges, trace additions, and `INV-HOST-001..010`. Implementation has started with the
persistent host session (`start -> run -> live -> invoke -> dispose`) in the preferred
QuickJS backend, the pinned Wasmtime daemon, and the shared supervisor. Both harnesses prove
one booted guest serving a host-to-guest `tool.call` and disposing with zero retained
resources. A real pi adapter now covers wrapper-owned policy-pack admission, full adapter
import-closure verification, digest binding,
session-start tool registration, result sanitation, and protected startup/readiness/shutdown;
`node scripts/bootstrap/host-adapter-run.mjs` passes on the retained pi target. A public
faux-provider harness now drives one model-issued call to an approved guest tool through pi's
normal pipeline and verifies the guest result and final assistant turn. The startup and
tool-call smoke cases run through both the QuickJS worker and the pinned Wasmtime daemon. On
Windows 11 x64 and Ubuntu 24.04 x64 with Node.js `22.19.0`, both backends also pass the
fixture-scoped `PI-HOST-ADAPTER-RELOAD-ORDER` case: a public extension command invokes
`ctx.reload()`, the old adapter disposes before the new one becomes ready, a fresh model turn
follows, and epoched host evidence reports observed backend exit, zero retained supervisor
resources, and no stale `kernel_echo` registration visible to the new epoch. Both backends also
pass `PI-HOST-ADAPTER-LIFECYCLE-RELOAD` for two consecutive reloads on those targets. Both
backends also pass `PI-HOST-ADAPTER-CRASH` on those targets: the approved guest registers
`kernel_echo`, traps during a real model-issued invocation after readiness, returns only
terminal `E_TRAP_DESTROYED` denials including after reload, and both epochs report observed
backend exit and zero retained supervisor resources with no stale tool name at the next epoch,
completing the host-adapter scope of `MI-CRASH-001` for the exercised tool registration. Both
backends also pass `PI-HOST-ADAPTER-TOOL-DENIALS` and `PI-HOST-ADAPTER-TOOL-COLLISION` on
those targets: wrapper-owned denial evidence records reserved, out-of-scope, mixed-batch, and
override denials with only the approved `kernel_echo` registered and callable, and a
sibling-owned pi name is denied with `E_TOOL_OWNERSHIP` and zero adapter registrations,
completing the host-adapter scope of `MI-TOOL-001` for the exercised registration boundary.
Both backends also pass the fixture-scoped `PI-HOST-ADAPTER-RESULT-BOUND` case on those
targets: a public faux provider emits two model-issued `kernel_result_bound` calls through pi's
normal pipeline, the first hostile tool result is sanitized before pi sees it, the second
scrubbed-key collision is rejected by the host bound with `E_SCHEMA_INVALID` and exact bounded
text, and the harness verifies the exact final assistant text, complete adapter lifecycle
trace, and graceful host exit. The evaluator's negative controls exercise hostile bytes, lost
ordinary text, a retained OSC URL, wrong error shape, missing transcript results, incomplete
trace lifecycle, and non-graceful exit. Both backends also pass the fixture-scoped
`PI-HOST-ADAPTER-ENV-PROBE` case on those targets: a public faux provider emits one
model-issued `kernel_env_probe` call through pi's normal pipeline, the guest reports no
forbidden globals or forbidden/Function-constructor types, `process.env` unreadable, the guest
Function constructor unable to reach the host process and bound to the guest global, and denied
`fs`/`secrets` capability requests returning `E_CAP_DENIED` without returning environment
values, and the harness verifies the exact bounded result shape, final assistant text, complete
adapter lifecycle trace, and graceful host exit.
Code-audit remediation reran the seven earlier cases on the retained targets from implementation
head `74997d1f196f57bc39e8855717839b748c8882c2`; `docs/host-adapter-spec.md` and
`docs/bootstrap-verification-contract.md` record the refreshed per-target case IDs. The
result-bound evidence was recorded from implementation head
`a32d7b4e7ec8056cca58fd88de19820f92121fbd` on the same targets/backends, with additional passing
Node.js `24.9.0` Wasmtime runs after the daemon protocol line-separator fix (additional results
do not replace the retained Node.js `22.19.0` matrix). The environment-probe evidence was
recorded from implementation head `8447ad09283c4ac0b2c9aca627ea56e902535966` on the same
targets/backends, with additional passing Node.js `24.9.0` Wasmtime runs (Ubuntu
`PI-HOST-ADAPTER-ENV-PROBE-10149fe8`, Windows `PI-HOST-ADAPTER-ENV-PROBE-dd99adf0`); these
additional results do not replace the retained Node.js `22.19.0` matrix.
The `PI-HOST-ADAPTER-RELOAD-ORDER` and `PI-HOST-ADAPTER-LIFECYCLE-RELOAD` cases are
fixture-scoped smoke cases; the bootstrap-layer `PI-LIFECYCLE-RELOAD` case is separate
and passes on both retained targets (see `docs/bootstrap-verification-contract.md`).
The result-bound case is fixture-scoped tool-result sanitization and rejection evidence only.
The environment-probe case is fixture-scoped evidence for the exercised common globals,
Function-constructor, `process.env`, and denied `fs`/`secrets` capability-request boundaries
only. General guest cleanup and network behavior remain `not-run`; raw-diagnostic
environment case `MI-ENV-002` also remains `not-run`. The fixture-scoped `MI-HOOK-001`,
`MI-HOOK-002`, `MI-UI-001`, `MI-UI-002`, and `MI-RATE-001` cases also pass on those
targets/backends and are recorded in `docs/host-adapter-spec.md` §15/§16 and
`docs/bootstrap-verification-contract.md`. The
Phase E kernel harness, the persistent session, and the startup/tool/reload smoke harnesses are
not runtime capability evidence. DSH/Cordis remains excluded pending its own reconnaissance and
composition proof.

Status (2026-12-21): the retained pi fixture remains intentionally pinned at `1.8.0`. The `1.10.0` bump (PR #92) was closed after its CI failed host-version mismatch and requires a dedicated migration gate, not a routine bump.

Status (2026-12-26): `PI-HOST-ADAPTER-RESULT-BOUND`, the fixture-scoped `MI-ENV-001` `PI-HOST-ADAPTER-ENV-PROBE` case, the `MI-HOOK-001`/`MI-HOOK-002` hook cases, the `MI-UI-001`/`MI-UI-002` UI cases, and the `MI-RATE-001` `PI-HOST-ADAPTER-RATE-QUARANTINE` case pass on the retained targets and both backends; the Wasmtime daemon now escapes U+2028/U+2029 in newline-delimited protocol output so Node.js `24.9.0` line readers cannot split a protocol frame. Raw-diagnostic `MI-ENV-002` and network (`MI-NET-001`/`MI-NET-002`) cases remain `not-run`.

Status (2026-12-29): the fixture-scoped Tier 0/1 quarantine admission case `PI-HOST-ADAPTER-QUARANTINE` passes on the retained targets and both backends (evidence recorded in `docs/host-adapter-spec.md` §15/§16 and `docs/trace-quarantine-cli-spec.md` §4.4). Raw-diagnostic `MI-ENV-002`, network (`MI-NET-001`/`MI-NET-002`), and general guest cleanup remain `not-run`.

Status (2026-12-31): the fixture-scoped raw-diagnostic sanitization case `PI-HOST-ADAPTER-ENV-DIAG` (host-adapter scope of `MI-ENV-002`; hostile-error-frame guest whose raw diagnostic the host must discard in favor of the exact bounded `E_CAP_DENIED` fixed text) passes on the retained targets and both backends (implementation head `4ecceef5b42056ebbb54dd3596e0ddf1d81dd050`; evidence recorded in `docs/host-adapter-spec.md` §15/§16 and `docs/bootstrap-verification-contract.md`). Network (`MI-NET-001`/`MI-NET-002`) and general guest cleanup remain `not-run`.

Status (2026-12-31): ADR 0008 freezes the guest-initiated network capability contract (`net.fetch`) before any wiring work: the fifth closed guest-to-host `membrane.kernel.v1` envelope method (the frozen `membrane.v1` wire surface is unchanged), fail-closed rejection of oversized bodies against one shared kernel-envelope-derived budget (no clamping; the SDK and Tier 2 ceilings are lowered to the shared budget), the host egress firewall as the only enforcement point (two-phase target/resolution authorization, pinned connection, false-only `allowPrivateIps`, per-hop redirect re-authorization), and journaled-before-effect decisions. `MI-NET-001`/`MI-NET-002` and general guest cleanup remain `not-run` until the runtime and evidence slices land.

Status (2026-12-31): ADR 0008's runtime slice lands the `net.fetch` wiring: the fifth closed guest-to-host envelope method; one shared `MAX_KERNEL_FETCH_BODY_BYTES` (63488) derived from the frozen `MAX_KERNEL_PAYLOAD_BYTES` and bound into the SDK schema layer, the Tier 2 mediator's response ceiling, and the kernel guards; and the supervisor-mediated chain (two-phase target/resolution authorization, phantom-secret planning, one host-injected pinned send, at most one re-authorized redirect hop per guest request, `301`/`302`/`303` rewritten to `GET` with the body dropped). Oversized or non-UTF-8 bodies, reflected secrets, and header-record violations fail closed as journaled `E_CAP_DENIED` — never clamped, never a guest trap for a host fault. Harness-layer unit evidence only: `MI-NET-001`/`MI-NET-002` and general guest cleanup remain `not-run` until the fixture-scoped evidence slice lands on the retained matrix.

Status (2026-12-26): ADR 0006 freezes the hooks/UI mediation boundary before any wiring
work: a closed host-owned hook mapping (`session_end` maps to pi `session_shutdown`;
`install`/`unload` have no pi equivalent and are denied fail-closed), observe-only
`tool_call`/`tool_result` frames with lock-gated blocking and no argument mutation, a
validate/guard/journal/shadow/render UI pipeline with three text-safe render sinks, and
breaker-backed flooding containment. The host shadow framebuffer and host event-bus
mediation slices below are gated by this ADR. The hooks, UI, and rate-limit evidence
slices now pass on the retained matrix and both backends as fixture-scoped evidence (recorded
in `docs/host-adapter-spec.md` §15/§16 and `docs/bootstrap-verification-contract.md`); network,
raw-diagnostic environment (`MI-ENV-002`), and general guest cleanup remain `not-run`.

Implementation slices:

1. pi adapter.
2. Cordis/DSH adapter only after DSH runtime reconnaissance.
3. Host shadow framebuffer.
4. Tool return truncation and ANSI scrubbing.
5. Host event-bus mediation.

Gate:

- No host-core patch or private API dependency.
- No adapter can register tools outside granted namespaces.
- No UI raw stream reaches host renderer.
- DSH must pass its own composition tests or be formally excluded.

---

## Phase G — Tier 2, CLI, and adversarial CI

Purpose: finish native-bound compatibility and ship red-team automation.

Contract and decision: `docs/tier2-os-sandbox-spec.md` and ADR 0005 freeze the
wrapper-owned consent model (durable approval per exact plugin identity in
`membrane.lock`, sandbox profile bound into the Tier 2 policy digest) and the
per-platform sandbox order (Ubuntu 24.04 x64 bubblewrap + seccomp first,
Windows 11 x64 AppContainer second). `docs/trace-quarantine-cli-spec.md` and ADR 0007
freeze the minimal `membrane trace` and `membrane quarantine` CLI contracts without
new manifest/lockfile fields. A Linux-only milestone is harness
evidence only; Phase G cannot close until both retained platforms pass.

Implementation slices:

1. Tier 2 subprocess adapter.
2. OS sandbox per platform.
3. Explicit user consent flow.
4. CLI:
   - `membrane inspect`
   - `membrane approve`
   - `membrane trace`
   - `membrane quarantine`
5. Full adversarial CI gate.

Gate:

- Tier 2 cannot start without explicit consent.
- All adversarial tests pass on every retained target.
- Unsaved traces use the same strict evidence statuses.
- `not-run` and `unsupported` never count as passes.

Status (2026-12-18): the defect-review follow-up has landed; the bounded
Tier 2 harness claims remain a qualification state, not restored. The
repository contains per-platform launchers, wrapper-owned consent and
artifact-closure binding, and 15 Linux / 13 Windows case entries. Review found
that the Windows runner was Windows Server 2025 rather than Windows 11 x64 with
Linux run with supervisorUid: 0, and that resource/handle/handle-cleanup,
lifecycle, journaling, and UI input cases did not all prove the cited control;
the targeted fixes and target-specific reruns have landed (PRs #80–#87), but the
case count still does not substantiate a confinement claim. Checked-in probes
are not arbitrary guest compatibility or production confinement. Unprivileged
Linux launch remains `not-run`; Windows 11 x64 is `not-run`; real public egress
and renderer evidence remain unavailable. Full adversarial matrix expansion,
`membrane trace`/`membrane quarantine`, and Tier 2 guest compatibility evidence
also remain outside the harness result. No support or production claim follows.

Status (2026-12-21): the Windows harness stability fixes from PR #89 (`ed02352`) landed without touching `runtime/tier2-appcontainer/**` or the launcher pin. `TIER2-KILL-TREE` now uses a bounded identity-aware absence poll (a recycled PID counts as gone; a matching-creation-time survivor at the deadline fails), and `TIER2-RESOURCE-LIMITS` derives its CPU assertion from the approved budget (`deriveCpuSeconds`, 10% accounting tolerance) with quota termination required before the wall deadline. The approved 2 s budget and 13 Windows / 15 Linux case counts are unchanged; Windows evidence still requires Windows Server 2025 x64.

Status (2026-12-26): ADR 0007 and `docs/trace-quarantine-cli-spec.md` freeze the
minimal `membrane trace` and `membrane quarantine` CLI contracts.
`membrane trace` is now implemented (`src/membrane/cli/trace.mjs`, CLI wiring,
and CLI/schema-layer tests) as a read-only strict validator/summarizer over the
existing bootstrap-trace and host-evidence JSONL schemas; this is CLI/schema
evidence only and proves no trace authenticity or evidence pass. `membrane
quarantine` is now implemented as a CLI/store/launch-gate slice: a separate
wrapper-owned `membrane.quarantine.v1` store bound to the exact approved content
identity (no manifest/lockfile schema change), atomic serialized replacement,
both CLI actions, and a pre-spawn gate on the wired Tier 2 launchers refusing
with the frozen `E_GUEST_QUARANTINED` code before `host_spawn`. Local coverage is
23 core/IO/CLI tests, 5 spawn-recorder launch-gate tests, and 7 architecture
guards, with a green full local `node --test` gate. These are CLI/store/admission
unit tests: runtime quarantine enforcement on a specific host, platform,
launcher, or Tier 2 backend remains `not-run` without target-specific evidence,
and the unit tests are not runtime containment. No runtime quarantine
enforcement, trace authenticity, or evidence-status claim follows.

Status (2026-12-27): the `membrane quarantine` admission gate is now mandatory
on both integrated Tier 2 launchers (PR #125, merge `67fa91b`):
`launchLinuxTier2`/`launchWindowsTier2` require an absolute wrapper-owned
`quarantinePath` (missing, empty, or relative refuses `E_SCHEMA_INVALID` at
stage `policy`), the gate runs unconditionally after pack admission and before
authorization consumption or any spawn, and the gate/store closure is bound
into both sandbox profiles' `programArtifacts`. Both Tier 2 evidence harnesses
now record `TIER2-QUARANTINE-DENIED`, `TIER2-QUARANTINE-MALFORMED`, and
`TIER2-QUARANTINE-RELEASED`: Linux reports 18 case entries on Ubuntu 24.04 x64
(`sudo`, `supervisorUid: 0`) and Windows reports 16 entries on Windows Server
2025 x64, all passing in CI, with the Windows launcher pins unchanged.
Pre-spawn quarantine refusal is thereby proven on those two retained Tier 2
launcher harnesses only; Windows 11 x64, unprivileged Linux launch, and every
other host/platform/launcher remain `not-run`, and no general runtime
containment, guest cleanup, or support claim follows.

Status (2026-12-28): the same durable quarantine admission gate is generalized
to the Tier 0/1 managed host-adapter path (ADR 0007 addendum).
`createProtectedPlan` requires an absolute wrapper-owned `quarantinePath` when a
policy pack is supplied and consults `src/membrane/tier2/quarantine-gate.mjs`
after pack admission before any run-root artifact is created or `host_spawn` is
emitted; `src/membrane/host/adapter.mjs` adds the closed absolute
`TONO_QUARANTINE_FILE` environment value and re-checks the store after pack
admission and verified entry bytes before any kernel backend, supervisor, or pi
tool is created. Exact content identity refuses `E_GUEST_QUARANTINED` at stage
`policy` with a `dec-*` decision id (`approvalId` excluded, so re-approval never
clears a quarantine), a malformed or missing-parent store refuses
`E_SCHEMA_INVALID` at stage `lockfile`, an absent store in an existing parent is
the empty set, and all adapter bundles were regenerated. Local plan/adapter
config/evaluator tests cover the refused and released paths, and the real-pi
`PI-HOST-ADAPTER-QUARANTINE` CI case is wired into both retained workflows.
Target-specific Tier 0/1 host-adapter quarantine evidence passes on the retained
matrix (2026-12-29, implementation head
`2f8f1364d78c3146940e4a915761e6414f440b7b`): Ubuntu CI QuickJS
`PI-HOST-ADAPTER-QUARANTINE-16fc133a`, Windows QuickJS
`PI-HOST-ADAPTER-QUARANTINE-56cf1a99`, Ubuntu CI Wasmtime
`PI-HOST-ADAPTER-QUARANTINE-4f833669`, and Windows Wasmtime
`PI-HOST-ADAPTER-QUARANTINE-7152e02d`; additional Node.js `24.9.0` Wasmtime
runs also passed (Ubuntu `PI-HOST-ADAPTER-QUARANTINE-3d9def45`, Windows
`PI-HOST-ADAPTER-QUARANTINE-aea729c9`) and do not replace the retained Node.js
`22.19.0` matrix. This is fixture-scoped Tier 0/1 admission evidence only;
enforcement on other hosts/platforms/launchers/Tier 2 backends and cleanup or
automatic revocation remain `not-run` or unproven.

---

# 5. Final branch and PR sequence

```text
docs/plan-reconciliation        merged (PR #10)
feat/manifest-schema            schema slice: merged
fix/membrane-canonical-ingestion canonical ingestion remediation: merged
fix/bootstrap-evidence-contract bootstrap evidence contract: merged
feat/static-audit
feat/guest-sdk-core
feat/policy-engine
feat/disposer-and-circuit-breaker
feat/tool-namespace-guard
feat/qjs-worker-kernel
feat/pi-guest-adapter
feat/cordis-adapter
feat/wasmtime-daemon
feat/tier2-os-sandbox
chore/adversarial-ci
```

No PR may combine documentation reconciliation with runtime implementation. Runtime boundaries require an ADR before dependencies.

---

# 6. Completed roadmap definition

The roadmap is complete only when:

- Bootstrap remains proven for each retained host.
- Capability policy is proven, not merely implemented.
- Tier 0/1 pass isolation tests on all retained hosts/platforms.
- Tier 2 passes OS sandbox tests and explicit consent tests.
- DSH/Cordis support is either proven or formally excluded.
- `dsh-Go` is either proven or formally excluded.
- Web/TUI claims have their own surface-specific evidence.
- macOS has real tests or remains excluded.
- The adversarial gate blocks releases.
- The threat model records every residual accepted risk and detection signal.
