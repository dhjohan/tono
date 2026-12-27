# Membrane threat model

- Status: Proposed consolidated threat model
- Date: 2026-12-09
- Related: `docs/membrane-roadmap.md`, `docs/bootstrap-verification-contract.md`

Status values:

```text
proven
specified
deferred
accepted-residual
unsupported
```

`proven` requires the listed test or evidence passing for the retained target. `specified` and `deferred` are never support claims.

---

# 1. Assets

- Host credentials, OAuth refresh tokens, cloud credentials, SSH keys, session tokens.
- Host tool registry integrity.
- Host event loop, process memory, native addon surface, and terminal renderer.
- Host UI and terminal integrity.
- Host filesystem and network perimeter.
- Cloud metadata endpoints.
- Host context and model-visible instructions.
- Host registrations, timers, listeners, file descriptors, and subprocess handles.
- User trust decisions and consent state.

---

# 2. Trust states

Membrane guests move through:

```text
unbootstrapped
bootstrap-wait
adapter-ready
policy-evaluating
guest-loading
guest-ready
quarantined
disposed
dev-unpinned
```

Rules:

- `unbootstrapped` never permits Membrane guests.
- `bootstrap-wait` permits host launch only after wrapper preflight succeeds.
- `adapter-ready` does not authorize guests.
- `guest-loading` and `guest-ready` require adapter handshake plus guest envelope validation.
- `quarantined` terminates or isolates the guest after a bootstrap, capability, protocol, or integrity failure.
- `dev-unpinned` is explicit local development only.
- Production cannot implicitly enter `dev-unpinned`.
- Direct host invocation is outside this state machine and receives no Membrane protection claim.

---

# 3. Threat register

| ID              | Threat                                                                                 | Primary detection / control                                                                       | Phase                          | Status                                                                                                                                                                                                                      |
| --------------- | -------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------- | ------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `TM-BOOT-001`   | Untrusted extension or lifecycle script runs before adapter                            | Direct external canaries plus zero canary trace in protected startup                              | Foundation                     | proven for pi bootstrap slice                                                                                                                                                                                               |
| `TM-BOOT-002`   | Invalid managed launch still starts host                                               | Structured bootstrap-fail diagnostic and no `host_spawn`                                          | Foundation                     | proven for pi bootstrap slice                                                                                                                                                                                               |
| `TM-BOOT-003`   | Lifecycle path reintroduces untrusted discovery                                        | PI lifecycle invariants                                                                           | Foundation                     | proven for pi RPC lifecycle slice                                                                                                                                                                                           |
| `TM-INT-001`    | Adapter or config bytes tampered after approval                                        | Pre-spawn digest verification                                                                     | Foundation                     | proven for adapter tamper and wrong version                                                                                                                                                                                 |
| `TM-INT-002`    | TOCTOU between digest check and module load                                            | Identity/revalidation semantics and path ownership checks                                         | Phase B                        | specified                                                                                                                                                                                                                   |
| `TM-INT-003`    | Plugin bytes differ from `membrane.lock`                                               | Lock entry hash check                                                                             | Phase B                        | specified                                                                                                                                                                                                                   |
| `TM-DIRECT-001` | Direct host invocation bypasses launch wrapper                                         | Negative baseline, no wrapper protection claim                                                    | Documentation/public interface | accepted-residual                                                                                                                                                                                                           |
| `TM-STATE-001`  | Stale discovery or host state reintroduces guests                                      | Temporary-root tests, no imported state, cleanup assertions                                       | Foundation/Phase D             | proven for current direct/protected baseline; full state sweep deferred                                                                                                                                                     |
| `TM-ENV-001`    | Guest reads `process.env`, constructs host constructor, or uses dynamic process access | No Node builtins in guest; process object absent                                                  | Phase C/D                      | specified                                                                                                                                                                                                                   |
| `TM-ENV-002`    | Guest leaks host diagnostics or captured stderr containing credentials                 | No raw stderr forwarding; structured event sanitization                                           | Phase D                        | specified                                                                                                                                                                                                                   |
| `TM-SSRF-001`   | Guest SSRF to private, loopback, or cloud metadata addresses                           | Per-redirect DNS/IP deny list                                                                     | Phase D                        | specified                                                                                                                                                                                                                   |
| `TM-DNS-001`    | DNS rebinding changes address after validation                                         | Single-resolution IP pinning plus connection validation                                           | Phase D                        | specified                                                                                                                                                                                                                   |
| `TM-FS-001`     | Guest escapes virtual filesystem via symlink or path traversal                         | Realpath/canonical path validation                                                                | Phase D                        | specified                                                                                                                                                                                                                   |
| `TM-FS-002`     | Windows path confusion                                                                 | Device, namespace, UNC, junction, alias, separator, and case tests                                | Phase D                        | specified                                                                                                                                                                                                                   |
| `TM-FS-003`     | macOS case-insensitive path alias bypass                                               | Real macOS filesystem tests                                                                       | Phase D                        | unsupported until macOS target is approved                                                                                                                                                                                  |
| `TM-TOOL-001`   | Guest shadows builtin or sibling tool                                                  | Reserved namespace and lockfile override rules                                                    | Phase D                        | specified                                                                                                                                                                                                                   |
| `TM-HOOK-001`   | Hook silently mutates another tool's arguments                                         | Read-only by default; explicit grant required                                                     | Phase D                        | specified                                                                                                                                                                                                                   |
| `TM-HOOK-002`   | Forged or unauthenticated plugin event                                                 | Authenticated sender identity and event grant mapping                                             | Phase E                        | specified                                                                                                                                                                                                                   |
| `TM-CTX-001`    | Context injection through project or shared agents-home content                        | Isolated context scope and validated prompt construction                                          | Phase B/D                      | specified                                                                                                                                                                                                                   |
| `TM-CTX-002`    | Invisible Unicode, bidi override, ANSI, or hidden instruction smuggling                | Invisible-control and escape tests at text and output boundaries                                  | Phase B/D                      | specified                                                                                                                                                                                                                   |
| `TM-UI-001`     | Terminal escape injection or clipboard hijack                                          | Host-side SGR-only sanitizer                                                                      | Phase D                        | specified                                                                                                                                                                                                                   |
| `TM-UI-002`     | UI frame flood or oversized frame                                                      | 4 Hz / burst / byte / line caps plus strike quota                                                 | Phase D                        | specified                                                                                                                                                                                                                   |
| `TM-UI-003`     | Synchronous render deadlock or host loop freeze                                        | Host shadow framebuffer read path                                                                 | Phase F                        | specified                                                                                                                                                                                                                   |
| `TM-CPU-001`    | Infinite loop or catastrophic regex exhaustion                                         | Fuel plus external epoch deadline; destroy on trap                                                | Phase E                        | proven for kernel-harness fixtures; host adapter `not-run`                                                                                                                                                                  |
| `TM-MEM-001`    | Memory bomb or heap exhaustion                                                         | Stack/linear-memory/JS heap caps plus trap destruction                                            | Phase E                        | proven for kernel-harness fixtures; host adapter `not-run`                                                                                                                                                                  |
| `TM-LIFE-001`   | Async starvation, dangling timers, or Promise bombs                                    | Timer and in-flight caps plus AbortSignal propagation                                             | Phase C/E                      | specified                                                                                                                                                                                                                   |
| `TM-CRASH-001`  | Crash during reload leaves listeners, timers, or tools                                 | Disposer arena sweep by plugin/instance epoch                                                     | Phase D                        | proven for kernel-harness cleanup and the exercised host-adapter tool registration; broader resource classes `not-run`                                                                                                      |
| `TM-KERNEL-001` | Host kernel escape through native addon or Wasmtime memory bug                         | Hardware/process isolation for Rust kernel; never guest-resume after trap                         | Phase E                        | specified                                                                                                                                                                                                                   |
| `TM-KERNEL-002` | Worker fallback treated as stronger than actual isolation                              | Explicit supported-isolation claims per kernel                                                    | Phase E                        | specified                                                                                                                                                                                                                   |
| `TM-DEV-001`    | Development unsigned plugin enters production                                          | Production rejects `dev-unpinned` manifests and bypasses                                          | Phase B                        | specified                                                                                                                                                                                                                   |
| `TM-TIER-001`   | Tier 2 native plugin attempts in-process native access                                 | Tier gate refuses native-bound in-process execution                                               | Phase G                        | proven for harness fixtures (gate + Tier 0/1 refusal); broader host adapter `not-run`                                                                                                                                       |
| `TM-TIER-002`   | Tier 2 subprocess lacks OS-level confinement                                           | Closure-bound wrapper consent, fresh approved staging, per-platform OS sandbox and resource tests | Phase G                        | partial harness evidence only; Linux 18 case entries on Ubuntu 24.04 x64 (`supervisorUid: 0`) and 16 case entries on Windows Server 2025 x64, including mandatory quarantine pre-spawn refusal; Windows 11 x64 is `not-run` |
| `TM-DSH-001`    | DSH normal-home patch or shared agents-home injection                                  | Isolated home and composition verification                                                        | Phase F                        | deferred until DSH recon                                                                                                                                                                                                    |
| `TM-DSH-002`    | DSH HMR or Plugin Manager mutation bypasses protection                                 | Mutation surface absence/blocking tests                                                           | Phase F                        | deferred until DSH recon                                                                                                                                                                                                    |
| `TM-PORT-001`   | One host/platform evidence is used to claim another host/platform                      | Support matrix separates host, Node, OS, arch, and surface                                        | Governance                     | specified                                                                                                                                                                                                                   |

---

# 4. Design rules that prevent the highest-impact structural failures

## Kernel containment

- Guests cannot receive Node builtins except through host-mediated RPC.
- Guests cannot receive host objects, handles, tokens, or live functions.
- Guest `fetch` is proxied; guest filesystem is virtual; guest KV is host-owned.
- Tier 2 native-bound plugins execute out-of-process only.
- An OS-sandboxed Tier 2 plugin is not allowed to run in-process as Tier 0/1.
- Rust daemon wasmtime and QuickJS-WASI worker fallback must implement identical capability decisions.

## Trap disposal

- Fuel, epoch, and memory traps terminate the guest instance.
- The trapped instance is never resumed.
- Host records the trap and increments the circuit breaker.
- A compromised instance cannot be reused after preemption.
- Trap-class labels are backend diagnostics, not authenticated cause evidence. The Wasmtime
  daemon's `memory` label is inferred from guest-controlled exception text containing
  `"out of memory"`, and the QuickJS worker's run-path checks are likewise message-based; a
  guest can influence the label without exhausting memory. The enforced memory ceiling and
  terminal trap-disposal behavior do not depend on the label, so containment is unaffected.

The previously unnamed “preemption-trap concern” has now been checked against the exact
upstream advisories for the selected runtime. The material CPU advisory is
`GHSA-pv4f-cfmc-gph7` (fuel-metering LICM amplification), fixed in Wasmtime `51.0.1`; that
patched stable release was selected and pinned by ADR 0004. The trap-destroy rule remains
required for every trap regardless of cause. The unpatched prerelease line and any older
release are not accepted. This verification is a dependency precondition, not confinement
evidence.

On 2026-12-17 three further upstream advisories were published against the `51.0.x` line —
`GHSA-gcf4-4grr-pjg8` (nested Wasm entry on an async fiber), `GHSA-pjcp-54pf-p75p` (Winch
table-operation stack-pointer desynchronisation), and `GHSA-2fwf-9c8x-wc25` (cross-thread GC
stack-root omission) — all fixed in Wasmtime `51.0.2`. None of the three impact conditions
applies to this embedding: the daemon compiles only core Wasm with Cranelift (no component
model, no Winch, no async fibers, default stack configuration), and its only auxiliary
thread holds an `Engine` clone and a completion flag, never a `Store`/`Caller`. The pin was
nonetheless bumped to `51.0.2` under the ADR 0004 amendment, which records the full reviewed
exposure analysis; kernel-harness evidence was re-run on the retained matrix for the new pin.

The Phase E harness now records passing CPU, memory, crash-disposal, and cross-kernel parity
cases for checked-in fixtures on Ubuntu 24.04 x64 and the Windows x64 CI environment under
Node 22.19.0/24.9.0, with Rust 1.100.1 for Wasmtime. Those statuses mean fixture containment
and disposal for the tested backends only. They do not cover an arbitrary guest bundle, real
host IO, a pi/DSH adapter, Tier 1 UI rendering, Tier 2, OS-sandbox confinement, or production
support. The QuickJS worker remains an experimental fallback; the Wasmtime daemon process is
not an OS sandbox.

## Event and modification authority

- Hooks are read-only observers by default.
- Tool argument mutation requires explicit lockfile grant.
- Tool blocking is separate from tool argument mutation.
- Plugin event senders require authenticated identity, not inferred plugin identity.
- Dynamic post-boot registration is denied or admitted only through validated envelopes.

## Context and UI

- Project context and shared agents content are untrusted by default.
- Context scopes are host-owned.
- Declarative UI is validated before shadow-frame storage.
- UI frame drops and quota strikes are recorded.
- Terminal responses never contain raw guest escape sequences.
- Text boundaries reject invisible control and bidi-override characters.

---

# 5. Residual risks requiring explicit review

## Direct launch

Direct host invocation is outside the Membrane boundary. This is an accepted residual risk unless a supported host-level invocation boundary is later proven. Direct-launch tests remain negative baselines, not protection.

## Single-maintainer review

CODEOWNERS and sole-maintainer approval do not provide independent security review. No claim of administrative or independent security approval may be written unless a separate reviewer exists.

## macOS

macOS is excluded until actual macOS filesystem and terminal tests are merged. Windows results do not imply macOS safety.

## DSH/Cordis and dsh-Go

DSH package support is excluded until protected composition is proven. `dsh-Go` is a separate target and is excluded until investigated. Neither may inherit pi or Windows/Linux evidence.

## Tier 2

Tier 2 harness evidence exists under the contract in `docs/tier2-os-sandbox-spec.md` and ADR 0005. The version-2 policy pack binds consent to the exact artifact closure and sandbox program/profile, and normal launches consume a one-use authorization and stage approved bytes and limits in a fresh wrapper-owned root. The current Linux job reports 18 case entries on Ubuntu 24.04 x64; the Windows job ran on Windows Server 2025 x64 and reports 16 entries, so Windows 11 x64 remains `not-run`. Both harnesses include the mandatory quarantine admission cases (`TIER2-QUARANTINE-DENIED`, `TIER2-QUARANTINE-MALFORMED`, `TIER2-QUARANTINE-RELEASED`): a configured wrapper-owned store refuses an exact quarantined identity with `E_GUEST_QUARANTINED` at stage `policy` and a malformed or misconfigured store fails closed with `E_SCHEMA_INVALID` at stage `lockfile`, all before any spawn. Independent review found false-pass paths in multiple resource, descriptor, lifecycle, profile, and journaling controls; the targeted fixes and target-specific reruns have landed, but the case count still does not substantiate a confinement claim — the evidence remains harness qualification only. Linux evidence runs with supervisor uid 0 because the retained CI kernel denies unprivileged bubblewrap user-namespace/loopback setup; the status remains unprivileged `not-run`, and no root/unprivileged equivalence is claimed. No Tier 2 guest compatibility, supported-host, or production confinement claim follows. Real public egress and real renderer surfaces remain `not-run`.

---

# 6. Verification requirements

Every threat must have at least one executable case or an explicit accepted residual entry. The full adversarial matrix is in `docs/bootstrap-verification-contract.md`.

No skipped case counts as a pass. `unsupported` and `not-run` are explicit output states only.
