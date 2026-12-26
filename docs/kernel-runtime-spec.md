# Kernel runtime specification

- Status: Frozen for Phase E implementation
- Date: 2026-12-13
- Implementation status: the Phase E kernel-harness gate is met on the retained matrix.
  The backend-neutral supervisor, bounded envelope, decision mediation, trap/disposal
  ordering, trace vocabulary, and evidence builders are implemented. Both backends execute
  the same admitted `.mjs` scenario corpus. `npm run kernel:quickjs` and
  `npm run kernel:wasmtime` pass their direct baselines and protected
  `MI-CPU-001`/`MI-MEM-001`/`MI-CRASH-001` cases; `npm run kernel:parity` passes 10/10 paired
  scenarios. The CI matrix covers Ubuntu 24.04 x64 and the Windows x64 CI environment under
  Node 22.19.0/24.9.0, with Rust 1.100.1 for Wasmtime. Raw reports stay under the ignored
  `reports/kernel/raw/` path.

  This does not create host support, arbitrary plugin compatibility, real host-IO behavior,
  Tier 2, OS-sandbox confinement, or a production isolation claim. Those remain outside the
  tested kernel-harness surface.

- Roadmap: `docs/membrane-roadmap.md` Phase E
- Supply chain: `docs/adr/0004-kernel-runtime-and-supply-chain.md`
- Wire contract: `docs/capability-rpc-wire-spec.md`
- Host policy: `docs/host-policy-spec.md`

## 1. Purpose and boundary

This document defines the first executable guest-isolation layer: a host-owned runtime
supervisor, a QuickJS-WASI worker backend, and a Wasmtime daemon backend. It defines the
lifecycle, resource, transport, evidence, and failure contracts those components must obey.

Phase E executes Tier 0/Tier 1 kernel-harness scenarios after the approved manifest,
lockfile, static audit, and tier checks pass. It does not add a pi or DSH host adapter, real
guest UI rendering, real network egress, real secret resolution, real filesystem access, OS
sandboxing, or Tier 2 execution.

The host policy layer remains the only capability-decision layer. A kernel transports
bounded requests and enforces resource and lifecycle boundaries; it does not grant a
capability and cannot widen an approval.

## 2. Components

```text
src/membrane/kernel/                 backend-neutral contracts and supervisor
src/membrane/kernel/quickjs/         QuickJS worker and backend adapter
src/membrane/kernel/wasmtime/        Node daemon transport
runtime/wasmtime-daemon/             Rust daemon
fixtures/kernel/                     approved artifacts and hostile scenarios
scripts/kernel/                      executable evidence harnesses
tests/kernel/                        runtime integration tests
tests/architecture/                  source-boundary and evidence guards
```

### 2.1 Host supervisor

The supervisor owns:

- Admission results supplied by the trusted harness.
- Backend selection and version handshake.
- Instance ID and epoch fencing.
- Guest artifact identity for the run.
- Initialization and call deadlines.
- In-flight request accounting.
- Policy mediation and decision journaling.
- Pending-request failure on trap or disposal.
- Trace and evidence records.
- Awaiting backend termination and observing exit.
- Disposer-arena sweeps and circuit-breaker failure accounting.

The supervisor exposes no host function, object, handle, secret, path, environment entry, or
network primitive to a guest.

### 2.2 Backend interface

A backend implements a small lifecycle API over plain data:

```text
start(config) -> ready(instance, epoch, backend, runtimeDigest)
request(payloadBytes) -> responseBytes | denial | trap
dispose(reason) -> exited
```

The exact JavaScript/Rust representation is internal. The contract is:

- `start` fails closed unless the backend handshake exactly matches the configured instance,
  epoch, backend name, runtime version, and artifact digest.
- At most one call is active per instance in Phase E.
- `dispose` is idempotent, terminal, awaited, and cannot be followed by a new request.
- A trap, protocol failure, deadline, backend crash, or disposal makes the instance terminal.
- A terminal instance is never resumed and receives no late response.

## 3. Admission order

Before any kernel start:

1. Ingest the manifest and lockfile with the strict duplicate-key-rejecting parser.
2. Validate both schemas.
3. Match the manifest exactly to its lock entry.
4. Verify `entrySha256` against the acquired guest bytes.
5. Run the static audit over those same bytes.
6. Classify the required tier and require declared tier >= required tier.
7. Admit Tier 0 and Tier 1 only; refuse Tier 2.
8. Hash the backend artifact and compare it with the pinned runtime digest.
9. Start the backend and require an exact identity handshake.

A failure in steps 1–8 is `E_SCHEMA_INVALID`, `E_INTEGRITY_MISMATCH`, `E_AUDIT_BLOCKED`, or
`E_TIER_MISMATCH` at the existing stage, never a capability denial and never a partial start.
The Phase E harness produces no runtime pass if admission fails.

Byte identity at the harness read boundary is not a complete TOCTOU claim about approval
distribution, and `MI-INTEGRITY-001` remains unimplemented.

## 4. Runtime state machine

```text
idle -> starting -> ready -> running -> ready
                     |         |
                     +---------+--> trapped -> disposed
                     +--------------> quarantined -> disposed
                     +--------------> disposed
```

Rules:

- Only `ready` admits a guest call.
- One call moves `ready -> running -> ready`, or to a terminal state.
- `trapped` is entered after a resource, guest, protocol, or deadline failure.
- `quarantined` is entered after a policy-triggered circuit-breaker condition.
- `disposed` is terminal. No operation after disposal succeeds except observing the
  already-recorded disposal result.
- A second disposal does not produce a second successful sweep record.
- A late backend message for a terminal or wrong-epoch instance is discarded and recorded as
  a protocol failure; it cannot mutate host state.
- Backend readiness is bound to `{ backend, runtimeVersion, runtimeDigest, instanceId,
pluginId, instanceEpoch, artifactDigest }`.

### 4.1 Phase F persistent session extension

The Phase F host adapter needs one booted guest instance to serve repeated host-to-guest
tool calls. The supervisor therefore supports an opt-in persistent mode:

```text
idle -> starting -> ready -> running -> live -> disposed
                         |          |
                         +----------+--> trapped -> disposed
```

- `run()` boots and completes the guest exactly once. In persistent mode a successful boot
  enters `live` instead of disposing; a trap still disposes immediately.
- `invoke("tool.call", { name, arguments })` is valid only in `live`. It journals a
  `tool.call <name>` decision before the guest call effect, and it only accepts a name that
  was registered by the same plugin and instance epoch.
- The guest response must be a `membrane.kernel.v1` envelope carrying exactly one of
  `result` or `error`; the error code must belong to the frozen `membrane.v1` taxonomy. A
  malformed response traps and disposes the instance.
- Host-to-guest calls share `maxInflightHostCalls` with guest-to-host requests and use
  `callTimeoutMs` as their independent deadline.
- Persistent mode requires a backend `invoke` method. Both the QuickJS worker and the pinned
  Wasmtime daemon implement it; each harness proves boot, one host-to-guest call, and
  disposal with zero retained resources. The daemon resets fuel and the epoch deadline per
  invocation, and a trapped or timed-out call is terminal. When the failure is fuel
  exhaustion or epoch interruption, the backend reports the trap class (`fuel` or
  `deadline`) on the internal `invocation_error` frame; any other invocation failure remains
  `backend`, except that the Wasmtime daemon labels a guest exception as `memory` when its
  message contains `"out of memory"`. That `memory` label is best-effort diagnostics inferred
  from guest-controlled exception text, not authenticated proof that the memory ceiling was
  reached; a guest can trigger the label without exhausting memory. The memory ceiling is
  enforced independently, and the label never changes containment: any trap is terminal and
  resolves with `E_TRAP_DESTROYED`. The `trapClass` field is backend-to-supervisor
  diagnostics only; it never crosses the guest wire and the host still observes the terminal
  `E_TRAP_DESTROYED` outcome.
- Disposal in `live` is a normal `complete` outcome, but it still sweeps the epoch and must
  report zero retained resources. This extension adds no new `membrane.v1` method or error
  code, and it does not by itself provide host-adapter or pi evidence.

## 5. Resource contract

The manifest `capabilities.limits` values are ceilings. The kernel applies them outside guest
control. The host supervisor always maintains an independent deadline in addition to backend
controls.

### 5.1 `initTimeoutMs`

Wall-clock deadline for backend startup plus guest initialization. Expiry terminates the
backend and records `deadline` trap class. Initialization cannot be retried on the same
instance epoch.

### 5.2 `callTimeoutMs`

Wall-clock ceiling for each guest call. Expiry terminates the backend, rejects pending
requests with `E_TRAP_DESTROYED`, and prevents any late response from being accepted.

### 5.3 `fuelPerCall`

Resource budget for one guest call.

- Wasmtime maps it to Wasmtime fuel. Exhaustion traps with class `fuel`.
- QuickJS maps it to a host interrupt budget incremented by QuickJS's host interrupt
  handler. Exhaustion traps with class `fuel`. This is a deterministic backend-specific
  work budget, not Wasmtime fuel and not a cross-backend timing equivalence claim. The
  interrupt handler cannot preempt every engine-internal C routine (for example a
  catastrophic regular-expression call), so the external deadline is the required
  backstop and reports trap class `deadline`, not `fuel`.
- The external deadline remains authoritative if either mechanism fails or is evaded.

A guest cannot reset, refill, or observe its remaining budget through host objects.

### 5.4 `memoryBytes`

Hard guest-memory ceiling.

- QuickJS applies the ceiling to the QuickJS runtime heap via the engine memory-limit API.
  Worker/Node/WebAssembly baseline overhead is outside that guest heap budget and is never
  counted as guest-usable memory.
- Wasmtime applies a store memory limit to the QuickJS-WASI reactor's linear memory and
  related store resources, and the QuickJS-NG heap limit is set from the same ceiling. The
  actual guest limit is never larger than the declared ceiling; engine/runtime baseline
  overhead is not guest-usable memory.
- Exceeding the ceiling must trap or make the allocation fail closed; it must not be handled
  by retrying with a larger limit.
- RSS sampling may be recorded for diagnostics but is not the enforcement mechanism.
- Trap-class labels such as `memory` are diagnostics, not authenticated proof of the failure
  cause. Where a backend derives the label from an exception message (the Wasmtime daemon's
  `"out of memory"` check and the QuickJS worker's run-path checks), guest code can influence
  the label. The enforced memory ceiling and terminal trap-disposal behavior do not depend on
  that label.

### 5.5 `maxInflightHostCalls`

Maximum unresolved host-call requests. An over-limit request fails closed with
`E_BACKPRESSURE`. Phase E harness calls are sequential, but the supervisor enforces the
counter so an implementation cannot silently remove the bound.

## 6. Transport contract

### 6.1 Common rules

- Guest payloads are UTF-8 JSON text, bounded to 65,536 bytes.
- The decoder rejects invalid UTF-8, invalid JSON, duplicate keys, non-plain JSON, excessive
  nesting, and unknown control envelope fields.
- A request carries a unique call ID, instance ID, epoch, method, and params.
- A response carries the matching call ID and instance identity.
- A response for an unknown, completed, disposed, or wrong-epoch call is a protocol failure.
- Diagnostics are single-line, at most 256 characters, contain no absolute path, environment
  value, secret, raw frame content, or guest-controlled terminal escape.
- Guest source and raw payloads are not written to committed evidence.

### 6.2 QuickJS worker

The worker receives only:

- Guest source bytes.
- Runtime limits.
- Instance identity and approved scope metadata.
- A fixed SharedArrayBuffer transport.

The parent posts only a notification that a request is pending. The worker writes a bounded
request into the fixed buffer and waits on `Atomics`; the parent reads it, mediates policy,
writes a bounded response, and notifies. No function, host object, or transferable handle is
posted.

The worker configures the QuickJS runtime heap and stack limits and an interrupt handler.
Guest evaluation is a script/module inside QuickJS only. The worker never imports guest
bytes, evaluates them with Node.js, or exposes `process`, Node builtins, filesystem,
network, timers, or host constructors.

### 6.3 Wasmtime daemon

The daemon is launched as a direct executable with wrapper-owned arguments, no shell, an
empty inherited environment, bounded stdio, and no inherited guest descriptors. It verifies
the pinned QuickJS-WASI reactor and guest source digests, instantiates the reactor with the
Wasmtime feature set in ADR 0004, and implements only its six WASI stubs and explicit host
imports. The guest JavaScript itself runs only inside QuickJS-NG in the reactor.

The daemon protocol is newline-delimited JSON with a bounded JSON-string `payload` field:

```text
daemon -> host   {"type":"ready","runtime":"...","quickjs":"..."}
daemon -> host   {"type":"call","id":1,"payload":"<guest JSON string>"}
host -> daemon   {"type":"result","id":1,"payload":"<host JSON string>"}
daemon -> host   {"type":"complete"}
daemon -> host   {"type":"trap","trapClass":"fuel|memory|guest|deadline|protocol|backend"}
```

Persistent sessions add two frames to the same direction of flow. `host -> daemon
{"type":"invoke","id":N,"method":"...","params":"..."}` requests one guest handler call and
`daemon -> host {"type":"invocation","id":N,"result":"..."}` answers it. A failed call answers
`{"type":"invocation_error","id":N,"code":"E_TRAP_DESTROYED"}` with an optional
`"trapClass"` keyword (`fuel`, `memory`, `deadline`, or `backend`) so the supervisor can
record a best-effort trap label; only the fixed keyword crosses the boundary, never a raw
engine message. The daemon's `memory` label is inferred from guest-controlled exception text
containing `"out of memory"`, so it is not authenticated evidence that the memory limit was
exhausted; containment is the same for every trap class. The daemon then exits; the instance
is terminal.

Protocol message JSON string values escape U+2028 and U+2029 before newline-delimited stdout
writing, because host readers such as Node.js `readline` treat those code points as line
terminators and would otherwise split one protocol frame. The decoded JSON value is unchanged.
The daemon writes no guest source or raw payload to stderr, and the wrapper never forwards
stderr content into evidence. A malformed control frame, protocol-version mismatch,
oversized line, unexpected EOF, or wrong call ID is a fail-closed protocol/backend failure.

## 7. Policy mediation and ordering

For every guest request:

1. Validate the control envelope and bounded payload.
2. Confirm the instance is live in the expected epoch.
3. Enforce in-flight and circuit-breaker admission.
4. Validate the SDK payload or invoke the relevant Phase D evaluator.
5. Append every policy/UI decision to the journal before the associated effect.
6. On denial, return the frozen wire code and perform zero guest-requested effects.
7. On approval, perform only the harness-owned effect and return the frozen decision metadata.
8. On protocol violation or trap, transition to terminal, terminate the backend, settle
   pending requests, sweep arena resources, and record the evidence.

Capability requests use `evaluatePolicyScope`. Tool registration uses
`evaluateRegistrationBatchAllowed` and commits only the returned frozen entries. UI frames may
use the existing UI frame guard against a test-only renderer; this is not real host render
evidence.

A guest denial is never converted to a schema error. A schema failure is never converted to
a durable denial.

## 8. Trap and disposal contract

On trap, timeout, protocol failure, backend crash, quarantine, or explicit disposal:

1. Mark the instance terminal synchronously; no new call is admitted.
2. Terminate the worker/daemon and await observed exit where the backend is responsive.
3. Resolve every pending request with `E_TRAP_DESTROYED` or `E_GUEST_QUARANTINED`.
4. Sweep all registrations for that `pluginId` + `instanceEpoch` through the existing
   disposer arena.
5. Verify the arena reports zero retained resources for the swept epoch.
6. Increment the circuit breaker with a structured failure where applicable.
7. Emit sanitized `guest_trap`, `guest_dispose`, and optional quarantine records.
8. Never resume, restart, or reuse the instance epoch.

A disposer failure is recorded but cannot block termination or revive the instance. Teardown
must be complete before the supervisor reports that backend exit was observed.

## 9. Evidence contract

Kernel evidence records are distinct from pi-shaped bootstrap reports. Each run reports:

```text
schemaVersion
generatedAtUtc
surface = kernel-harness
backend
backendVersion
runtimeArtifactDigest
instanceEpoch
caseId
nodeVersion
rustVersion (Wasmtime only)
os
architecture
status = pass | fail | not-run | unsupported
expectedResult
actualResult
trapClass
disposed
exitObserved
retainedResources
capabilityDecisionIds
notRunReason
```

Rules:

- `not-run`, `unsupported`, and skipped tests never count as passes.
- A case without observed backend exit and zero retained resources for `MI-CRASH-001` fails.
- A case that merely receives a message claiming a trap, without backend death, fails.
- A stale report, missing direct baseline, or missing runtime artifact digest fails.
- Raw traces and payloads are written only under ignored evidence paths.
- Committed evidence is sanitized and reproducible.
- No field may claim host support or real host IO.

Kernel trace event vocabulary for this phase:

```text
kernel_admit
guest_instantiate
capability_granted
capability_denied
guest_trap
guest_quarantine_enter
guest_dispose
backend_exit
```

The capability decision ID list is the durable link to the policy journal. Secret values and
raw guest payloads never appear in a trace.

### 9.1 Diagnostic stages

Kernel harness failures are local diagnostics at stage `kernel` with the existing
`E_SCHEMA_INVALID` code; this stage never crosses the guest wire and adds no wire code.
Guest payload structure remains stage `sdk`, host capability decisions remain stage
`policy`, UI-frame decisions remain stage `ui`, and static/manifest/lockfile failures keep
their existing stages. A malformed guest request is a terminal protocol failure, not a
capability denial.

## 10. Invariants

| ID            | Invariant                                                                                                                                                        |
| ------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `INV-KRN-001` | Guest bytes execute only inside the selected kernel; Node never imports, evaluates, or executes them.                                                            |
| `INV-KRN-002` | A backend handshake exactly binds backend, runtime version, runtime digest, instance, epoch, plugin, and artifact digest; mismatch fails before guest execution. |
| `INV-KRN-003` | Tier 0/1 admission follows manifest, lock, digest, static audit, and classification; Tier 2 is refused.                                                          |
| `INV-KRN-004` | Every guest request is bounded, strictly decoded, epoch-checked, and host-mediated; policy decisions are journaled before effects.                               |
| `INV-KRN-005` | No guest receives a host object, builtin, function, secret, path, environment value, socket, handle, or terminal writer.                                         |
| `INV-KRN-006` | Fuel/work, memory, and external deadlines are enforced outside guest control; exceeding one traps and destroys the instance.                                     |
| `INV-KRN-007` | A trapped or disposed instance is terminal: no resume, no call, no late response, no epoch reuse, and no second successful sweep.                                |
| `INV-KRN-008` | Trap/disposal settles pending requests, sweeps all arena resources for the epoch, leaves zero retained, and does not affect a sibling instance.                  |
| `INV-KRN-009` | Evidence is backend/target specific and cannot turn skipped, missing, stale, or claimed-only evidence into a pass.                                               |
| `INV-KRN-010` | QuickJS is labeled an experimental worker fallback; Wasmtime process separation is not an OS sandbox or Tier 2 claim.                                            |

## 11. Phase E runtime case additions

The frozen case matrix gains a kernel-harness runtime section only when the executable
harness exists. The minimum required mapping is:

| Case           | Kernel-harness meaning                                                                                                                          |
| -------------- | ----------------------------------------------------------------------------------------------------------------------------------------------- |
| `MI-CPU-001`   | Infinite loop and catastrophic-regex scenario traps by fuel/work and independently by external deadline; host stays responsive; epoch terminal. |
| `MI-MEM-001`   | JS/LIFO allocation bomb or Wasm memory growth is capped; backend exits; sibling remains healthy.                                                |
| `MI-CRASH-001` | Guest crash after actual harness registrations leaves zero retained for the epoch, settles pending calls, and preserves sibling state.          |

These are runtime kernel-harness cases, not pi host-adapter cases. The Phase D runtime row
“real guest crash cleanup” remains `not-run` until an adapter proves it against a real host.

## 12. Explicit non-claims

This contract does not implement or prove:

- A pi, Cordis/DSH, or `dsh-Go` adapter.
- Compatibility with arbitrary JavaScript plugins, syntax, host APIs, or host adapters.
- Real Tier 0/Tier 1 plugin compatibility on a supported host.
- OS sandboxing, Tier 2, native plugin execution, or consent flow.
- Real DNS, egress, filesystem, secret store, UI renderer, timers, or host cleanup.
- Production deployment, macOS, ARM, Web/TUI, or supported-host status.
- Hardware isolation for the QuickJS worker fallback.

A passing kernel-harness case establishes exactly one backend and target behavior: the named
resource boundary and lifecycle contract for that scenario.
