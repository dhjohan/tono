# Phase F host adapter specification

- Status: Frozen for Phase F implementation
- Date: 2026-12-13
- Roadmap: `docs/membrane-roadmap.md` Phase F
- Host pin: `@earendil-works/pi-coding-agent@1.8.0`
- Kernel contract: `docs/kernel-runtime-spec.md`
- Policy contract: `docs/host-policy-spec.md`

Implementation status (2026-12-14): wrapper-owned policy-pack ingestion, full adapter
import-closure verification, the real pi extension, session-start tool registration, result
sanitation, protected startup/readiness/shutdown, and a real model-issued tool call through a
public faux provider exist under `src/membrane/host/`, `fixtures/host-adapter/`, and
`scripts/bootstrap/host-adapter*.mjs`. Both the QuickJS worker and the pinned Wasmtime daemon
repeat the startup and tool-call smoke cases through real pi. On Windows Server 2025 x64 and
Ubuntu 24.04 x64 with Node.js `22.19.0`, both backends also pass `PI-HOST-ADAPTER-RELOAD-ORDER`: a
public extension command calls `ctx.reload()`, the old adapter disposes before the new one
becomes ready, a fresh post-reload model turn completes, and epoched host evidence reports
observed backend exit, zero retained supervisor resources, and no stale `kernel_echo`
registration visible to the new adapter epoch. Windows evidence: QuickJS
`PI-HOST-ADAPTER-RELOAD-ORDER-83084054`, Wasmtime `PI-HOST-ADAPTER-RELOAD-ORDER-c0013d21`.
Ubuntu CI evidence (PR #53 run 49401917194): QuickJS
`PI-HOST-ADAPTER-RELOAD-ORDER-3c2e3f89`, Wasmtime
`PI-HOST-ADAPTER-RELOAD-ORDER-991a4d2b`. Both backends also pass
`PI-HOST-ADAPTER-LIFECYCLE-RELOAD` for two consecutive reloads on the retained targets:
Windows QuickJS `PI-HOST-ADAPTER-LIFECYCLE-RELOAD-8fc8d153`, Windows Wasmtime
`PI-HOST-ADAPTER-LIFECYCLE-RELOAD-17aa3f14`, Ubuntu CI QuickJS
`PI-HOST-ADAPTER-LIFECYCLE-RELOAD-01d688d5`, and Ubuntu CI Wasmtime
`PI-HOST-ADAPTER-LIFECYCLE-RELOAD-626a5a8f`. Both backends also pass `PI-HOST-ADAPTER-CRASH`
on the retained targets: the approved crash guest registers `kernel_echo`, traps during a real
model-issued invocation after readiness, returns only terminal `E_TRAP_DESTROYED` denials
(including an immediate post-crash turn and a post-reload turn), and both epochs report observed
backend exit, zero retained supervisor resources, and no stale `kernel_echo` at the next epoch.
Windows evidence: QuickJS `PI-HOST-ADAPTER-CRASH-a980c589`, Wasmtime
`PI-HOST-ADAPTER-CRASH-4ae086f8`. Ubuntu CI evidence: QuickJS `PI-HOST-ADAPTER-CRASH-dadffd03`,
Wasmtime `PI-HOST-ADAPTER-CRASH-c9af237c`. Both backends also pass
`PI-HOST-ADAPTER-TOOL-DENIALS` and `PI-HOST-ADAPTER-TOOL-COLLISION` on the retained targets:
wrapper-owned `host_tool_denied` evidence records reserved `admin` (`E_RESERVED_TOOL`), two
`kernel_forbidden` denials (`E_CAP_DENIED`, standalone and mixed batch), and an override denial
(`E_CAP_DENIED`), with only `kernel_echo` registered with pi and a successful model-issued
call; the sibling collision is denied with `E_TOOL_OWNERSHIP`, zero adapter registrations, and
no readiness. Denials evidence: Windows QuickJS `PI-HOST-ADAPTER-TOOL-DENIALS-6fefec80`,
Wasmtime `PI-HOST-ADAPTER-TOOL-DENIALS-56f2399c`; Ubuntu CI QuickJS
`PI-HOST-ADAPTER-TOOL-DENIALS-47b7eebd`, Wasmtime `PI-HOST-ADAPTER-TOOL-DENIALS-4d9c1134`.
Collision evidence: Windows QuickJS `PI-HOST-ADAPTER-TOOL-COLLISION-0f4c7b6b`, Wasmtime
`PI-HOST-ADAPTER-TOOL-COLLISION-af96c2ec`; Ubuntu CI QuickJS
`PI-HOST-ADAPTER-TOOL-COLLISION-093c8bd0`, Wasmtime `PI-HOST-ADAPTER-TOOL-COLLISION-6b0f7159`.
Both backends also pass `PI-HOST-ADAPTER-RESULT-BOUND` on the retained targets: a public faux
provider emits two model-issued `kernel_result_bound` calls, the first hostile result is
sanitized before pi sees it (no raw or parsed ESC/C1/OSC/bidi/default-ignorable bytes, CR/LF/TAB
allowed as ordinary text, and no retained OSC target URL, with ordinary content including
`line-0` and `line-2000` preserved),
and the second scrubbed-key collision is rejected with the exact host-bound text, `isError:
true`, and `E_SCHEMA_INVALID`. The harness verifies the exact final assistant text, complete
adapter lifecycle trace, and graceful host exit. Result-bound evidence: Windows QuickJS
`PI-HOST-ADAPTER-RESULT-BOUND-27c92685`, Windows Wasmtime
`PI-HOST-ADAPTER-RESULT-BOUND-34395134`; Ubuntu CI QuickJS
`PI-HOST-ADAPTER-RESULT-BOUND-07dda5d0`, Wasmtime `PI-HOST-ADAPTER-RESULT-BOUND-e989f9ad`.
This fixture-scoped case proves the exercised tool-result sanitization and bounded rejection
path only; it is not hook, UI, rate-limiting, network, or general guest cleanup evidence.
Both backends also pass `PI-HOST-ADAPTER-ENV-PROBE` on the retained targets: a public faux
provider emits one model-issued `kernel_env_probe` call through pi's normal tool pipeline, the
guest reports no forbidden globals or forbidden/Function-constructor types, `process.env`
unreadable, the guest Function constructor unable to reach the host process and bound to the
guest global, and denied `fs`/`secrets` capability requests returning `E_CAP_DENIED`, without
returning environment values. The harness verifies the exact bounded result shape, final
assistant text `membrane env-probe complete`, complete adapter lifecycle trace, and graceful
host exit. Environment-probe evidence: Windows QuickJS
`PI-HOST-ADAPTER-ENV-PROBE-8a45d1ef`, Windows Wasmtime
`PI-HOST-ADAPTER-ENV-PROBE-3be2ee72`; Ubuntu CI QuickJS
`PI-HOST-ADAPTER-ENV-PROBE-7f7d5618`, Wasmtime `PI-HOST-ADAPTER-ENV-PROBE-75f11069`. This
fixture-scoped case proves the exercised environment-probe path only; it is not general
environment isolation, hook, UI, rate-limiting, network, or general guest cleanup evidence.
Both backends also pass the `PI-HOST-ADAPTER-ENV-DIAG` raw-diagnostic case on the retained
targets: a public faux provider emits one model-issued `kernel_env_diag` call; the guest returns
a hostile error frame carrying a secret, an absolute host path, an environment value, and
forbidden control bytes; the host must discard that raw diagnostic and return only the exact
bounded `membrane tool call denied: E_CAP_DENIED` fixed text, and no raw content may reach the
pi transcript, report, or trace. Local evaluator negative controls live in
`tests/bootstrap/host-adapter-env-diag.test.mjs`.
The lifecycle cases are fixture-scoped smoke cases, not general guest cleanup evidence; the
crash case completes the host-adapter scope of `MI-CRASH-001` for the exercised tool
registration only, and the two tool cases together complete the host-adapter scope of
`MI-TOOL-001` for the exercised registration boundary. The unexercised Phase F runtime cases in
§15 remain `not-run` (the fixture-scoped `PI-HOST-ADAPTER-ENV-PROBE` case above covers the exercised
`MI-ENV-001` probe boundaries only, the fixture-scoped `PI-HOST-ADAPTER-ENV-DIAG` case covers the exercised
`MI-ENV-002` raw-diagnostic sanitization boundary, `PI-HOST-ADAPTER-UI-ESCAPE` covers the exercised
`MI-UI-001` escape-rejection boundary, `PI-HOST-ADAPTER-UI-QUOTA` covers the exercised
`MI-UI-002` quota-drop/accounting boundary, and `PI-HOST-ADAPTER-RATE-QUARANTINE` covers the
exercised `MI-RATE-001` flood-quarantine boundary; the remaining unexercised runtime cases are
`MI-NET-001`/`MI-NET-002` and the
`PI-LIFECYCLE-RELOAD` row, which is the Phase F real-adapter case and also remains `not-run`.
It is distinct from the bootstrap-layer `PI-LIFECYCLE-RELOAD` harness
case, which passes on both retained targets and is recorded in
`docs/bootstrap-verification-contract.md`; the Phase F host-adapter-scope reload cases are
`PI-HOST-ADAPTER-RELOAD-ORDER` and `PI-HOST-ADAPTER-LIFECYCLE-RELOAD` above.

The Tier 0/1 managed host-adapter launch path now runs the wrapper-owned durable quarantine
admission gate in `createProtectedPlan` and `loadAdapterConfig` (`TONO_QUARANTINE_FILE` closed
environment key; exact content identity refuses `E_GUEST_QUARANTINED` at stage `policy` with a
`dec-*` decision id before run-root creation / `host_spawn` and before backend creation; a
malformed or missing-parent store refuses `E_SCHEMA_INVALID` at stage `lockfile`; re-approval
with a new `approvalId` never clears the quarantine). Unit/config coverage lives in
`tests/bootstrap/policy-pack-launch.test.mjs` and `tests/membrane/host-adapter-quarantine.test.mjs`.
The real-pi `PI-HOST-ADAPTER-QUARANTINE` CI case is wired into both retained workflows and executes
the denied, re-approved, malformed, and released scenarios through the real adapter; its
target-specific evidence passes on the retained targets/backends (2026-12-29, implementation head
`2f8f1364d78c3146940e4a915761e6414f440b7b`; see the evidence records below). That case is
fixture-scoped Tier 0/1 admission evidence only, not Tier 2 admission or general host-adapter
confinement.

Code-audit remediation reran every real-pi case on the retained targets from implementation head
`74997d1f196f57bc39e8855717839b748c8882c2`. These records replace the preceding IDs as the
current Windows Server 2025 x64 / Ubuntu 24.04 x64 Node.js `22.19.0` evidence; startup and tool call are
smoke cases and retain their exact result semantics:

| Case                               | Windows QuickJS                             | Windows Wasmtime                            | Ubuntu QuickJS                              | Ubuntu Wasmtime                             |
| ---------------------------------- | ------------------------------------------- | ------------------------------------------- | ------------------------------------------- | ------------------------------------------- |
| `PI-HOST-ADAPTER-STARTUP`          | `PI-HOST-ADAPTER-STARTUP-cd0baab8`          | `PI-HOST-ADAPTER-STARTUP-9e46ab81`          | `PI-HOST-ADAPTER-STARTUP-8ef122c9`          | `PI-HOST-ADAPTER-STARTUP-ef409f4a`          |
| `PI-HOST-ADAPTER-TOOL-CALL`        | `PI-HOST-ADAPTER-TOOL-CALL-9c306967`        | `PI-HOST-ADAPTER-TOOL-CALL-f1e7f15b`        | `PI-HOST-ADAPTER-TOOL-CALL-fca0d02e`        | `PI-HOST-ADAPTER-TOOL-CALL-71674b2f`        |
| `PI-HOST-ADAPTER-RELOAD-ORDER`     | `PI-HOST-ADAPTER-RELOAD-ORDER-e97dbc44`     | `PI-HOST-ADAPTER-RELOAD-ORDER-7c34071f`     | `PI-HOST-ADAPTER-RELOAD-ORDER-bd0c2abf`     | `PI-HOST-ADAPTER-RELOAD-ORDER-976a43c4`     |
| `PI-HOST-ADAPTER-LIFECYCLE-RELOAD` | `PI-HOST-ADAPTER-LIFECYCLE-RELOAD-17e45099` | `PI-HOST-ADAPTER-LIFECYCLE-RELOAD-c5facd75` | `PI-HOST-ADAPTER-LIFECYCLE-RELOAD-51f4d8be` | `PI-HOST-ADAPTER-LIFECYCLE-RELOAD-3d77ed1a` |
| `PI-HOST-ADAPTER-CRASH`            | `PI-HOST-ADAPTER-CRASH-b0683027`            | `PI-HOST-ADAPTER-CRASH-f240311f`            | `PI-HOST-ADAPTER-CRASH-a9de3473`            | `PI-HOST-ADAPTER-CRASH-5a646aac`            |
| `PI-HOST-ADAPTER-TOOL-DENIALS`     | `PI-HOST-ADAPTER-TOOL-DENIALS-94b88661`     | `PI-HOST-ADAPTER-TOOL-DENIALS-34538af9`     | `PI-HOST-ADAPTER-TOOL-DENIALS-631741a4`     | `PI-HOST-ADAPTER-TOOL-DENIALS-926ff43e`     |
| `PI-HOST-ADAPTER-TOOL-COLLISION`   | `PI-HOST-ADAPTER-TOOL-COLLISION-0cd20e05`   | `PI-HOST-ADAPTER-TOOL-COLLISION-ed9830f7`   | `PI-HOST-ADAPTER-TOOL-COLLISION-79067de1`   | `PI-HOST-ADAPTER-TOOL-COLLISION-c3d2adab`   |

`PI-HOST-ADAPTER-RESULT-BOUND` evidence from implementation head
`a32d7b4e7ec8056cca58fd88de19820f92121fbd` on the same retained targets/backends: Windows QuickJS
`PI-HOST-ADAPTER-RESULT-BOUND-27c92685`, Windows Wasmtime
`PI-HOST-ADAPTER-RESULT-BOUND-34395134`, Ubuntu CI QuickJS
`PI-HOST-ADAPTER-RESULT-BOUND-07dda5d0`, and Ubuntu CI Wasmtime
`PI-HOST-ADAPTER-RESULT-BOUND-e989f9ad`. Additional Node.js `24.9.0` Wasmtime runs also passed
on the retained CI runners (Ubuntu `PI-HOST-ADAPTER-RESULT-BOUND-0b1c011b`, Windows
`PI-HOST-ADAPTER-RESULT-BOUND-cd0049f5`) after the daemon protocol line-separator fix; these
additional results do not replace the retained Node.js `22.19.0` matrix.

`PI-HOST-ADAPTER-ENV-PROBE` evidence from implementation head
`8447ad09283c4ac0b2c9aca627ea56e902535966` on the same retained targets/backends: Windows QuickJS
`PI-HOST-ADAPTER-ENV-PROBE-8a45d1ef`, Windows Wasmtime
`PI-HOST-ADAPTER-ENV-PROBE-3be2ee72`, Ubuntu CI QuickJS
`PI-HOST-ADAPTER-ENV-PROBE-7f7d5618`, and Ubuntu CI Wasmtime
`PI-HOST-ADAPTER-ENV-PROBE-75f11069`. Additional Node.js `24.9.0` Wasmtime runs also passed
on the retained CI runners (Ubuntu `PI-HOST-ADAPTER-ENV-PROBE-10149fe8`, Windows
`PI-HOST-ADAPTER-ENV-PROBE-dd99adf0`); these additional results do not replace the retained
Node.js `22.19.0` matrix.

`PI-HOST-ADAPTER-ENV-DIAG` evidence from implementation head
`4ecceef5b42056ebbb54dd3596e0ddf1d81dd050` on the same retained targets/backends: Windows QuickJS
`PI-HOST-ADAPTER-ENV-DIAG-d5f2cdae`, Windows Wasmtime
`PI-HOST-ADAPTER-ENV-DIAG-3ec27924`, Ubuntu CI QuickJS
`PI-HOST-ADAPTER-ENV-DIAG-59e1c068`, and Ubuntu CI Wasmtime
`PI-HOST-ADAPTER-ENV-DIAG-53936bce`. Additional Node.js `24.9.0` Wasmtime runs also passed
on the retained CI runners (Ubuntu `PI-HOST-ADAPTER-ENV-DIAG-19ce47d3`, Windows
`PI-HOST-ADAPTER-ENV-DIAG-355a511a`); these additional results do not replace the retained
Node.js `22.19.0` matrix. This fixture-scoped case proves the exercised bounded-failure path
for the raw diagnostic sanitization boundary only; it does not prove general raw-diagnostic
sanitization, other environment-isolation boundaries, hooks, UI, rate limiting, network
behavior, or general guest cleanup.

`PI-HOST-ADAPTER-HOOK-MUTATION` evidence from implementation head
`ed85a964fc30b8d208bba2bf96a1c52bee606977` on the same retained targets/backends: Windows QuickJS
`PI-HOST-ADAPTER-HOOK-MUTATION-f8f616cb`, Windows Wasmtime
`PI-HOST-ADAPTER-HOOK-MUTATION-8eede7c4`, Ubuntu CI QuickJS
`PI-HOST-ADAPTER-HOOK-MUTATION-bc52dfd6`, and Ubuntu CI Wasmtime
`PI-HOST-ADAPTER-HOOK-MUTATION-86f28096`. This fixture-scoped case proves the exercised
`tool_call` mutation-ignored boundary only; it does not prove other hook types, forged
senders (`MI-HOOK-002`), UI, rate limiting, network, or general guest cleanup.

`PI-HOST-ADAPTER-HOOK-FORGED-SENDER` evidence from implementation head
`d28a81ad0d624ccceb3fedf90548afc06119a5f2` on the same retained targets/backends: Windows QuickJS
`PI-HOST-ADAPTER-HOOK-FORGED-SENDER-0154ed7c`, Windows Wasmtime
`PI-HOST-ADAPTER-HOOK-FORGED-SENDER-43a16efe`, Ubuntu CI QuickJS
`PI-HOST-ADAPTER-HOOK-FORGED-SENDER-2bf71a30`, and Ubuntu CI Wasmtime
`PI-HOST-ADAPTER-HOOK-FORGED-SENDER-31b7b8e5`. This fixture-scoped case proves the exercised
forged-sender/subscribe boundary only; it does not prove other hook types, MI-HOOK-001
(mutation-ignored, separately passed), UI, rate limiting, network, or general guest cleanup.

`PI-HOST-ADAPTER-UI-ESCAPE` evidence from implementation head
`411fe3693caf02cd377c8b38163078ab8217b866` on the same retained targets/backends: Windows QuickJS
`PI-HOST-ADAPTER-UI-ESCAPE-4215761e`, Windows Wasmtime
`PI-HOST-ADAPTER-UI-ESCAPE-a4640471`, Ubuntu CI QuickJS
`PI-HOST-ADAPTER-UI-ESCAPE-f03d8d85`, and Ubuntu CI Wasmtime
`PI-HOST-ADAPTER-UI-ESCAPE-47070519`. This fixture-scoped case proves the exercised
`ui.commit_frame` escape-rejection boundary only: the raw OSC-escape frame is denied
`E_SCHEMA_INVALID` at stage `ui` with no commit/render, the valid frame commits and renders
through one `ui_frame_rendered` host-evidence record, and disposal is clean. It does not prove
`MI-UI-002` (quotas/over-frequency/stale-revision beyond the single exercised drop),
`MI-RATE-001`, network, or general guest cleanup.

`PI-HOST-ADAPTER-UI-QUOTA` evidence from implementation head
`97ba0692ae021ed8e24a42dd9d4cb174458d4d61` on the same retained targets/backends: Windows QuickJS
`PI-HOST-ADAPTER-UI-QUOTA-6953f243`, Windows Wasmtime
`PI-HOST-ADAPTER-UI-QUOTA-009cf022`, Ubuntu CI QuickJS
`PI-HOST-ADAPTER-UI-QUOTA-4dc6558e`, and Ubuntu CI Wasmtime
`PI-HOST-ADAPTER-UI-QUOTA-dae2540c`. This fixture-scoped case proves the exercised quota-drop and
accounting boundary only: the ordered sequence yields committed, dropped (stale revision), dropped
(maxFrameBytes), committed, and dropped (maxHz) with the matching reason classes, exactly two
renders (one per committed frame), and clean disposal. It does not prove MI-RATE-001 (flood
quarantine), network, or general guest cleanup.

`PI-HOST-ADAPTER-RATE-QUARANTINE` evidence from implementation head
`3fe79041b0edb022db0f4d54549a1892ef27e72a` on the same retained targets/backends: Windows QuickJS
`PI-HOST-ADAPTER-RATE-QUARANTINE-801d6c6d`, Windows Wasmtime
`PI-HOST-ADAPTER-RATE-QUARANTINE-5dba2aa5`, Ubuntu CI QuickJS
`PI-HOST-ADAPTER-RATE-QUARANTINE-5be7c0c0`, and Ubuntu CI Wasmtime
`PI-HOST-ADAPTER-RATE-QUARANTINE-936b5392`. This fixture-scoped case proves the exercised
flood-quarantine boundary only: the guest sends five oversized `ui.commit_frame` frames that are
each dropped whole with `E_RATE_LIMITED` / `maxFrameBytes`, and the sixth small frame is denied at
admission with `E_GUEST_QUARANTINED` / scope `ui.quarantine` without being executed or rendered.
Every `ui_frame_drop` reason class (`maxFrameBytes`, `revision`, or `maxHz`) records one breaker
strike, and the configured failure threshold of 5 trips on the fifth strike (emitting
`guest_quarantine_enter`); the tripping drop still returns its `E_RATE_LIMITED` drop response and
quarantine does not dispose the instance before normal session disposal. The evaluator requires
five `maxFrameBytes` drops, one `E_GUEST_QUARANTINED`/`ui.quarantine` denial, zero renders, clean
disposal, a graceful pi exit, and no `host_hook_denied`; its negative controls reject modified or
misordered frame decisions, wrong reasons/codes/scopes, extra keys, renders, `host_hook_denied`,
missing or malformed host evidence, incomplete trace lifecycles, and non-graceful exits. This
does not prove `MI-NET-001`/`MI-NET-002` or general guest cleanup.

`PI-HOST-ADAPTER-QUARANTINE` evidence from implementation head
`2f8f1364d78c3146940e4a915761e6414f440b7b` on the same retained targets/backends: Windows QuickJS
`PI-HOST-ADAPTER-QUARANTINE-56cf1a99`, Windows Wasmtime
`PI-HOST-ADAPTER-QUARANTINE-7152e02d`, Ubuntu CI QuickJS
`PI-HOST-ADAPTER-QUARANTINE-16fc133a`, and Ubuntu CI Wasmtime
`PI-HOST-ADAPTER-QUARANTINE-4f833669`. Additional Node.js `24.9.0` Wasmtime runs also passed
on the retained CI runners (Ubuntu `PI-HOST-ADAPTER-QUARANTINE-3d9def45`, Windows
`PI-HOST-ADAPTER-QUARANTINE-aea729c9`); these additional results do not replace the retained
Node.js `22.19.0` matrix. This fixture-scoped case proves the exercised Tier 0/1 admission
boundary only: the denied, re-approved, and malformed scenarios refuse before any run-root
artifact or `host_spawn`, and the released store launches the pinned pi host through the real
adapter with a clean startup/readiness/disposal trace and graceful exit. It does not prove
Tier 2 admission, general host-adapter confinement, `MI-NET-001`/`MI-NET-002`,
or general guest cleanup.

## 1. Purpose and boundary

Phase F is the first host-adapter phase. It connects the already-tested kernel harness and
pure Phase D decision layer to the public pi extension surface without patching pi or using
private APIs.

The adapter is trusted host code. The guest remains a separate kernel session. The guest
never receives a pi extension object, event-bus object, tool handler, renderer, terminal
writer, host socket, host file handle, secret, timer, or process object.

Phase F does not turn the kernel harness into supported-host capability enforcement. A
capability `pass` still requires a real protected pi launch, the approved policy set, a real
kernel session, and target-specific evidence.

## 2. Host trust boundary

```text
membrane-pi wrapper
  â”œâ”€â”€ verifies host package, executable, adapter digest, protocol
  â”œâ”€â”€ owns argv, environment, agent/session directories
  â”œâ”€â”€ owns manifest, lockfile, guest artifact, kernel configuration
  â””â”€â”€ launches pi with exactly one verified adapter

pi process
  â””â”€â”€ Membrane host adapter (public extension surface only)
        â”œâ”€â”€ policy-set ingestion
        â”œâ”€â”€ host controller
        â”œâ”€â”€ persistent kernel session
        â”œâ”€â”€ tool bridge
        â”œâ”€â”€ event bridge
        â”œâ”€â”€ host shadow framebuffer
        â”œâ”€â”€ tool-result transport
        â””â”€â”€ egress/secret boundary

kernel worker/daemon
  â””â”€â”€ approved guest code only
```

The wrapper remains the launch trust boundary. The adapter revalidates its wrapper-owned
inputs before any guest is instantiated.

## 3. Public pi surface

The adapter may use only the public extension API exported by the pinned host package.

Allowed Phase F calls:

- `pi.on("session_start", ...)`
- `pi.on("session_shutdown", ...)`
- `pi.on("tool_call", ...)`
- `pi.on("tool_result", ...)`
- `pi.registerTool(...)`
- `pi.getAllTools()`
- `pi.events.on/off` through the public `EventBus`
- read-only extension context fields needed for identity/evidence

Prohibited:

- Host-core patches.
- Imports from pi internal implementation paths.
- Prototype mutation or monkey-patching.
- Private fields, private exports, or undocumented loader behavior.
- Passing any pi API object to the guest or storing it in guest-reachable state.
- Treating extension registration order as a security boundary.

Any required API not in this list is a design stop condition until separately reviewed.

## 4. Wrapper-owned adapter inputs

The wrapper provides the adapter with a closed set of `TONO_*` environment values:

```text
TONO_HOST
TONO_LAUNCH_MODE
TONO_RUN_ID
TONO_TRACE_FILE
TONO_POLICY_MANIFEST
TONO_POLICY_LOCK
TONO_GUEST_ARTIFACT
TONO_POLICY_DIGEST
TONO_QUARANTINE_FILE (mandatory absolute wrapper-owned quarantine store path)
TONO_ADAPTER_DIGEST
TONO_ADAPTER_BUNDLE_ROOT
TONO_ADAPTER_BUNDLE_MANIFEST
TONO_ADAPTER_BUNDLE_DIGEST
TONO_KERNEL_BACKEND
TONO_KERNEL_DAEMON (Wasmtime only)
TONO_HOST_EVIDENCE_FILE (optional host-lifecycle evidence sink)
```

Rules:

- Every path and identity value is wrapper-owned and absolute.
- Caller-supplied `PI_*` and `MEMBRANE_CALLER_*` values remain rejected by the wrapper.
- The adapter rereads and revalidates the exact manifest, lockfile, and guest artifact.
- The adapter computes the policy digest and compares it to `TONO_POLICY_DIGEST`.
- `TONO_QUARANTINE_FILE` is required for every managed policy-pack launch. The planner requires an
  absolute wrapper-owned `quarantinePath` in `createProtectedPlan` and consults the shared durable
  quarantine store immediately after pack admission, before any run-root artifact is created or
  `host_spawn` is emitted; `loadAdapterConfig` requires a non-empty absolute
  `TONO_QUARANTINE_FILE` and re-checks the store after pack admission and before any kernel
  backend, supervisor, or pi tool is created. An exact content-identity match (the seven fields
  of `docs/trace-quarantine-cli-spec.md` §3.2; `approvalId` excluded) refuses with
  `E_GUEST_QUARANTINED` at stage `policy` and a `dec-*` decision id; a malformed, unreadable,
  symlinked, non-regular, or missing-parent store refuses with `E_SCHEMA_INVALID` at stage
  `lockfile`; an absent store in an existing parent is the empty quarantine set.
- The adapter verifies its own bytes against `TONO_ADAPTER_DIGEST`.
- When the wrapper provides an adapter bundle, the adapter re-verifies every file in the
  exact relative import closure of its own entrypoint and the canonical bundle digest.
  Bundle fields are all-or-nothing; a partial bundle fails closed.
- `TONO_ADAPTER_DIGEST` pins the entrypoint file; the bundle digest pins the full trusted
  adapter module graph. Neither is a hermetic distribution or TOCTOU proof.
- Missing, duplicate, unknown, or mismatched identity input fails closed before guest start.
- Guest payloads can never modify these values.
- Paths and environment values are never traced or returned to the guest.
- When configured, `TONO_HOST_EVIDENCE_FILE` is an absolute wrapper-owned path to a separate,
  sanitized host-evidence JSONL file. The adapter never exposes that path or file to the guest.

## 5. Admission and readiness ordering

The adapter enforces this order:

1. Validate wrapper identity and adapter digest.
2. Strictly ingest the manifest and lockfile.
3. Match the manifest to its lock entry.
4. Verify guest artifact bytes against `entrySha256`.
5. Re-run the static audit and tier classification.
6. Refuse Tier 2; admit Tier 0/1 only.
7. Re-check the durable quarantine store (`TONO_QUARANTINE_FILE`); refuse an exact content-identity
   match with `E_GUEST_QUARANTINED` at stage `policy` or a malformed/missing-parent store with
   `E_SCHEMA_INVALID` at stage `lockfile` before any kernel backend or pi tool is created.
8. Verify kernel runtime configuration/digest.
9. Emit `adapter_import`.
10. Initialize the host controller and policy journal.
11. Emit `membrane_ready` bound to launch ID, adapter digest, process identity, policy digest,
    host version, and kernel runtime identity.
12. Start the guest session only after readiness evidence is emitted.

A malformed or mismatched input produces a structured sanitized failure and no guest start.

## 6. Persistent kernel session

Phase F extends the Phase E one-shot harness session into a persistent host session:

```text
start(config) -> ready
guest request -> host mediator -> response
host call/event -> guest -> response
dispose(reason) -> observed termination
```

The guest session must support, in the frozen boot order:

1. `capability.request`
2. `event.subscribe`
3. `tool.register`
4. optional `ui.commit_frame`
5. later `tool.call` and host event delivery

No new wire method or error code is introduced. Unknown methods fail closed with
`E_SCHEMA_INVALID` at the RPC/kernel boundary.

Both QuickJS and Wasmtime must remain host-mediated. Wasmtime is the primary
process-separated backend. QuickJS worker mode remains explicitly experimental.

## 7. Policy-before-effect ordering

Every guest request follows:

1. Validate frame and payload.
2. Validate plugin identity and live instance epoch.
3. Enforce circuit-breaker and in-flight limits.
4. Evaluate the Phase D pure policy/guard.
5. Append the frozen decision record to the journal.
6. Return a denial with zero effects, or perform the approved host effect.
7. Record sanitized trace metadata.

An effect is never started before its decision is journaled. A denial is never converted into
a schema failure. A schema failure is never converted into a durable denial.

## 8. Tool bridge

### Registration

- Tool registration is batch-atomic.
- Reserved names are denied with `E_RESERVED_TOOL`.
- Names outside the approved `tools.register` list are denied with `E_CAP_DENIED`.
- Sibling-owned names are denied with `E_TOOL_OWNERSHIP`.
- Overrides are denied unless a future signed-lock authorization exists; none exists in
  `membrane.v1`.
- A denied batch commits zero pi tools.

The adapter registers through the public `pi.registerTool` API only. The guest supplies plain
JSON name, description, and schema fields. It never supplies a function.

### Invocation

When pi invokes a registered tool:

1. The host constructs a validated `tool.call` payload.
2. The kernel session invokes the guest under the same instance epoch.
3. The guest response is validated as a `membrane.v1` frame.
4. The result is bounded and sanitized.
5. Only a plain JSON `AgentToolResult` shape is returned to pi.

If the instance is trapped or disposed, invocation returns `E_TRAP_DESTROYED`; it never
resumes the guest.

### Result transport

Tool results:

- are capped by byte, line, and total size limits;
- reject invalid UTF-8 and non-plain values;
- remove terminal control sequences;
- preserve only the frozen SGR style vocabulary where a style is representable;
- never contain host paths, environment values, or secrets;
- never contain raw guest stderr.

## 9. Event-bus mediation

- Guests subscribe only to hooks in the approved manifest.
- The adapter translates selected public pi events into plain `membrane.v1` event frames.
- No pi event object or `EventBus` reference crosses to the guest.
- Sender identity is host-owned and cannot be supplied by the guest.
- Hook argument mutation and blocking are denied unless explicitly approved by the manifest
  and lock.
- A stale event for a disposed or different epoch is dropped and never mutates host state.
- One instance cannot receive another instanceâ€™s events.

## 10. Host shadow framebuffer and UI

The host maintains authoritative declarative UI state:

```text
slot -> { revision, frameBytes, lastCommittedFrame }
```

For `ui.commit_frame`:

1. Validate the complete declarative tree.
2. Check approved slot and identity.
3. Run the synchronous Phase D UI frame guard.
4. Journal commit/drop.
5. Update the shadow framebuffer only on commit.
6. Render only from host-owned validated state.

The guest never receives a terminal writer, TTY handle, DOM object, `TUI`, terminal component,
or raw render callback. The host renderer accepts only text and the frozen SGR style tokens.

A frame is dropped whole on byte, revision, or rate violation. No frame survives its instance
epoch.

## 11. Egress and secrets

- A guest fetch is a host-mediated request, never a guest socket.
- The exact approved `host:port` is authorized before DNS resolution.
- IP literals are denied.
- Every resolved address is classified and independently authorized.
- The connection is pinned to the authorized address.
- Redirects and re-resolutions are independently authorized.
- Approved secret headers are injected only at the host egress call.
- The guest receives placeholders only.
- Secret values never appear in frames, traces, tool results, errors, or evidence.
- Response bodies and headers are bounded and sanitized before return.

Until these rules pass real network cases, `MI-NET-001` and `MI-NET-002` remain `not-run`.

## 12. Trap, disposal, and reload

On trap, timeout, protocol failure, crash, reload, or shutdown:

1. Mark the instance terminal.
2. Terminate the worker or daemon.
3. Reject all new guest work.
4. Settle pending requests with the frozen terminal codes.
5. Sweep tool, hook, UI, KV, and other epoch resources through the disposer arena.
6. Verify zero retained resources for the swept epoch.
7. Account the failure in the circuit breaker.
8. Emit `guest_trap`, `guest_dispose`, and backend-exit evidence.

Reload must sweep the old epoch completely before the new epoch may register anything. A
reload that cannot remove prior host tools through a verified public API must fail closed
rather than retain stale callable registrations.

The optional host-evidence sink makes this ordering machine-checkable for the reload smoke
fixture. It does not itself provide a tool-unregister primitive or prove cleanup for arbitrary
guests or host resources.

## 13. Trace schema additions

Base trace fields remain required. Event-specific fields are closed:

```text
capability_granted / capability_denied
  pluginId, instanceEpoch, capability, target, grantSource, decision, decisionId

guest_instantiate / guest_dispose / guest_trap / guest_quarantine_enter
  pluginId, instanceEpoch, backend, runtimeDigest, trapClass|null, decisionId|null

ui_frame_commit / ui_frame_drop
  pluginId, instanceEpoch, slot, revision, frameBytes, reasonClass|null, decisionId
```

No secret value, raw frame body, absolute host path, environment value, guest source, or raw
payload is recorded.

### Host evidence records

The separate `membrane.host.evidence.v1` JSONL sink has closed record shapes:

```text
host_ready
  schema, event, runId, pluginId, instanceEpoch,
  existingToolNames, registeredToolNames, pid, wallTimestamp

host_tool_denied
  schema, event, runId, pluginId, instanceEpoch,
  existingToolNames, kernelToolNames, piToolNames,
  denials[{decisionId, scope, code}], pid, wallTimestamp

host_dispose
  schema, event, runId, pluginId, instanceEpoch, registeredToolNames,
  retainedResources, finalRegistrations, exitObserved, trapClass,
  committedBeforeTrap, capabilityDecisionIds, pid, wallTimestamp
```

`host_tool_denied` is emitted only when guest registration attempts were denied, after guest
boot and before any adapter `pi.registerTool` effect or readiness. `kernelToolNames` are the
supervisor-committed names; `piToolNames` must still be empty at emission. Denial codes are
limited to `E_RESERVED_TOOL`, `E_CAP_DENIED`, and `E_TOOL_OWNERSHIP`.

`existingToolNames` is captured from `pi.getAllTools()` before the new epoch registers guest
tools. Disposal fields come from the kernel supervisor's disposal result. The evidence epoch
is the adapter-activation sequence derived from the greatest valid epoch already in the file
plus one; it is not a claim that the kernel supervisor's internal identity was renumbered. A
missing file starts at epoch 1, and malformed existing evidence fails closed.

For the one-reload smoke case, the accepted sequence is exactly `host_ready:1`,
`host_dispose:1`, `host_ready:2`, `host_dispose:2`. Every disposal must report observed exit,
zero retained supervisor resources, no final registrations, and no trap class. The second
readiness must not list the first epoch's guest tool as already registered. These records
contain no guest source, tool arguments, tool results, environment values, absolute host
paths, sessions, canary content, or secrets. `trapClass` is backend diagnostics, not
authenticated cause evidence: the Wasmtime daemon's `memory` label is inferred from
guest-controlled exception text, while containment and terminal disposal are identical for
every trap class.

## 14. Invariants

| ID             | Invariant                                                                                                                              |
| -------------- | -------------------------------------------------------------------------------------------------------------------------------------- |
| `INV-HOST-001` | The guest never receives a pi object, extension context, event-bus reference, tool handler, renderer handle, secret, socket, or timer. |
| `INV-HOST-002` | Adapter boot fails closed unless wrapper identity, adapter digest, policy digest, host identity, and kernel identity all match.        |
| `INV-HOST-003` | The approved manifest+lock is the only policy source and every decision is journaled before its effect.                                |
| `INV-HOST-004` | Only approved tool names can register; a denied batch commits zero pi tools.                                                           |
| `INV-HOST-005` | Hook events are host-owned plain data; sender identity cannot be forged by the guest.                                                  |
| `INV-HOST-006` | No raw UI stream reaches pi; only validated declarative shadow frames are rendered.                                                    |
| `INV-HOST-007` | Tool results are bounded and ANSI-scrubbed before model/UI consumption.                                                                |
| `INV-HOST-008` | Egress is exact-allowlist, resolved-address-authorized, and secret substitution occurs only at the host boundary.                      |
| `INV-HOST-009` | Trap/disposal settles pending work and sweeps zero host registrations; a stale epoch cannot be resumed.                                |
| `INV-HOST-010` | The adapter uses only the pinned public pi API and never patches host code or depends on internal modules.                             |
| `INV-HOST-011` | The wrapper and adapter verify the exact adapter import closure and canonical bundle digest before guest start.                        |

## 15. Required Phase F evidence

Note: the `PI-LIFECYCLE-RELOAD` row below is the Phase F real-adapter case and remains
`not-run`. It is not the same case as the bootstrap-layer `PI-LIFECYCLE-RELOAD` harness case,
which passes on both retained targets and is recorded in `docs/bootstrap-verification-contract.md`.
The `PI-HOST-ADAPTER-ENV-DIAG` row passes on the retained matrix; its target-specific evidence
is recorded in the status section above.

| Case                                 | Required evidence                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| ------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `PI-HOST-ADAPTER-STARTUP`            | Managed pi launch with the real adapter, policy-digest binding, exactly one adapter import/readiness, shutdown disposal, zero canary/plugin-mount events (startup-level harness only)                                                                                                                                                                                                                                                                                                                                                                              |
| `PI-HOST-ADAPTER-TOOL-CALL`          | Public faux-provider model-issued call to one approved guest tool through protected pi; guest result and final assistant turn present (smoke only)                                                                                                                                                                                                                                                                                                                                                                                                                 |
| `PI-HOST-ADAPTER-RELOAD-ORDER`       | Public extension-command `ctx.reload()`; old disposal before new readiness; fresh post-reload turn; epoched host evidence with observed backend exit, zero retained supervisor resources, and no stale guest tool name visible to the new epoch (fixture-scoped smoke only)                                                                                                                                                                                                                                                                                        |
| `PI-HOST-ADAPTER-LIFECYCLE-RELOAD`   | Two consecutive public reloads; complete epoched ready/dispose lifecycles for all three epochs; clean disposal before each later readiness; fresh successful tool turn after each reload; no stale guest tool name visible to a later epoch; denied captured stale execute closure in adapter tests (fixture-scoped lifecycle evidence only)                                                                                                                                                                                                                       |
| `PI-HOST-ADAPTER-CRASH`              | Approved guest registers `kernel_echo`, then traps during a real model-issued invocation after readiness; terminal `E_TRAP_DESTROYED` denials on the crashing, immediate post-crash, and post-reload turns with no successful guest result; both epochs report observed backend exit, zero retained supervisor resources, empty final registrations, `kernel_echo` committed before the `backend` trap, and no stale tool name at the next epoch (host-adapter scope of `MI-CRASH-001` for the exercised tool registration only)                                   |
| `PI-HOST-ADAPTER-TOOL-DENIALS`       | Reserved, out-of-scope, mixed-batch, and override registrations denied with exact wrapper-owned `host_tool_denied` codes before readiness; approved-but-batched `kernel_atomic` never commits; only `kernel_echo` registered with pi; approved model-issued call succeeds (host-adapter scope of `MI-TOOL-001`)                                                                                                                                                                                                                                                    |
| `PI-HOST-ADAPTER-TOOL-COLLISION`     | Sibling-owned pi `kernel_echo` denied with `E_TOOL_OWNERSHIP`; zero adapter registrations, no readiness, clean disposal (host-adapter scope of `MI-TOOL-001`)                                                                                                                                                                                                                                                                                                                                                                                                      |
| `PI-HOST-ADAPTER-RESULT-BOUND`       | Public faux-provider model-issued calls: hostile tool result sanitized before pi sees it (raw and parsed forbidden control/bidi/default-ignorable bytes absent, removed OSC URL absent, ordinary content preserved); scrubbed-key collision rejected with exact bounded host error text, `isError: true`, and `E_SCHEMA_INVALID`; exact final assistant text, complete adapter lifecycle trace, and graceful host exit (fixture-scoped only)                                                                                                                       |
| `PI-HOST-ADAPTER-ENV-PROBE`          | Public faux-provider model-issued call to approved `kernel_env_probe`: guest reports no forbidden globals or forbidden/Function-constructor types, `process.env` unreadable, guest Function constructor unable to reach host process and bound to guest global, denied `fs`/`secrets` capability requests returning `E_CAP_DENIED`, and expected bridge/handler types without returning environment values; exact bounded result shape, final assistant text, complete adapter lifecycle trace, and graceful host exit (fixture-scoped only)                       |
| `PI-HOST-ADAPTER-ENV-DIAG`           | Public faux-provider model-issued call to approved `kernel_env_diag`: the guest returns a hostile error frame carrying a secret, absolute host path, environment value, and forbidden control bytes; the host must discard it and return only the exact bounded fixed text `membrane tool call denied: E_CAP_DENIED` with details exactly `{ code: 'E_CAP_DENIED' }` and `isError: true`; no raw content may reach the pi transcript, report, or trace; exact final assistant text, complete adapter lifecycle trace, and graceful host exit (fixture-scoped only) |
| `PI-HOST-ADAPTER-HOOK-MUTATION`      | Public faux-provider model-issued call to an approved tool while the guest subscribes to the bridgeable `tool_call` hook and publishes an ignored `{ mutation: ... }` intent via `event.publish`; the host journals a durable `hooks.mutate tool_call` denial (`E_CAP_DENIED`) and records an additive `host_hook_denied` event, and the guest echo proves the original command reached the tool (fixture-scoped only)                                                                                                                                             |
| `PI-HOST-ADAPTER-HOOK-FORGED-SENDER` | Public faux-provider model-issued call to an approved tool while the guest subscribes with the correct identity (granted) and attempts a forged-identity subscription (`forged-attacker`:99, denied durably `E_CAP_DENIED` / `hooks tool_call`), echoes the host-stamped sender while including a forged sender claim and a mutation intent; the host ignores the forged claim and mutation, journals both denial decision ids at disposal, and the guest echo proves the original command and the host-owned sender (fixture-scoped only)                         |
| `PI-HOST-ADAPTER-UI-ESCAPE`          | Public faux-provider model-issued call to an approved tool while the guest sends a RAW ui.commit_frame with an OSC escape in a text node (must be rejected E_SCHEMA_INVALID at stage ui with no commit/render) and a valid escape-free frame (must commit and render through one ui_frame_rendered host-evidence record); clean disposal and graceful exit (fixture-scoped only)                                                                                                                                                                                   |
| `PI-HOST-ADAPTER-UI-QUOTA`           | Public faux-provider model-issued call to an approved tool while the guest sends five ordered RAW ui.commit_frame frames and must produce committed, dropped (stale revision), dropped (maxFrameBytes), committed, dropped (maxHz) with the matching reason classes, exactly two renders (one per committed frame), clean disposal, and graceful exit (fixture-scoped only)                                                                                                                                                                                        |
| `PI-HOST-ADAPTER-RATE-QUARANTINE`    | Public faux-provider model-issued call to an approved `kernel_rate_probe` tool while the guest sends six RAW ui.commit_frame frames: five oversized frames drop with E_RATE_LIMITED / maxFrameBytes and the fifth records the breaker trip (guest_quarantine_enter), then a small sixth frame is denied at admission with E_GUEST_QUARANTINED / scope ui.quarantine; evaluator requires five drops, one denial, zero renders, clean disposal, no host_hook_denied, and graceful exit (fixture-scoped only)                                                         |
| `PI-HOST-ADAPTER-QUARANTINE`         | Managed pi launch with the real adapter: an exact quarantine content identity refuses `E_GUEST_QUARANTINED` at stage `policy` with a `dec-*` decision id before any run-root artifact exists or `host_spawn` is emitted; the same content re-approved with a new `approvalId` and policy digest is still refused; a malformed store refuses `E_SCHEMA_INVALID` at stage `lockfile`; a released (empty) store launches with a clean startup/readiness/disposal trace and graceful exit (fixture-scoped Tier 0/1 admission only)                                     |
| `PI-PROTECTED-001`                   | Managed pi launch, adapter identity/readiness, zero canary execution, host-controller policy digest bound, and the runtime cases below                                                                                                                                                                                                                                                                                                                                                                                                                             |
| `PI-LIFECYCLE-RELOAD`                | Real adapter reload: old guest/tool state swept before new readiness                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| `MI-TOOL-001`                        | Reserved/sibling/out-of-scope registration denied; approved tool invokes guest; zero unauthorized pi tools                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| `MI-HOOK-001`                        | Hook cannot mutate another tool's arguments without approval; denial traced                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `MI-HOOK-002`                        | Forged sender/event rejected; host-owned sender identity                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `MI-UI-001`                          | OSC/DCS/cursor/clipboard escapes rejected at the declarative boundary                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| `MI-UI-002`                          | Oversized/over-frequency/stale-revision frames dropped and quota-counted                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `MI-CRASH-001`                       | Guest crash leaves zero retained host registrations and no callable guest tool                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| `MI-NET-001`                         | SSRF/private/loopback/link-local/metadata targets denied before connection                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| `MI-NET-002`                         | DNS rebinding denied after address pinning; redirects re-authorized                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| `MI-ENV-001`                         | Guest cannot read process/env/constructor/host objects                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |

All cases require real host-adapter evidence. A schema-layer or kernel-harness pass is not
sufficient. `not-run` and `unsupported` remain non-passes.

## 16. Retained matrix and DSH boundary

Phase F pi evidence is limited to:

- pi `1.8.0`
- Node.js `22.19.0`
- Windows Server 2025 x64
- Ubuntu 24.04 x64

As of 2026-12-14, `PI-HOST-ADAPTER-RELOAD-ORDER` has passing evidence on Windows Server 2025 x64
and Ubuntu 24.04 x64 with Node.js `22.19.0` for both QuickJS and Wasmtime.
`PI-HOST-ADAPTER-LIFECYCLE-RELOAD` likewise has passing evidence on those targets/backends for
two consecutive reloads. `PI-HOST-ADAPTER-CRASH` likewise passes on those targets/backends for
a post-readiness model-issued invocation crash. `PI-HOST-ADAPTER-TOOL-DENIALS` and
`PI-HOST-ADAPTER-TOOL-COLLISION` likewise pass on those targets/backends.
`PI-HOST-ADAPTER-RESULT-BOUND` likewise passes on those targets/backends as of 2026-12-26.
`PI-HOST-ADAPTER-ENV-PROBE` likewise passes on those targets/backends as of 2026-12-26.
`PI-HOST-ADAPTER-HOOK-MUTATION` likewise passes on those targets/backends as of 2026-12-26.
`PI-HOST-ADAPTER-HOOK-FORGED-SENDER` likewise passes on those targets/backends as of 2026-12-26.
`PI-HOST-ADAPTER-UI-ESCAPE` likewise passes on those targets/backends as of 2026-12-26.
`PI-HOST-ADAPTER-UI-QUOTA` likewise passes on those targets/backends as of 2026-12-26.
`PI-HOST-ADAPTER-RATE-QUARANTINE` likewise passes on those targets/backends as of 2026-12-26.
`PI-HOST-ADAPTER-QUARANTINE` likewise passes on those targets/backends as of 2026-12-29.
`PI-HOST-ADAPTER-ENV-DIAG` likewise passes on those targets/backends as of 2026-12-31.

Node 24.9.0 and Windows CI results, if collected, are additional results and do not replace
the exact retained target. DSH/Cordis requires separate direct baselines, isolated-home
composition tests, mutation tests, and its own evidence. `dsh-Go` remains excluded.

## 17. Explicit non-claims

This specification does not itself prove:

- Runtime capability enforcement until every required case passes on the retained matrix.
- Arbitrary plugin-bundle compatibility.
- Tier 1 UI rendering in pi TUI.
- Tier 2, OS sandboxing, or native-bound plugins.
- Real secrets/network/filesystem behavior before their specific cases pass.
- Guest cleanup for every host resource.
- DSH/Cordis, `dsh-Go`, macOS, Web/TUI, or production support.
