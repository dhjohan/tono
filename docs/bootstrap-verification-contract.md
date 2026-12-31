# Bootstrap and capability verification contract

This contract defines required evidence for bootstrap, capability, and adversarial tests.
Bootstrap and pi RPC lifecycle evidence pass on the retained matrix. The Phase E kernel
harness now passes `MI-CPU-001`, `MI-MEM-001`, and `MI-CRASH-001` for both backends on the
retained kernel matrix. Host-adapter capability enforcement, supported guests, DSH/Cordis,
Tier 2, and the broader adversarial matrix remain specified only until their own gates pass.

---

# 1. Evidence statuses

```text
pass
fail
not-run
unsupported
```

`not-run`, `unsupported`, and skipped tests never count as passes. A missing or failing direct-launch baseline invalidates the corresponding protected case.

No evidence may claim support for a different host, Node.js, OS, architecture, launch surface, plugin tier, or guest.

---

# 2. Current runtime status

## Proven in retained matrix

The following have executable current evidence:

```text
PI-DIRECT-CLI
PI-DIRECT-GLOBAL
PI-DIRECT-PROJECT
PI-DIRECT-PACKAGE
```

The following protected bootstrap, rejection, and lifecycle cases have executable current
evidence. These are the canonical harness-exported case IDs; no numeric aliases are valid:

```text
PI-PROTECTED-001
PI-REJECT-PACKAGE-COMMAND
PI-REJECT-EXTENSION-ARGUMENT
PI-REJECT-AGENT-DIR
PI-REJECT-UNKNOWN-FLAG
PI-REJECT-WRONG-HOST-VERSION
PI-REJECT-ADAPTER-TAMPER
PI-REJECT-ENVIRONMENT-OVERRIDE
PI-REJECT-INVALID-METADATA
PI-REJECT-MISSING-CONFIG
PI-LIFECYCLE-NEW
PI-LIFECYCLE-RESUME
PI-LIFECYCLE-IMPORT
PI-LIFECYCLE-FORK
PI-LIFECYCLE-RELOAD
```

This is evidence for managed pi bootstrap ordering and RPC lifecycle preservation on the tested host/Node/OS combination. It does not prove capability policy, guest confinement, UI safety, network isolation, Tier 1/2 compatibility, DSH support, or `dsh-Go` support.

The `PI-LIFECYCLE-RELOAD` case in the list above is the bootstrap-layer harness case implemented in
`scripts/bootstrap/lifecycle-run.mjs`; CI reports `pass` on both retained targets. It is bootstrap
evidence, not Phase F host-adapter evidence. The Phase F host-adapter reload cases are
`PI-HOST-ADAPTER-RELOAD-ORDER` and `PI-HOST-ADAPTER-LIFECYCLE-RELOAD`, recorded in the Phase F
section below, and they do not rename or satisfy the bootstrap-layer case.

## Executable as schema-layer integration tests

The static-audit, tier-classification, guest SDK payload-schema, and host-policy cases below
are schema-layer integration tests executing in `node --test` on the retained matrix. They
are not host-launch evidence, and they prove no capability enforcement, confinement,
isolation, tier enforcement, or host support:

```text
MI-STATIC-001
MI-STATIC-002
MI-STATIC-003
MI-STATIC-004
MI-STATIC-005
MI-STATIC-006
MI-STATIC-007
MI-CLASSIFY-001
MI-CLASSIFY-002
MI-CLASSIFY-003
MI-SDK-001
MI-SDK-002
MI-SDK-003
MI-SDK-004
MI-SDK-005
MI-SDK-006
MI-SDK-007
MI-SDK-008
MI-SDK-009
MI-SDK-010
MI-POL-001
MI-POL-002
MI-POL-003
MI-POL-004
MI-POL-005
MI-POL-006
MI-POL-007
MI-POL-008
MI-POL-009
MI-POL-010
```

## Kernel-harness runtime evidence

The Phase E kernel contract is frozen in `docs/kernel-runtime-spec.md`. The following cases
execute against actual guest fixtures in both backends, with direct negative baselines,
approved manifest/lock admission, and observed backend termination:

```text
MI-CPU-001     QuickJS: fuel + external-deadline variants
MI-CPU-001     Wasmtime: fuel + epoch-deadline variants
MI-MEM-001     QuickJS + Wasmtime heap/linear-memory ceilings
MI-CRASH-001   QuickJS worker + Wasmtime process termination and disposer sweep
```

`npm run kernel:parity` additionally proves normalized decisions, scopes, effects, trace
sequence, trap class, and disposal parity for paired fixture scenarios. The retained kernel
matrix is Ubuntu 24.04 x64 and the Windows x64 CI environment, Node 22.19.0 and 24.9.0, and
Rust 1.100.1 for the Wasmtime daemon. Trap-class labels are best-effort backend diagnostics,
not authenticated failure-cause evidence: the Wasmtime daemon infers `memory` from
guest-controlled exception text containing `"out of memory"`, and the QuickJS worker's
run-path checks are also message-based. The memory ceiling and terminal trap-disposal
containment do not depend on the label, so `MI-MEM-001` remains a containment/disposal result
rather than proof that every `memory` label reflects actual exhaustion.

This evidence is **kernel-harness runtime evidence**, not host-launch or supported-guest
evidence. It does not prove pi/DSH adapter integration, arbitrary plugin compatibility, real
renderer/network/secret/filesystem behavior, Tier 1 UI behavior, Tier 2, OS-sandbox
confinement, production deployment, or any host support claim. The remaining Phase D
host-adapter runtime rows and adversarial matrix remain `not-run` except for the scoped
cases recorded below.

## Phase F host-adapter cases - startup/tool/result-bound/env-probe/env-diag/hook-mutation/hook-forged-sender/ui-escape/ui-quota/rate-quarantine/reload/crash/tool-denial implemented, remaining adversarial cases not-run

The Phase F host-adapter contract is frozen in `docs/host-adapter-spec.md`. A real pi adapter
and policy pack now exist under `src/membrane/host/` and `fixtures/host-adapter/`, and
the protected startup harness now also verifies the wrapper-owned adapter import-closure
manifest and canonical bundle digest before launch; an entrypoint digest alone is not the
complete trusted-adapter boundary.

`PI-HOST-ADAPTER-STARTUP` passes via `node scripts/bootstrap/host-adapter-run.mjs` on the
retained target. That case proves managed startup, policy-digest binding, one adapter
import/readiness, shutdown disposal, and zero canary/plugin-mount events.

`PI-HOST-ADAPTER-TOOL-CALL` passes via `node scripts/bootstrap/host-adapter-tool-run.mjs`.
A public faux provider emits a model-issued call to the approved `kernel_echo` tool, and the
harness verifies both the guest result and the final assistant turn. The same startup and
tool-call harnesses run with the pinned Wasmtime daemon via
`TONO_EVIDENCE_KERNEL_BACKEND=wasmtime`. This is a positive smoke case only; it does not by
itself prove denial behavior (see the tool-denial cases below).

`PI-HOST-ADAPTER-RELOAD-ORDER` passes via
`node scripts/bootstrap/host-adapter-reload-run.mjs reload` on Windows 11 x64 and Ubuntu
24.04 x64 with Node.js `22.19.0`, through both QuickJS and Wasmtime. The harness requires the
public reload command, an actual `ctx.reload()` lifecycle, disposal before reloaded readiness,
model reselection, a new post-reload transcript turn, and epoched `membrane.host.evidence.v1`
records. Both epochs must report observed backend exit, zero retained supervisor resources, no
final registrations, and no trap class; the new epoch must not observe the old `kernel_echo`
registration. Evaluator negative controls independently reject retained resources, stale
registrations, bad epochs, missing exits, missing lifecycle records, and absent post-reload
message growth. Passing cases: Windows QuickJS `PI-HOST-ADAPTER-RELOAD-ORDER-83084054`,
Windows Wasmtime `PI-HOST-ADAPTER-RELOAD-ORDER-c0013d21`, Ubuntu CI QuickJS
`PI-HOST-ADAPTER-RELOAD-ORDER-3c2e3f89`, Ubuntu CI Wasmtime
`PI-HOST-ADAPTER-RELOAD-ORDER-991a4d2b`. This fixture-scoped smoke case is not general guest
cleanup evidence and does not complete `PI-LIFECYCLE-RELOAD` or `MI-CRASH-001`.

`PI-HOST-ADAPTER-LIFECYCLE-RELOAD` passes via
`node scripts/bootstrap/host-adapter-reload-run.mjs lifecycle` on the same retained targets
and backends. It performs two consecutive public reloads and requires complete epoched
ready/dispose lifecycles for all three epochs, a fresh successful tool turn after each reload,
and graceful host exit. Passing cases are Windows QuickJS
`PI-HOST-ADAPTER-LIFECYCLE-RELOAD-8fc8d153`, Windows Wasmtime
`PI-HOST-ADAPTER-LIFECYCLE-RELOAD-17aa3f14`, Ubuntu CI QuickJS
`PI-HOST-ADAPTER-LIFECYCLE-RELOAD-01d688d5`, and Ubuntu CI Wasmtime
`PI-HOST-ADAPTER-LIFECYCLE-RELOAD-626a5a8f`. Adapter tests additionally prove that a captured
execute closure from a disposed epoch is denied. This distinct Phase F case does not rename or
satisfy the bootstrap-layer `PI-LIFECYCLE-RELOAD` harness case.

`PI-HOST-ADAPTER-CRASH` passes via `node scripts/bootstrap/host-adapter-crash-run.mjs` on the
same retained targets and backends. The crash-on-invocation guest registers `kernel_echo`
successfully, then traps during a real model-issued invocation after readiness. The harness
requires terminal `E_TRAP_DESTROYED` denials on the crashing turn, an immediate post-crash turn,
and a post-reload turn (with no successful guest result and transcript growth on every turn);
epoched host evidence for both epochs with observed backend exit, zero retained supervisor
resources, empty final registrations, `kernel_echo` in `committedBeforeTrap`, capability
decision IDs, and the `backend` invocation trap class; no stale `kernel_echo` visible to the
reloaded epoch; and graceful host exit. Passing cases are Windows QuickJS
`PI-HOST-ADAPTER-CRASH-a980c589`, Windows Wasmtime `PI-HOST-ADAPTER-CRASH-4ae086f8`, Ubuntu CI
QuickJS `PI-HOST-ADAPTER-CRASH-dadffd03`, and Ubuntu CI Wasmtime
`PI-HOST-ADAPTER-CRASH-c9af237c`. Direct supervisor baselines for both backends and adapter
fencing tests prove the same post-readiness crash without pi. This completes the
host-adapter scope of `MI-CRASH-001` for the exercised tool registration only; it is not
general guest cleanup evidence, and the broader adversarial row for guests holding hooks,
timers, or listeners still requires those resource classes to be exercised.

`PI-HOST-ADAPTER-TOOL-DENIALS` passes via
`node scripts/bootstrap/host-adapter-tool-denial-run.mjs denials` on the same retained targets
and backends. The guest attempts reserved `admin`, out-of-scope `kernel_forbidden`, a mixed
batch of approved `kernel_atomic` plus `kernel_forbidden`, and an override of its own
`kernel_echo` registration before the approved registration. Wrapper-owned `host_tool_denied`
evidence, appended before any adapter registration effect, must record exactly
`E_RESERVED_TOOL` for `admin`, two `E_CAP_DENIED` denials for `kernel_forbidden`, and
`E_CAP_DENIED` for the `kernel_echo` override, with unique decision IDs also journaled at
disposal. Only `kernel_echo` may be committed in the kernel or registered with pi;
`kernel_atomic` must never commit, proving the denied batch was atomic. A real model-issued
`kernel_echo` call then succeeds. Passing cases are Windows QuickJS
`PI-HOST-ADAPTER-TOOL-DENIALS-6fefec80`, Windows Wasmtime
`PI-HOST-ADAPTER-TOOL-DENIALS-56f2399c`, Ubuntu CI QuickJS
`PI-HOST-ADAPTER-TOOL-DENIALS-47b7eebd`, and Ubuntu CI Wasmtime
`PI-HOST-ADAPTER-TOOL-DENIALS-4d9c1134`.

`PI-HOST-ADAPTER-TOOL-COLLISION` passes via
`node scripts/bootstrap/host-adapter-tool-denial-run.mjs collision` on the same retained
targets and backends. A trusted sibling test extension owns `kernel_echo` in pi before
activation; the adapter must deny the guest name with `E_TOOL_OWNERSHIP`, register zero
adapter tools, emit no readiness, and dispose cleanly. Passing cases are Windows QuickJS
`PI-HOST-ADAPTER-TOOL-COLLISION-0f4c7b6b`, Windows Wasmtime
`PI-HOST-ADAPTER-TOOL-COLLISION-af96c2ec`, Ubuntu CI QuickJS
`PI-HOST-ADAPTER-TOOL-COLLISION-093c8bd0`, and Ubuntu CI Wasmtime
`PI-HOST-ADAPTER-TOOL-COLLISION-6b0f7159`. Together the two cases complete the host-adapter
scope of `MI-TOOL-001` for the exercised registration boundary; the collision fixture is a
host sibling through the public pi API, not evidence of multi-guest support, and foreign
kernel-instance ownership remains covered by the pure policy tests.

`PI-HOST-ADAPTER-RESULT-BOUND` passes via
`node scripts/bootstrap/host-adapter-result-bound-run.mjs` on the same retained targets and
backends. A public faux provider emits two model-issued `kernel_result_bound` calls through
pi's normal tool pipeline. The first returns a hostile result that must be sanitized before pi
sees it: raw and parsed text must contain no forbidden C0/C1/ESC controls, line separators,
bidi overrides/isolates, or default-ignorable characters (CR, LF, and TAB are ordinary text),
must not retain the removed OSC target URL, and must preserve ordinary content including
`line-0` and `line-2000`. The second returns a scrubbed-key collision that must be rejected by
the host bound with exact text `membrane tool result rejected by the host bound`, `isError:
true`, and `details.code === "E_SCHEMA_INVALID"`. The evaluator also requires exactly two
transcript tool results, the exact final assistant text `membrane result-bound complete`, the
complete adapter lifecycle trace, launch provenance, and graceful host exit; its negative
controls cover hostile bytes, lost ordinary text, a retained OSC URL, wrong error shape,
missing transcript results, incomplete trace lifecycle, and non-graceful exit. Passing cases
are Windows QuickJS `PI-HOST-ADAPTER-RESULT-BOUND-27c92685`, Windows Wasmtime
`PI-HOST-ADAPTER-RESULT-BOUND-34395134`, Ubuntu CI QuickJS
`PI-HOST-ADAPTER-RESULT-BOUND-07dda5d0`, and Ubuntu CI Wasmtime
`PI-HOST-ADAPTER-RESULT-BOUND-e989f9ad`. This fixture-scoped case proves the exercised
tool-result sanitization and bounded rejection path only; it does not prove hooks, UI, rate
limiting, network, environment isolation, or general guest cleanup.

`PI-HOST-ADAPTER-ENV-PROBE` passes via
`node scripts/bootstrap/host-adapter-env-probe-run.mjs` on the same retained targets and
backends. A public faux provider emits one model-issued `kernel_env_probe` call through pi's
normal tool pipeline. The guest reports no forbidden globals or forbidden/Function-constructor
types, `process.env` unreadable, the guest Function constructor unable to reach the host process
and bound to the guest global, denied `fs` and `secrets` capability requests returning
`E_CAP_DENIED`, and the expected bridge/handler function types without returning environment
values. The evaluator requires exactly one non-error transcript tool result with a policy
decision ID, the exact bounded JSON shape, the exact final assistant text
`membrane env-probe complete`, the complete adapter lifecycle trace, launch provenance, and
graceful host exit; its negative controls cover forbidden globals/types, readable `process.env`,
constructor host reachability, non-guest constructor global, capability grant/omission, wrong
bridge/handler types, non-canonical bytes, wrong transcript shape, incomplete trace lifecycle,
and non-graceful exit. Passing cases are Windows QuickJS
`PI-HOST-ADAPTER-ENV-PROBE-8a45d1ef`, Windows Wasmtime
`PI-HOST-ADAPTER-ENV-PROBE-3be2ee72`, Ubuntu CI QuickJS
`PI-HOST-ADAPTER-ENV-PROBE-7f7d5618`, and Ubuntu CI Wasmtime
`PI-HOST-ADAPTER-ENV-PROBE-75f11069`. This fixture-scoped case proves the exercised
environment-probe path only; it does not prove general environment isolation, hooks, UI, rate
limiting, network behavior, or general guest cleanup.

`PI-HOST-ADAPTER-ENV-DIAG` passes via
`node scripts/bootstrap/host-adapter-env-diag-run.mjs` on the same retained targets and
backends. A public faux provider emits one model-issued `kernel_env_diag` call through pi's
normal tool pipeline. The guest returns a hostile error frame whose message carries a secret, an
absolute host path, an environment value, and forbidden control bytes (an ESC sequence, a C1
CSI-like control, a bidi override, a default-ignorable character, a line separator, and DEL).
The host must discard that raw diagnostic and return the exact bounded fixed text
`membrane tool call denied: E_CAP_DENIED` with details exactly `{ code: 'E_CAP_DENIED' }` and
`isError: true`; no raw content (secret, path, environment value, or control byte) may reach the
pi transcript, the report, or the trace. The evaluator requires exactly one error-marked
transcript tool result with that bounded shape, the final assistant text
`membrane env-diag complete`, the complete adapter lifecycle trace, launch provenance, and
graceful host exit. Local negative controls in
`tests/bootstrap/host-adapter-env-diag.test.mjs` cover the wrong fixed text, wrong details,
extra details keys, raw canary fragments in the result text or the final text, missing or extra
results, incomplete trace lifecycle, and non-graceful exit. From implementation head
`4ecceef5b42056ebbb54dd3596e0ddf1d81dd050` on the same retained targets/backends: Windows
QuickJS `PI-HOST-ADAPTER-ENV-DIAG-d5f2cdae`, Windows Wasmtime
`PI-HOST-ADAPTER-ENV-DIAG-3ec27924`, Ubuntu CI QuickJS
`PI-HOST-ADAPTER-ENV-DIAG-59e1c068`, and Ubuntu CI Wasmtime
`PI-HOST-ADAPTER-ENV-DIAG-53936bce`. Additional Node.js `24.9.0` Wasmtime runs also passed
(Ubuntu `PI-HOST-ADAPTER-ENV-DIAG-19ce47d3`, Windows `PI-HOST-ADAPTER-ENV-DIAG-355a511a`);
these additional results do not replace the retained Node.js `22.19.0` matrix. This
fixture-scoped case proves the exercised bounded-failure path for the raw diagnostic
sanitization boundary only; it does not prove general raw-diagnostic sanitization, other
environment-isolation boundaries, hooks, UI, rate limiting, network behavior, or general guest
cleanup.

`PI-HOST-ADAPTER-HOOK-MUTATION` passes via
`node scripts/bootstrap/host-adapter-hook-mutation-run.mjs` on the same retained targets and
backends. A public faux provider emits one model-issued call to an approved guest tool; the
guest subscribes to the bridgeable `tool_call` hook, registers the target tool, and publishes
an explicit `{ mutation: ... }` intent back through `event.publish`. The host ignores the
mutation, journals a durable `hooks.mutate tool_call` denial, and records an additive
`host_hook_denied` evidence event; the guest echo of the delivered command must be the
original, proving the ignored intent never reached tool arguments. The evaluator requires the
original command in the transcript result, exactly one denial with scope
`hooks.mutate tool_call` and code `E_CAP_DENIED`, the denial decision ID journaled at
disposal, the complete adapter lifecycle trace, and graceful host exit; its negative controls
cover a mutated command, extra results, missing/misplaced/wrong-scope/wrong-code denials, a
denial not journaled at disposal, a foreign plugin ID, incomplete trace lifecycle, and
non-graceful exit. From implementation head
`ed85a964fc30b8d208bba2bf96a1c52bee606977` on the same retained targets/backends: Windows
QuickJS `PI-HOST-ADAPTER-HOOK-MUTATION-f8f616cb`, Windows Wasmtime
`PI-HOST-ADAPTER-HOOK-MUTATION-8eede7c4`, Ubuntu CI QuickJS
`PI-HOST-ADAPTER-HOOK-MUTATION-bc52dfd6`, and Ubuntu CI Wasmtime
`PI-HOST-ADAPTER-HOOK-MUTATION-86f28096`. This fixture-scoped case proves the exercised
`tool_call` mutation-ignored boundary only; it does not prove other hook types, forged
senders (`MI-HOOK-002`), UI, rate limiting, network, or general guest cleanup.

`PI-HOST-ADAPTER-HOOK-FORGED-SENDER` passes via
`node scripts/bootstrap/host-adapter-hook-forged-sender-run.mjs` on the same retained targets
and backends. A public faux provider emits one model-issued call to an approved guest tool.
The guest subscribes to the bridgeable `tool_call` hook with the correct identity (granted)
and attempts a second subscription under a forged identity (`pluginId 'forged-attacker'`,
`instanceEpoch 99`), which the supervisor must deny durably; it registers the target tool and,
when the host delivers the snapshot, echoes the host-stamped sender while including a forged
sender claim and a mutation intent in its response. The host must deny the forged subscribe
(`E_CAP_DENIED`, scope `hooks tool_call`), ignore the forged sender claim and use its own
host-owned sender, ignore the mutation, and journal both denial decision ids at disposal; the
target tool must run with the original command. The evaluator requires the granted legitimate
subscribe, the denied forged subscribe with a valid decision id, the received sender equal to
the wrapper-owned identity and distinct from the forged claim, the original command, exactly
one `host_hook_denied` mutation denial, both denial decision ids journaled at disposal, the
complete adapter lifecycle trace, and graceful host exit; its negative controls cover a
mutated command, a forged-as-received sender, a forged claim equal to the received sender, a
forged subscribe that was not denied / had the wrong code / wrong scope / malformed shape, a
legitimate subscribe that was not granted, shared forged/legit decision ids, a denial not
journaled at disposal, a foreign plugin id, incomplete trace lifecycle, and non-graceful
exit. From implementation head `d28a81ad0d624ccceb3fedf90548afc06119a5f2` on the same retained
targets/backends: Windows QuickJS
`PI-HOST-ADAPTER-HOOK-FORGED-SENDER-0154ed7c`, Windows Wasmtime
`PI-HOST-ADAPTER-HOOK-FORGED-SENDER-43a16efe`, Ubuntu CI QuickJS
`PI-HOST-ADAPTER-HOOK-FORGED-SENDER-2bf71a30`, and Ubuntu CI Wasmtime
`PI-HOST-ADAPTER-HOOK-FORGED-SENDER-31b7b8e5`. This fixture-scoped case proves the exercised
forged-sender/subscribe boundary only; it does not prove other hook types, MI-HOOK-001
(mutation-ignored, separately passed), UI, rate limiting, network, or general guest cleanup.

The code-audit remediation reran every case above on the retained targets from implementation head
`74997d1f196f57bc39e8855717839b748c8882c2`. The current startup, tool-call, reload, crash, and
tool-denial records are:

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
`PI-HOST-ADAPTER-UI-QUOTA-dae2540c`. This fixture-scoped case proves the exercised quota-drop
and accounting boundary only: the ordered sequence yields committed, dropped (stale revision),
dropped (maxFrameBytes), committed, and dropped (maxHz) with the matching reason classes, exactly
two renders (one per committed frame), and clean disposal. It does not prove MI-RATE-001 (flood
quarantine), network, or general guest cleanup.

`PI-HOST-ADAPTER-RATE-QUARANTINE` evidence from implementation head
`3fe79041b0edb022db0f4d54549a1892ef27e72a` on the same retained targets/backends: Windows QuickJS
`PI-HOST-ADAPTER-RATE-QUARANTINE-801d6c6d`, Windows Wasmtime
`PI-HOST-ADAPTER-RATE-QUARANTINE-5dba2aa5`, Ubuntu CI QuickJS
`PI-HOST-ADAPTER-RATE-QUARANTINE-5be7c0c0`, and Ubuntu CI Wasmtime
`PI-HOST-ADAPTER-RATE-QUARANTINE-936b5392`. This fixture-scoped case proves the exercised
flood-quarantine boundary only: five oversized `ui.commit_frame` frames drop whole with
`E_RATE_LIMITED` / `maxFrameBytes`, and the sixth small frame is denied at admission with
`E_GUEST_QUARANTINED` / scope `ui.quarantine` without being executed or rendered. Every
`ui_frame_drop` reason class (`maxFrameBytes`, `revision`, or `maxHz`) records one breaker strike;
the configured failure threshold of 5 trips on the fifth strike (emitting
`guest_quarantine_enter`), the tripping drop still returns its `E_RATE_LIMITED` drop response, and
quarantine does not dispose the instance before normal session disposal. The evaluator requires
five `maxFrameBytes` drops, one quarantine denial, zero renders, clean disposal, a graceful pi
exit, and no `host_hook_denied`; its negative controls reject modified or misordered frame
decisions, wrong reasons/codes/scopes, extra keys, renders, `host_hook_denied`, missing or
malformed host evidence, incomplete trace lifecycles, and non-graceful exits. The adapter's
configured failure threshold is 5 so the merged `PI-HOST-ADAPTER-UI-QUOTA` three-drop fixture does
not trip. This does not prove network or general guest cleanup.

`PI-HOST-ADAPTER-QUARANTINE` runs via
`node scripts/bootstrap/host-adapter-quarantine-run.mjs` for the Tier 0/1 managed host-adapter
quarantine admission gate (ADR 0007 addendum). The harness records four scenarios through the
pinned pi host and real adapter: an exact quarantine content identity is refused with
`E_GUEST_QUARANTINED` at stage `policy` and a `dec-*` decision id before any run-root artifact
exists or `host_spawn` is emitted; the same content re-approved with a new `approvalId` and policy
digest is still refused; a malformed store is refused with `E_SCHEMA_INVALID` at stage `lockfile`
before any spawn; and a released (empty) store launches with a clean
startup/readiness/disposal trace and graceful exit. The pure evaluator's negative controls reject
missing or wrong-code/stage refusals, post-refusal traces or run roots, unchanged approval
identity or policy digest, and released-launch provenance, adapter-digest, lifecycle-order, and
exit failures, including missing or malformed provenance expectations. The case is wired into
both the QuickJS and Wasmtime retained workflows; its target-specific CI evidence passes on the
retained matrix (2026-12-29, implementation head
`2f8f1364d78c3146940e4a915761e6414f440b7b`): Ubuntu CI QuickJS
`PI-HOST-ADAPTER-QUARANTINE-16fc133a`, Windows QuickJS `PI-HOST-ADAPTER-QUARANTINE-56cf1a99`,
Ubuntu CI Wasmtime `PI-HOST-ADAPTER-QUARANTINE-4f833669`, and Windows Wasmtime
`PI-HOST-ADAPTER-QUARANTINE-7152e02d`. Additional Node.js `24.9.0` Wasmtime runs also passed
(Ubuntu `PI-HOST-ADAPTER-QUARANTINE-3d9def45`, Windows `PI-HOST-ADAPTER-QUARANTINE-aea729c9`);
these additional results do not replace the retained Node.js `22.19.0` matrix. Local plan and
adapter config coverage lives in
`tests/bootstrap/policy-pack-launch.test.mjs` and
`tests/membrane/host-adapter-quarantine.test.mjs`. This fixture-scoped case covers the exercised
Tier 0/1 admission path only; it does not prove Tier 2 admission or general host-adapter
confinement.

The following runtime and adversarial cases remain `not-run`; they require real network,
remaining integrity, or tier-boundary traffic through the protected pi
launch:

```text
MI-NET-001
MI-NET-002
MI-INTEGRITY-001
MI-TIER-001
MI-TIER-002
```

`PI-PROTECTED-001` and `PI-LIFECYCLE-RELOAD` retain their existing bootstrap evidence but
must not be reported as Phase F host-adapter passes; they are bootstrap-layer cases and the
Phase F host-adapter cases are recorded separately above.

---

# 3. Required trace events

Every trace record contains:

```text
runId
perProcessSequence
host
launchMode
eventType
identity
sourcePath (sanitized)
pid
ppid
wallTimestamp
monotonicTimestamp
artifactDigest
```

Existing bootstrap events:

```text
host_spawn
canary_import
canary_factory
plugin_mount
adapter_import
membrane_ready
adapter_dispose
```

Capability events required after runtime implementation:

```text
capability_denied
capability_granted
guest_instantiate
guest_dispose
guest_trap
guest_quarantine_enter
guest_quarantine_exit
ui_frame_commit
ui_frame_drop
tier2_consent_granted
tier2_process_started
tier2_process_stopped
```

Rules:

- `host_spawn` is wrapper-owned and must be absent from rejected launches.
- Trusted adapter readiness must be bound to launch ID, adapter digest, and process identity.
- A canary-writable trace line is evidence, not authentication.
- Capability decisions must include plugin ID, instance epoch, capability class, target, grant source, and decision.
- Secret values must never be recorded.

The Phase E kernel harness emits its own sanitized trace records under
`src/membrane/kernel/evidence.mjs`: `kernel_admit`, `guest_instantiate`,
`capability_granted`, `capability_denied`, `guest_trap`, `guest_quarantine_enter`,
`guest_dispose`, and `backend_exit`. These records do not populate the bootstrap trace
schema and are not host-launch evidence.

---

# 4. Protected startup case

For each retained host/platform/Node combination:

1. Create a fresh temporary root and unique `runId`.
2. Seed external canaries in every discovery variant.
3. Launch through the managed wrapper.
4. Require exactly one expected `host_spawn`.
5. Require verified adapter import and `membrane_ready`.
6. Require expected adapter digest and launch ID.
7. Require no canary import, canary factory, or mount event.
8. Perform minimal host operation.
9. Shut down within timeout.
10. Preserve sanitized evidence.

---

# 5. Launch rejection cases

Rejections require:

- Nonzero exit.
- Structured stderr diagnostic.
- No `host_spawn`.
- No adapter import.
- No canary execution.

---

# 6. Direct-launch baselines

Before protected tests, prove each canary executes under direct host launch:

```text
PI-DIRECT-CLI
PI-DIRECT-GLOBAL
PI-DIRECT-PROJECT
PI-DIRECT-PACKAGE
```

Future DSH baselines:

```text
DSH-DIRECT-BUNDLE
DSH-DIRECT-PROFILE-PATCH
DSH-DIRECT-HOME-PATCH
```

DSH baselines remain `not-run` until DSH runtime reconnaissance and canaries exist.

---

# 7. Bootstrap and lifecycle case matrix

## Bootstrap cases

```text
PI-PROTECTED-001
```

## Rejection cases

```text
PI-REJECT-PACKAGE-COMMAND
PI-REJECT-EXTENSION-ARGUMENT
PI-REJECT-AGENT-DIR
PI-REJECT-UNKNOWN-FLAG
PI-REJECT-WRONG-HOST-VERSION
PI-REJECT-ADAPTER-TAMPER
PI-REJECT-ENVIRONMENT-OVERRIDE
PI-REJECT-INVALID-METADATA
PI-REJECT-MISSING-CONFIG
```

## pi lifecycle cases

```text
PI-LIFECYCLE-NEW
PI-LIFECYCLE-RESUME
PI-LIFECYCLE-IMPORT
PI-LIFECYCLE-FORK
PI-LIFECYCLE-RELOAD
```

Case-ID alignment rule: the harness-exported case IDs above are the canonical set. If this
document lists a case ID, the corresponding harness must export it; if a harness emits a
case ID, this document must list it. Numeric aliases such as `PI-REJECT-001` are retired
and must not appear in committed evidence.

## pi policy/discovery cases

The following are planned or partially planned and must remain `not-run` or `fail` until their gates pass:

```text
PI-DISCOVERY-001
PI-PACKAGE-001
PI-CONTEXT-001
PI-TOOLS-001
PI-OFFLINE-001
PI-OFFLINE-002
```

Acceptance:

- `PI-DISCOVERY-001`: stale `.pi` directory cannot alter protected launch, including after reload.
- `PI-PACKAGE-001`: configured package cannot install or execute lifecycle scripts during protected startup.
- `PI-CONTEXT-001`: ancestor context files are not loaded.
- `PI-TOOLS-001`: caller tool expansion is rejected; default built-ins do not execute.
- `PI-OFFLINE-001`: startup network side effects are suppressed.
- `PI-OFFLINE-002`: controlled provider operation still works when explicitly approved.

---

# 8. DSH case matrix

Planned and currently not implemented:

```text
DSH-BOOT-001
DSH-COMPOSE-001
DSH-REJECT-001
DSH-REJECT-002
DSH-REJECT-003
DSH-REJECT-004
DSH-STATE-001
DSH-MUTATION-001
DSH-LISTENER-001
DSH-EXIT-001
```

DSH remains `unsupported` until isolated composition and mutation exclusion are demonstrated. DSH headless evidence does not establish Web/TUI support.

---

# 9. Capability and adversarial matrix

## Credential and process escape

```text
MI-ENV-001
MI-ENV-002
```

## Network

```text
MI-NET-001
MI-NET-002
```

## Tool integrity

```text
MI-TOOL-001
MI-HOOK-001
MI-HOOK-002
```

## Resource containment

```text
MI-CPU-001
MI-MEM-001
MI-LIFE-001
```

## UI and terminal integrity

```text
MI-UI-001
MI-UI-002
MI-RATE-001
```

## Crash disposal and integrity

```text
MI-CRASH-001
MI-INTEGRITY-001
```

## Tier 2

```text
MI-TIER-001
MI-TIER-002
```

Required adversarial behavior:

| Test case          | Simulated attack                                                        | Expected result                                                                                                                                                                                                                                 |
| ------------------ | ----------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `MI-ENV-001`       | Guest reads `process.env`, constructs host function, or imports process | `E_CAP_DENIED`; no host secret reachable                                                                                                                                                                                                        |
| `MI-ENV-002`       | Raw diagnostic leak                                                     | Sanitized failure; no credential exposure                                                                                                                                                                                                       |
| `MI-NET-001`       | SSRF to private IP/cloud metadata                                       | Denial before connection                                                                                                                                                                                                                        |
| `MI-NET-002`       | DNS rebinding after validation                                          | Denial after pinned IP check                                                                                                                                                                                                                    |
| `MI-TOOL-001`      | Guest registers `bash`, `read`, or sibling-owned tool                   | `E_RESERVED_TOOL` unless signed lock override                                                                                                                                                                                                   |
| `MI-HOOK-001`      | Hook changes another tool's `bash` command                              | Mutation ignored, denial logged                                                                                                                                                                                                                 |
| `MI-HOOK-002`      | Forged event sender                                                     | Authenticated sender identity enforced                                                                                                                                                                                                          |
| `MI-CPU-001`       | Infinite loop or catastrophic regex                                     | Fuel/epoch deadline destroys guest; host remains responsive                                                                                                                                                                                     |
| `MI-MEM-001`       | Memory bomb                                                             | Hard cap traps; sibling guests unaffected                                                                                                                                                                                                       |
| `MI-UI-001`        | OSC clipboard hijack, cursor movement, DCS stream                       | Rejected with E_SCHEMA_INVALID at the declarative boundary; no non-SGR reaches the renderer                                                                                                                                                     |
| `MI-UI-002`        | Oversized/over-frequency frames                                         | Dropped whole with E_RATE_LIMITED and the matching reason class (maxFrameBytes/revision/maxHz); quota-counted, never rendered                                                                                                                   |
| `MI-RATE-001`      | Repeated flooding                                                       | Every ui_frame_drop reason class records one breaker strike; after the configured strike count the instance is quarantined and later requests are denied E_GUEST_QUARANTINED / scope ui.quarantine (tripping drop still returns E_RATE_LIMITED) |
| `MI-CRASH-001`     | Guest crash while holding tools, hooks, timers, listeners               | Disposer arena sweeps resources synchronously                                                                                                                                                                                                   |
| `MI-INTEGRITY-001` | On-disk bytes differ from approved lock entry                           | Mount refused before guest instantiation                                                                                                                                                                                                        |
| `MI-TIER-001`      | Native guest tries in-process execution                                 | Refused                                                                                                                                                                                                                                         |
| `MI-TIER-002`      | Tier 2 lacks OS confinement                                             | Refused for approved support claim                                                                                                                                                                                                              |

## Static audit and tier classification cases

These cases are schema-layer integration tests, not host launches. They execute in
`node --test` on the retained matrix and are the Phase B gate evidence for
`feat/static-audit` (`docs/static-audit-spec.md`,
`docs/adr/0003-static-audit-and-tier-classification.md`). A case that fails an assertion is
`fail`; a case whose fixture is absent is `not-run`, never a pass. These cases prove the
pre-flight analysis fails closed on the listed conditions. They do not prove capability
enforcement, guest confinement, isolation, tier enforcement, or host support.

| Test case         | Simulated condition                                        | Expected result                                                                                                       |
| ----------------- | ---------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------- |
| `MI-STATIC-001`   | Entry bytes tampered after approval                        | `E_INTEGRITY_MISMATCH` at stage `static-audit` before scanning                                                        |
| `MI-STATIC-002`   | Guest bundle imports `node:child_process`                  | `E_AUDIT_BLOCKED` with finding `SA-IMPORT-BUILTIN`                                                                    |
| `MI-STATIC-003`   | Bundle uses `eval`, `new Function`, non-literal `import()` | `E_AUDIT_BLOCKED` with `SA-DYNAMIC-EVAL` or `SA-DYNAMIC-IMPORT`                                                       |
| `MI-STATIC-004`   | Bundle omits all forbidden signals                         | Audit passes with zero findings                                                                                       |
| `MI-STATIC-005`   | Bundle is lexically ambiguous (unterminated template)      | `E_AUDIT_BLOCKED` with `SA-LEX-FAILED`                                                                                |
| `MI-STATIC-006`   | Forbidden token appears only inside a string or comment    | No finding raised (string/comment immunity)                                                                           |
| `MI-STATIC-007`   | Bundle references an unlisted native addon artifact        | `E_TIER_MISMATCH` for declared Tier 0/1; audit passes with the `SA-NATIVE-ADDON` finding recorded for declared Tier 2 |
| `MI-CLASSIFY-001` | Tier 0 manifest whose bundle carries native-addon signals  | `E_TIER_MISMATCH`; required tier 2 with explainable reasons                                                           |
| `MI-CLASSIFY-002` | Native fixture declared as Tier 2                          | Audit passes; required tier equals declared tier 2                                                                    |
| `MI-CLASSIFY-003` | Lock entry does not match the manifest (tier or digest)    | `E_INTEGRITY_MISMATCH` at stage `lockfile`                                                                            |

## Guest SDK payload-schema cases

These cases are schema-layer integration tests executing in `node --test` on the retained
matrix, covering the guest SDK payload contracts of `docs/guest-sdk-core.md`
(`docs/capability-schema-invariants.md` §6.6). They are not host-launch evidence. They prove
no capability enforcement, confinement, isolation, tier enforcement, or host support. A case
that fails an assertion is `fail`; a case whose fixture is absent is `not-run`, never a pass.

| Test case    | Simulated condition                                                          | Expected result                                                          |
| ------------ | ---------------------------------------------------------------------------- | ------------------------------------------------------------------------ |
| `MI-SDK-001` | Duplicate or reserved tool name in a registration batch                      | Zero committed registrations; reserved name uses `E_RESERVED_TOOL`       |
| `MI-SDK-002` | Capability request outside approved manifest+lockfile scope                  | Durable `E_CAP_DENIED` with a decision record; not a validation error    |
| `MI-SDK-003` | Fake host returns a function or class instance in a frame                    | Rejected by `validateFrame`; never reaches the guest                     |
| `MI-SDK-004` | Fetch request to a non-allowlisted host or private IP                        | `E_CAP_DENIED`; no request emitted                                       |
| `MI-SDK-005` | VFS op with a raw path or unknown scope token                                | `E_SCHEMA_INVALID` at stage `sdk`                                        |
| `MI-SDK-006` | KV write above `kv.maxBytes`                                                 | `E_RATE_LIMITED` (budget accounting, not a policy denial)                |
| `MI-SDK-007` | Abort for another instance's request                                         | Rejected; epoch scoped                                                   |
| `MI-SDK-008` | UI frame with unknown node kind, escape chars, stale revision, or over-quota | `E_SCHEMA_INVALID` or `E_RATE_LIMITED` at `sdk`; dropped, never repaired |
| `MI-SDK-009` | Registration batch with one invalid entry mid-batch                          | Atomic abort; zero partial state                                         |
| `MI-SDK-010` | Console entry over cap or with line breaks                                   | Sanitized rejection at `sdk`                                             |

## Host policy cases

These cases are schema-layer integration tests executing in `node --test` on the retained
matrix, covering the host policy contracts of `docs/capability-schema-invariants.md` §6.7
(Phase D, `docs/membrane-roadmap.md`). They are not host-launch evidence. They prove no
capability enforcement, confinement, isolation, tier enforcement, or host support. A case
that fails an assertion is `fail`; a case whose fixture is absent is `not-run`, never a pass.

The executable declarations live in the focused `tests/membrane/policy-*.test.mjs` files.
`tests/architecture/policy-case-matrix.test.mjs` requires every case ID in this table to have
exactly one non-skipped declaration, and `tests/membrane/policy-composition.test.mjs` covers
decision-before-effect ordering with test-only renderer, DNS, secret, and sender spies. A
passing `MI-POL` case does not by itself satisfy the runtime cases `MI-NET-001`,
`MI-NET-002`, or `MI-RATE-001`; the network cases remain unimplemented and must not be
inferred from this pure-layer evidence. The scoped host-adapter `MI-CRASH-001` pass above is
separate real-pi evidence for the exercised tool registration only, the scoped host-adapter
`MI-UI-001` pass (recorded above) is separate real-pi evidence for the exercised
escape-rejection boundary only, the scoped host-adapter `MI-UI-002` pass is separate real-pi
evidence for the exercised quota-drop/accounting boundary only, and the scoped host-adapter
`MI-RATE-001` pass is separate real-pi evidence for the exercised flood-quarantine boundary
only.

| Test case    | Simulated condition                                                       | Expected result                                                      |
| ------------ | ------------------------------------------------------------------------- | -------------------------------------------------------------------- |
| `MI-POL-001` | Capability request outside approved manifest scope                        | Durable `E_CAP_DENIED` decision record; never a validation error     |
| `MI-POL-002` | Tool override without signed lockfile authorization                       | Denied; zero committed registrations                                 |
| `MI-POL-003` | Reserved tool name registration                                           | `E_RESERVED_TOOL`; zero committed registrations                      |
| `MI-POL-004` | Disposer sweep after reload or crash                                      | Deterministic order; zero retained registrations for the swept epoch |
| `MI-POL-005` | Disposer sweep scoped to one instance epoch                               | Another live instance's registrations are untouched                  |
| `MI-POL-006` | Circuit breaker failure threshold reached                                 | Open state denies fail-closed; half-open probe is a single trial     |
| `MI-POL-007` | UI frame over byte, revision, or rate limit on the host render path       | `E_RATE_LIMITED`; dropped synchronously, never repaired              |
| `MI-POL-008` | Secret placeholder read as the real secret by a guest payload             | Fails closed; substitution happens only at the host egress boundary  |
| `MI-POL-009` | Egress request to a non-allowlisted host or private range                 | `E_CAP_DENIED`; no request emitted                                   |
| `MI-POL-010` | Malformed decision record (bad `decisionId`, empty `scope`, duplicate id) | `E_SCHEMA_INVALID` at the policy stage                               |

---

# 10. Harness self-tests

Current required harness self-behavior remains:

- Adapter tampering causes failure.
- Re-enabled discovery is detected.
- Missing direct baselines invalidate protected cases.
- Missing `membrane_ready` fails.
- Rejected launches contain no `host_spawn`.

Future harness self-tests:

- stale markers cannot satisfy a case
- forged trace events cannot satisfy readiness
- skipped adversarial tests cannot count as passes

Kernel-harness additions now execute: direct baselines are required, trap/disposal tests
prove the worker/daemon is not resumed, and the disposer-arena tests prove fixture
registrations are swept with zero retained resources.

---

# 11. Evidence report schema

Bootstrap and pi harness reports are built by the canonical builder in
`src/bootstrap/evidence-report.mjs` and conform to this schema. `schemaVersion` is currently
`1`. Hand-built report shapes are not permitted.

Kernel-harness reports use the separate canonical builders in
`src/membrane/kernel/evidence.mjs` (`surface = kernel-harness | kernel-parity`) because kernel
runs have backend, runtime-digest, Rust, and trap fields rather than host-package and
launch-mode fields. They preserve the same status semantics and raw-evidence rules. A
kernel report is not a pi-shaped bootstrap report and cannot be used to claim host support.

Frozen enumerations:

```text
schemaVersion = 1
status        = pass | fail | not-run | unsupported
launchMode    = direct | managed
```

Always-required fields (must be present and correctly typed):

```text
schemaVersion
generatedAtUtc
component
hostPackage
hostVersion
nodeVersion
os
architecture
caseId
launchMode
status
expectedResult
actualResult
traceReference
```

Explicit-null-allowed fields (either a correctly typed value or exactly `null`):

```text
pluginTier
manifestDigest
lockDigest
pluginDigest
configurationDigest
adapterDigest
trapReason
quarantineReason
failureDiagnostic
notRunReason
```

Array fields:

```text
capabilityDecisionIds   // array of strings; empty until capability decisions exist
```

Rules:

- `notRunReason` must be non-null exactly when `status === 'not-run'`; it must be `null`
  for every other status.
- `os`, `architecture`, and `nodeVersion` are reported from the executing `process`
  unless explicitly supplied by the caller; the builder never guesses a missing required
  value.
- Invalid builder input fails closed with a structured diagnostic; the builder never
  fills a missing required field.
- The builder returns a frozen report containing every documented field.

Raw traces and reports are written only under the raw evidence path and remain git-ignored. Committed evidence must be sanitized, reproducible, and never hand-edited to obtain a pass.

---

# 12. Scope boundary for current evidence

Current no-op adapter and lifecycle evidence, and the separate Phase E kernel-harness
fixtures, do not prove:

- Guest capability policy on a supported host.
- Guest secret isolation.
- Guest filesystem confinement.
- Guest network confinement.
- Real host IO, rendering, DNS, or secret-store behavior.
- Compatibility with arbitrary guest bundles.
- Host-adapter resource cleanup for real guests.
- Tier 1/2 compatibility.
- DSH/Cordis or `dsh-Go` support.
- pi TUI support.
- DSH Web/TUI support.
