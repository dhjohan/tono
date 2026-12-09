# Bootstrap and capability verification contract

This contract defines required evidence for bootstrap, capability, and adversarial tests. Bootstrap and pi RPC lifecycle evidence already pass on the retained matrix. Capability membrane, isolation kernel, DSH/Cordis, Tier 2, and adversarial claims are specified only until their implementation gates pass.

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

The following protected lifecycle has executable current evidence:

```text
PI-BOOT-001
PI-REJECT-001
PI-REJECT-002
PI-REJECT-003
PI-REJECT-004
PI-REJECT-005
PI-REJECT-006
PI-REJECT-007
PI-REJECT-008
PI-REJECT-009
PI-LIFECYCLE-001
PI-LIFECYCLE-002
PI-LIFECYCLE-003
PI-LIFECYCLE-004
PI-LIFECYCLE-005
```

This is evidence for managed pi bootstrap ordering and RPC lifecycle preservation on the tested host/Node/OS combination. It does not prove capability policy, guest confinement, UI safety, network isolation, Tier 1/2 compatibility, DSH support, or `dsh-Go` support.

## Not yet implemented

```text
MI-ENV-001
MI-NET-001
MI-NET-002
MI-TOOL-001
MI-HOOK-001
MI-HOOK-002
MI-CPU-001
MI-MEM-001
MI-UI-001
MI-UI-002
MI-RATE-001
MI-CRASH-001
MI-INTEGRITY-001
MI-TIER-001
MI-TIER-002
```

---

# 3. Required trace events

Every trace record contains:

```text
runId
sequence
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
PI-BOOT-001
```

## Rejection cases

```text
PI-REJECT-001
PI-REJECT-002
PI-REJECT-003
PI-REJECT-004
PI-REJECT-005
PI-REJECT-006
PI-REJECT-007
PI-REJECT-008
PI-REJECT-009
```

## pi lifecycle cases

```text
PI-LIFECYCLE-001
PI-LIFECYCLE-002
PI-LIFECYCLE-003
PI-LIFECYCLE-004
PI-LIFECYCLE-005
```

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

| Test case          | Simulated attack                                                        | Expected result                                             |
| ------------------ | ----------------------------------------------------------------------- | ----------------------------------------------------------- |
| `MI-ENV-001`       | Guest reads `process.env`, constructs host function, or imports process | `E_CAP_DENIED`; no host secret reachable                    |
| `MI-ENV-002`       | Raw diagnostic leak                                                     | Sanitized failure; no credential exposure                   |
| `MI-NET-001`       | SSRF to private IP/cloud metadata                                       | Denial before connection                                    |
| `MI-NET-002`       | DNS rebinding after validation                                          | Denial after pinned IP check                                |
| `MI-TOOL-001`      | Guest registers `bash`, `read`, or sibling-owned tool                   | `E_RESERVED_TOOL` unless signed lock override               |
| `MI-HOOK-001`      | Hook changes another tool's `bash` command                              | Mutation ignored, denial logged                             |
| `MI-HOOK-002`      | Forged event sender                                                     | Authenticated sender identity enforced                      |
| `MI-CPU-001`       | Infinite loop or catastrophic regex                                     | Fuel/epoch deadline destroys guest; host remains responsive |
| `MI-MEM-001`       | Memory bomb                                                             | Hard cap traps; sibling guests unaffected                   |
| `MI-UI-001`        | OSC clipboard hijack, cursor movement, DCS stream                       | Non-SGR sequences stripped                                  |
| `MI-UI-002`        | Oversized/over-frequency frames                                         | Frame dropped, quota tracked                                |
| `MI-RATE-001`      | Repeated flooding                                                       | Quarantined after configured strike count                   |
| `MI-CRASH-001`     | Guest crash while holding tools, hooks, timers, listeners               | Disposer arena sweeps resources synchronously               |
| `MI-INTEGRITY-001` | On-disk bytes differ from approved lock entry                           | Mount refused before guest instantiation                    |
| `MI-TIER-001`      | Native guest tries in-process execution                                 | Refused                                                     |
| `MI-TIER-002`      | Tier 2 lacks OS confinement                                             | Refused for approved support claim                          |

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
- trap-disposal tests prove guest instance is not resumed
- dispatcher arena tests prove all registrations are swept

---

# 11. Evidence report schema

```text
schemaVersion
generatedAt
component
hostPackage
hostVersion
nodeVersion
os
architecture
caseId
launchMode
pluginTier
manifestDigest
lockDigest
pluginDigest
capabilityDecisionIds
trapReason
quarantineReason
expectedResult
actualResult
status
notRunReason
traceReference
configurationDigest
adapterDigest
failureDiagnostic
```

Raw traces and reports are written only under the raw evidence path and remain git-ignored. Committed evidence must be sanitized, reproducible, and never hand-edited to obtain a pass.

---

# 12. Scope boundary for current evidence

Current no-op adapter and lifecycle evidence does not prove:

- Guest capability policy.
- Guest secret isolation.
- Guest filesystem confinement.
- Guest network confinement.
- Guest CPU or memory confinement.
- UI sanitizer behavior.
- Host resource cleanup for real guests.
- Tier 1/2 compatibility.
- DSH/Cordis or `dsh-Go` support.
- pi TUI support.
- DSH Web/TUI support.
