# Tier 2 OS sandbox specification

- Status: Frozen Phase G contract; evidence requalification in progress
- Date: 2026-12-15
- Roadmap: `docs/membrane-roadmap.md` Phase G
- Decision: `docs/adr/0005-tier2-os-sandbox-and-consent.md`
- Companion documents: `docs/capability-lock-format.md`,
  `docs/capability-manifest-spec.md`, `docs/capability-rpc-wire-spec.md`,
  `docs/host-policy-spec.md`, `docs/kernel-runtime-spec.md`,
  `docs/bootstrap-verification-contract.md`, `docs/threat-model.md`

This specification freezes the Tier 2 consent model, the OS-sandbox contract, and
the evidence rules for Phase G implementation slices. It implements nothing by
itself: no Tier 2 process may start, and no platform may be described as
`supported` for Tier 2, until the per-platform evidence in §6 passes on that
platform. Until then every Tier 2 runtime case remains `not-run` or
`unsupported`, which are never passes.

Implementation status (2026-12-17): the closure-bound consent gate
(`src/membrane/host/tier2-policy-pack.mjs`), the minimal `membrane approve` /
`membrane inspect` CLI (`src/membrane/cli/`, `scripts/cli/`), both sandbox
launchers with target-specific evidence harnesses
(`src/membrane/tier2/linux-bwrap.mjs` + `scripts/tier2/linux-evidence.mjs`;
`runtime/tier2-appcontainer/` + `scripts/tier2/windows-evidence.mjs`), and the
host mediation consumption for egress, secrets, and UI frames
(`src/membrane/host/tier2-mediation.mjs`, `tier2-ui-mediation.mjs`) are merged.
The earlier remediation improved artifact binding and raw case coverage, but
review found additional false-pass paths and lifecycle defects; the targeted
fixes and target-specific reruns have since landed, and the baseline remains a
qualification state, not accepted completion: Linux reports 15 case entries on
Ubuntu 24.04 x64 under `sudo` with supervisorUid: 0; Windows reports 13 entries
on Windows Server 2025 x64, not Windows 11 x64. The reviewed resource,
descriptor, profile, lifecycle, and journaling controls have been remediated
with target-specific reruns, but these remain harness fixtures only: no Tier 2
guest compatibility, supported-host, or production confinement claim exists;
the status of unprivileged Linux launch remains `not-run`; real public egress
and real renderer surfaces remain `not-run`; `membrane trace` and `membrane
quarantine` were future slices at that status. Phase G remains open for
target-specific quarantine enforcement evidence and broader adversarial
evidence. CLI contract freeze (2026-12-26): `docs/trace-quarantine-cli-spec.md`
and ADR 0007 freeze the minimal `membrane trace` and `membrane quarantine`
contracts and the pre-spawn quarantine refusal rule. Implementation status
(2026-12-26): `membrane trace` is implemented as a read-only strict
validator/summarizer with CLI/schema-layer tests only, and `membrane quarantine`
is implemented as a CLI/store/launch-gate slice with unit/process and spawn-recorder
coverage; no runtime enforcement on a specific host/platform is claimed.
Mandatory quarantine enforcement (2026-12-27): the `membrane quarantine`
admission gate is now mandatory on both integrated Tier 2 launchers —
`quarantinePath` is a required absolute wrapper-owned path, the gate runs after
pack admission and before authorization consumption or any spawn, and the
gate/store closure is bound into both sandbox profiles. Both harnesses record
the new `TIER2-QUARANTINE-DENIED`, `TIER2-QUARANTINE-MALFORMED`, and
`TIER2-QUARANTINE-RELEASED` cases: Linux now reports 18 case entries on Ubuntu
24.04 x64 and Windows 16 entries on Windows Server 2025 x64. Pre-spawn
quarantine refusal is proven on those two harnesses only; Windows 11 x64,
unprivileged Linux launch, and all other hosts/platforms/launchers remain
`not-run`. Evidence details: `docs/trace-quarantine-cli-spec.md` §4.3.

## 1. Purpose and boundary

Tier 2 guests are native-bound plugins: their entry code requires native
execution that the Tier 0/Tier 1 kernel cannot safely host in-process. The
binding rules are unchanged from `docs/threat-model.md`:

- `TM-TIER-001`: a Tier 2 plugin never executes in-process as Tier 0 or Tier 1.
  The tier gate refuses native-bound in-process execution before any host object
  exists.
- `TM-TIER-002`: a Tier 2 subprocess without OS-level confinement is not
  sandboxing. Confinement is proven per retained platform by real OS sandbox
  tests, never by analogy to the kernel harness.

A Tier 2 guest receives no host capability, Node builtin, secret, socket,
handle, timer, or function except through the bounded host-mediated RPC
boundary. The OS sandbox is defense in depth around the subprocess; it does not
replace host policy mediation, and host mediation never runs inside the
sandbox.

Tier 2 uses the identical manifest schema as Tier 0/Tier 1
(`docs/capability-manifest-spec.md` §7). The tier changes the confinement
contract and the approval flow; it adds no manifest fields. In particular there
is no consent field and no sandbox field in a manifest, and a guest can never
widen its own approval by editing its manifest.

## 2. Consent model

### 2.1 Principal and artifact

The consent principal is the **wrapper**, acting through the explicit
`membrane approve` command (§7). The persisted approval artifact is the
existing `membrane.lock` entry for the plugin (`docs/capability-lock-format.md`
§3–§4): there is one approval system for all tiers, not a second Tier 2 consent
database. A hand-edited configuration file is not an approval action, and a
host UI is not the consent authority; a future UI may invoke the wrapper's
approval flow but cannot bypass it.

Installing a host, installing a plugin, validating a manifest, or holding a
live session creates no approval. The frozen RPC name `tier2.consent`
(`docs/capability-rpc-wire-spec.md` §4) reserves vocabulary only: a guest
request through it never initiates, grants, or widens approval.

### 2.2 Approved identity

Approval is durable and granted once per **exact approved plugin identity**:

```text
pluginId + version + tier
entrySha256 + manifestSha256 + capabilitiesSha256
hostContracts
artifactClosureSha256 (entry + every staged companion, including native .node payloads)
Tier 2 sandbox profile (profileId + profileVersion + programDigest + profileDigest)
```

The first three rows are the existing lock-entry identity. The artifact closure
and sandbox profile are wrapper-owned inputs to the Tier 2 policy digest (§3.1),
not new manifest or lock-entry fields. `membrane approve` prints the resulting
digest for the operator to retain as trusted configuration. A closure, program,
or profile change invalidates every previously computed Tier 2 digest.

Every launch revalidates the identity and requires a branded one-use launch
authorization issued only by an admitted policy pack. The authorization carries
the approved artifact bytes and limits; the launcher consumes it once, stages
those exact bytes in a fresh wrapper-owned root, and accepts no caller-supplied
paths, argv, limits, or lookalike pack records. Reloads and new instance epochs
do not require a new user prompt, but they do require fresh admission and
one-use authorization. Any change to the manifest, capabilities, tier, entry
bytes, artifact closure, host contracts, sandbox program, or sandbox profile
requires a new explicit approval, replacing the lock entry (and therefore the
`approvalId`). Removing the lock entry revokes approval; the next mount fails
before any process spawn.

There are no per-session prompts and no per-capability prompts: the capability
set is already bound as one approved set by `capabilitiesSha256`, and a
per-session prompt would add friction without adding assurance.

### 2.3 Failure contract

Consent or identity failure — missing entry, mismatched digest, revoked entry,
profile change, audit block, tier mismatch, or sandbox backend unavailable —
fails closed **before `host_spawn`**: no Tier 2 subprocess is created, no
partial mount exists, and the failure is a structured schema/integrity failure
(`E_SCHEMA_INVALID` / `E_INTEGRITY_MISMATCH` at the existing stages), never a
capability denial and never a guest-visible retry. Evidence for rejected
launches must prove the absence of `host_spawn`, matching the bootstrap
contract's rejection rule.

## 3. Admission order

Before any Tier 2 process start, in this order:

1. Ingest manifest and lockfile with the strict duplicate-key-rejecting parser.
2. Validate both schemas.
3. Match the manifest exactly to its single lock entry.
4. Verify `entrySha256` against the acquired guest bytes and hash every staged
   companion artifact; require a native `.node` closure for native-classified
   entries and compute `artifactClosureSha256` over the exact descriptor set.
5. Run the static audit over those same entry bytes.
6. Classify the required tier; require `declaredTier === 2` and
   `requiredTier === 2` for the Tier 2 pack. Tier 0/Tier 1 packs keep refusing
   Tier 2 (`src/membrane/host/policy-pack.mjs`); the Tier 2 pack refuses
   everything else.
7. Verify the retained platform and the pinned sandbox backend version (§4).
8. Compute the Tier 2 policy digest and require exact equality with the
   wrapper-owned expected digest.
9. Issue and consume a branded one-use authorization from the admitted pack;
   stage the exact approved bytes in a fresh wrapper-owned launch root and use
   only the approved limits.
10. Only then may `tier2.process.start` create the sandboxed subprocess.

On both integrated launchers the quarantine admission
(`docs/trace-quarantine-cli-spec.md` §3.4) is consulted after step 8 and before
step 9: the wrapper-owned store path is required and absolute, an exact
content-identity match refuses `E_GUEST_QUARANTINED` at stage `policy`, and a
malformed store or missing store parent directory refuses `E_SCHEMA_INVALID` at
stage `lockfile`, all before any spawn.

### 3.1 Tier 2 policy digest

The Tier 2 policy digest extends the existing `computePolicyDigest()` binding
(`src/membrane/host/policy-pack.mjs`) under a new digest schema so Tier 2 and
Tier 0/1 digests can never collide:

```text
schema = membrane.tier2-policy-pack.v2
binds: pluginId, version, tier (=2), entrySha256, manifestSha256,
       capabilitiesSha256, approvalId, artifactClosureSha256,
       sandboxProfileId, sandboxProfileVersion, sandboxProfileDigest
```

`hostContracts` are already bound indirectly through `manifestSha256` and the
lock matching rules; the closure and profile fields are bound directly. Each
profile's `programDigest` covers the launcher source/build inputs, including the
Linux seccomp source and the Windows Rust source and lockfile, so a confinement-
changing source edit invalidates the recorded profile rather than relying only
on a manual version bump. The expected
digest is wrapper-owned trusted configuration, exactly as the Tier 0/1
`expectedPolicyDigest` is today; `membrane approve` prints the digest for the
operator to record, and a later profile change makes the recorded digest stale
so the next mount fails until re-approval.

## 4. Sandbox contract

The contract covers both retained platforms. Implementation order is Linux
first, Windows second; that order is not a support claim. No generic
cross-platform sandbox abstraction is built before a backend is proven: the
normalized scenario list in §6 is shared, the launchers are per-platform.

Common requirements for every backend:

- The guest runs as a direct child the wrapper can terminate; termination is
  awaited and backend exit is observed before disposal evidence is recorded.
- Environment is scrubbed to a wrapper-owned allowlist. No host environment
  entry, credential, or path leaks into the guest.
- No inherited file descriptors except bounded stdin/stdout/stderr pipes.
  Output is capped; oversized or malformed output traps the instance.
- No controlling terminal; the guest is detached from the host session.
- A wall-clock deadline derived from `limits.callTimeoutMs` and memory/CPU
  budgets derived from `limits.memoryBytes` and `limits.initTimeoutMs` are
  enforced outside guest control; expiry kills the process tree and is terminal
  (never resumed).
- The guest working directory and writable paths are inside a wrapper-owned
  sandbox root. Host homes, host configuration, and other plugins' files are
  unreachable.
- Sandbox backend identity and version are recorded in every evidence report;
  a missing or version-mismatched backend fails admission closed.

### 4.1 Linux profile (`linux-bwrap-seccomp-v2`)

- Platform: Ubuntu 24.04 x64 (retained target). Mechanism: bubblewrap
  (`bwrap`) plus a wrapper-built seccomp filter, per ADR 0005. Target
  provenance is enforced, not recorded: evidence is only accepted when
  `/etc/os-release` reports `ID=ubuntu` and `VERSION_ID="24.04"`; any other
  platform is reported `unsupported`.
- Pinned backend: bubblewrap upstream `0.9.0` as shipped by Ubuntu 24.04
  (`0.9.0-1ubuntu0.3`); `bwrap --version` must equal `bubblewrap 0.9.0` and the
  installed package revision must equal `0.9.0-1ubuntu0.3` or
  admission fails. The full version string is recorded in evidence.
- Namespace isolation: new user, mount, PID, IPC, UTS, and network
  namespaces; `--die-with-parent` and a new session so the guest cannot
  outlive or signal the wrapper session. (Measured constraint, retained
  Ubuntu 24.04 CI kernel with
  `kernel.apparmor_restrict_unprivileged_userns=1`, 2026-12-16: unprivileged
  bubblewrap user-namespace creation is denied (`setting up uid map:
Permission denied`) except in combination with network-namespace unshare,
  and loopback setup inside the new network namespace is then denied
  (`RTM_NEWADDR`). Either failure aborts the launch before the guest runs —
  fail-closed. The CI evidence job therefore executes the identical launcher
  under `sudo` and records the supervisor uid in every report; unprivileged
  Tier 2 launch on Ubuntu 24.04 remains `not-run` until evidenced on a
  kernel that permits it. All Linux evidence is explicitly root-supervisor
  evidence; equivalence with an unprivileged supervisor is not claimed.)
- Filesystem: read-only bind of the system directories the runtime needs,
  read-only bind of the approved guest directory at a fixed in-sandbox path,
  tmpfs `/tmp`, minimal `/proc` and `/dev`. No host home bind.
- Network: denied twice. The network namespace has no connectivity beyond
  loopback, and socket creation is denied outright by the seccomp filter
  (the whole socket family, including unix and abstract-namespace sockets,
  is absent from the allowlist), so the guest has no network path in the
  first slice. Host mediation (§8) is the only future network path; a guest
  socket is never a capability.
- Seccomp: default-deny filter (`SECCOMP_RET_ERRNO` `EPERM`) built by the
  wrapper for x86-64, allowing only the syscalls the pinned runtime entry
  needs. An architecture mismatch fails closed.
- Limits: cgroup v2 `memory.max` provides the hard tree-wide memory budget,
  including tmpfs; `cpu.max` applies the approved CPU fraction for the wall
  window to bound aggregate tree CPU time. Per-process `RLIMIT` values are defense in depth only.
  `/etc`, `/dev`, and `/tmp` have explicit size bounds and file writes have a
  16 MiB ceiling. `RLIMIT_AS` is not used because V8's virtual reservations are
  not the physical memory being capped. Disposal has an external abort path, a secondary close
  watchdog, and cgroup-empty evidence; `clone` rejects every namespace flag and
  `clone3` returns `ENOSYS` because classic BPF cannot inspect its flags pointer;
  libc must fall back to the filtered `clone` path.

### 4.2 Windows profile (`windows-appcontainer-v2`)

- Platform: Windows Server 2025 x64 (retained target). Windows 11 x64 is
  `not-run`. Mechanism: AppContainer with a per-identity profile, per ADR 0005.
  The first-run runner used for the retained evidence suite reports ProductName
  `Windows Server 2025`; the harness refuses to record pass evidence on any
  other product or build below 26100 (`unsupported`, not `pass`).
- The launcher executable itself is bound, not only its sources: the exact
  bytes passed to `child_process.spawn` must match one of the audited SHA-256
  digests in `runtime/tier2-appcontainer/launcher.sha256.json`. Builds are
  byte-reproducible per environment (pinned Rust toolchain, `/Brepro` via
  `.cargo/config.toml`; verified identical across build paths on one machine),
  but different toolchain environments (e.g. a developer MSVC vs the GitHub
  windows-latest image) can emit different bytes, so the pin records one
  audited digest per environment rather than one universal digest. A mismatch
  fails closed before any subprocess exists. Adding an environment requires an
  audited `node scripts/tier2/pin-launcher-digest.mjs --environment <label>`
  step; CI re-verifies the built launcher on every run
  (`node scripts/tier2/verify-launcher-pin.mjs`).
- Each launch creates a unique profile (`tono-tier2-<digest>-<nonce>`) and
  deletes it after the run; the outcome is reported as `profileDeleted` in the
  per-run control payload. Profile creation falls back to deriving the
  existing SID only on `ERROR_ALREADY_EXISTS`; any other failure is fatal.
- The launcher writes a wrapper-owned control file (outside the sandbox root,
  never visible to the guest) after the run: the disposition
  (`natural`/`timeout`/`output-limit`), the guest exit code, Job Object
  accounting (peak per-process and per-job memory, user/kernel CPU time,
  process totals), and the profile deletion result. The host treats a missing
  or malformed control file as a failed launch, never as success.
- Target provenance is enforced, not recorded: on Linux, evidence is only
  accepted when `/etc/os-release` reports Ubuntu 24.04; on Windows, only when
  the registry reports Windows Server 2025 with build >= 26100. Anything else
  is reported `unsupported`.
- The AppContainer profile name is derived from the approved identity digest so
  a changed plugin or profile maps to a different profile. No broad
  capabilities are granted in the first slice (no internet client, no
  documents/pictures/music/video libraries, no removable storage).
- The process is created with the container SID supplied via the
  security-capabilities thread attribute, only bounded standard handles
  inherited, and a Job Object carrying active-process, memory, and CPU
  limits and kill-on-close semantics. Termination is awaited and exit
  observed. The environment is scrubbed launcher-side (allowlisted system
  variables only) and the child is created with a NULL environment block:
  measured on the retained targets, an explicit block fails creation with
  `ERROR_ENVVAR_NOT_FOUND` under the capabilities attribute, while the NULL
  block inherits the launcher's scrubbed set with OS profile redirections
  applied (`LOCALAPPDATA`/`TEMP`/`TMP`).
- Filesystem access is limited by AppContainer ACLs to the sandbox root and
  system locations the runtime needs; host profile paths are unreachable.
- Windows evidence stands alone: until the Windows suite passes, Windows Tier 2
  remains `unsupported`, and Linux results never imply Windows safety.

## 5. Lifecycle and disposal

The Tier 2 lifecycle reuses the kernel supervisor's sequencing rules
(`docs/kernel-runtime-spec.md`): one terminal disposition per instance, a trap,
protocol failure, deadline, crash, or disposal is never resumed, disposal is
idempotent and awaited, and capability decisions are journaled before any
associated effect. Events extend the frozen vocabulary with
`tier2_consent_granted`, `tier2_process_started`, and `tier2_process_stopped`
(`docs/bootstrap-verification-contract.md` §capability events), each carrying
plugin ID, instance epoch, approval ID, and sandbox profile identity — never a
secret value.

Launch order is binding: `tier2_consent_granted` is journaled before any
spawn, and `tier2_process_started` is published only after the OS confirms the
child exists (`spawn` event). A failed spawn rejects the launch and emits no
`tier2_process_started`. If the publisher throws at `process_started`, the
child tree is signalled, reaped with a bounded wait, and the error propagates;
no timers outlive the failed launch and `tier2_process_stopped` is not
published. Publisher failure at `process_stopped` fails closed the same way.

## 6. Evidence contract

Phase G evidence implements `MI-TIER-001` and `MI-TIER-002` from
`docs/bootstrap-verification-contract.md`, per platform, with normalized
scenario IDs shared across backends. Both harnesses gate on target provenance
before any case runs: the Linux harness requires `ID=ubuntu` and
`VERSION_ID="24.04"` from `/etc/os-release`; the Windows harness requires
`ProductName` `Windows Server 2025` with build ≥ 26100. Anything else yields
`unsupported`, never a pass. The Windows report records the launcher SHA-256
and the target class (`windows-server-2025-x64`); the Linux report records the
`os-release` identity and `ubuntu-24.04-x64`.

| Scenario ID                  | Case                                                                                   | Expected result                                                                                                                                                                                                                                                                                                           |
| ---------------------------- | -------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `TIER2-CONSENT-MISSING`      | Start attempted with no lock entry                                                     | Refused before `host_spawn`; no subprocess                                                                                                                                                                                                                                                                                |
| `TIER2-CONSENT-MISMATCH`     | Manifest, entry, tier, or profile changed after approval                               | Refused before `host_spawn`; re-approval required                                                                                                                                                                                                                                                                         |
| `TIER2-INPROCESS`            | Tier 2 guest requested through the Tier 0/1 kernel pack                                | Refused by the tier gate; no in-process execution                                                                                                                                                                                                                                                                         |
| `TIER2-POSITIVE`             | Approved guest runs under the sandbox                                                  | Bounded output only; exit observed                                                                                                                                                                                                                                                                                        |
| `TIER2-FS-ESCAPE`            | Guest reads a host canary path outside its binds/ACLs                                  | Read denied; canary bytes never returned                                                                                                                                                                                                                                                                                  |
| `TIER2-NET-DENIED`           | Guest attempts a direct outbound connection                                            | Connection impossible in the first slice                                                                                                                                                                                                                                                                                  |
| `TIER2-ENV-SCRUBBED`         | Guest prints its environment                                                           | Only wrapper allowlisted entries present                                                                                                                                                                                                                                                                                  |
| `TIER2-FD-HYGIENE`           | Guest enumerates inherited descriptors                                                 | Only anonymous runtime descriptors (pipes/eventfd/dev nodes); no host fd, path, inode, canary, or seccomp references                                                                                                                                                                                                      |
| `TIER2-KILL-TREE`            | Guest spawns a child and grandchild, then is disposed                                  | Whole tree terminated; exit observed; Linux checks cgroup-observed host PIDs gone, Windows checks every recorded PID is absent or provably reused by a different creation time (bounded, identity-aware wait)                                                                                                             |
| `TIER2-OUTPUT-CAPPED`        | Guest emits exact-limit, excess, and split-stream output                               | Exact limit passes; combined stdout+stderr excess output traps with exit observed; retained bytes bounded                                                                                                                                                                                                                 |
| `TIER2-MALFORMED-OUTPUT`     | Linux guest emits invalid UTF-8 bytes                                                  | Decoder failure yields `malformed-output`; exit observed; no bytes retained                                                                                                                                                                                                                                               |
| `TIER2-MEMORY-TREE`          | Linux process tree exceeds approved physical memory                                    | `memory-limit` or kernel-enforced abnormal exit; tree disposed; cgroup peak reported                                                                                                                                                                                                                                      |
| `TIER2-CPU-BUDGET`           | Linux tree exceeds approved CPU quota                                                  | cgroup `nr_throttled` > 0 observed by the kernel; tree disposed                                                                                                                                                                                                                                                           |
| `TIER2-SECCOMP-ACTIVE`       | Linux guest probes its syscall filter live                                             | `/proc/self/status` reports seccomp filter mode; socket() denied with EPERM                                                                                                                                                                                                                                               |
| `TIER2-DISPOSE-SIGNAL`       | Linux host aborts a running guest                                                      | `disposed`; process and tree exit observed                                                                                                                                                                                                                                                                                |
| `TIER2-RESOURCE-LIMITS`      | Windows guest exercises memory, CPU, and process fanout                                | Job limits terminate excess and bound fanout; Job accounting (peak memory, charged CPU at least the approved CPU budget) reported in control output; Windows quota enforcement may overshoot the configured budget before terminating, so this proves quota termination plus charged accounting, not a wall-clock CPU cap |
| `TIER2-EXIT-STATUS`          | Windows native helper exits with status 256                                            | Exact nonzero status preserved; reported as `natural` disposition; native path executed                                                                                                                                                                                                                                   |
| `TIER2-PROFILE-CLEANUP`      | Windows per-launch AppContainer profile                                                | `profileDeleted: true` in the control output                                                                                                                                                                                                                                                                              |
| `TIER2-QUARANTINE-DENIED`    | Approved content identity recorded in a real quarantine store at launch                | Refused with `E_GUEST_QUARANTINED` at stage `policy` and a `dec-*` decision id before `host_spawn`; re-approval with a new `approvalId` does not bypass; consent failures still precede the gate; zero subprocess calls for every refusal                                                                                 |
| `TIER2-QUARANTINE-MALFORMED` | Malformed quarantine store or missing store parent directory at launch                 | Refused with `E_SCHEMA_INVALID` at stage `lockfile` before `host_spawn`; zero subprocess calls                                                                                                                                                                                                                            |
| `TIER2-QUARANTINE-RELEASED`  | Same approved content identity released through the quarantine CLI core, then launched | Admission proceeds through the gate; approved guest runs and exit is observed                                                                                                                                                                                                                                             |

The first 10 scenarios and the three quarantine scenarios
(`TIER2-QUARANTINE-DENIED`, `TIER2-QUARANTINE-MALFORMED`,
`TIER2-QUARANTINE-RELEASED`) run on both targets. `TIER2-MALFORMED-OUTPUT`,
`TIER2-MEMORY-TREE`, `TIER2-CPU-BUDGET`, `TIER2-SECCOMP-ACTIVE`, and
`TIER2-DISPOSE-SIGNAL` are Linux-only in the current harness;
`TIER2-RESOURCE-LIMITS`, `TIER2-EXIT-STATUS`, and
`TIER2-PROFILE-CLEANUP` are Windows-only.
Their absence from the other suite is not
a pass there.

The Windows `TIER2-KILL-TREE` absence check is identity-aware and bounded:
each child reports the creation time the OS recorded for it, and the harness
polls until every PID is either absent or held by a process with a different
creation time (a recycled PID proves the original child is gone), up to a 5 s
deadline; a survivor with the recorded creation time at the deadline fails the
case.

The Windows CPU sub-assertion compares charged user CPU against the approved
budget derived from the manifest's `initTimeoutMs` with a documented accounting
tolerance. Measured on the retained target, Windows job-quota enforcement can
overshoot that budget before the job is terminated, so the case is evidence of
quota termination and charged accounting, not of a tight CPU-seconds cap.

Reports record platform, architecture, backend name and version, profile ID and
digest, plugin identity digests, approval ID, and per-scenario
`pass`/`fail`/`not-run`/`unsupported` status. `not-run` and `unsupported` never
count as passes. A Linux-only milestone is Linux harness evidence only; Phase G
cannot close until both retained platforms pass their own suites.

## 7. CLI contract (minimal slice)

Phase G ships only the commands the consent flow needs first:

- `membrane approve` — validates the manifest, entry bytes, explicit repeatable
  `--artifact` companion closure, audit, and tier
  classification; refuses unless the Tier 2 pack conditions of §3 hold; writes
  or replaces the single `membrane.lock` entry for `pluginId@version` with a
  user-supplied `approvalId`; prints the Tier 2 policy digest, sandbox profile
  identity, and approved identity for the operator to record.
- `membrane inspect` — read-only: revalidates the same `--artifact` closure and
  prints the approved identity, lock entry,
  sandbox profile, and Tier 2 policy digest for a manifest/lock pair. It
  writes nothing and grants nothing.

Approval replacement is serialized per resolved lock path and uses a unique
wrapper-created temporary directory followed by atomic replacement; a
pre-positioned hardlink at an old temporary path cannot supply replacement
content. The replacement content is fsynced before the rename, and the
containing directory is fsynced after it on POSIX platforms so the rename
itself survives a crash; Windows has no directory-fsync semantic, and there
the rename's durability rests on the filesystem's metadata journaling — a
recorded platform limitation, not a silent fallback. A pre-existing approval
mutex fails the replacement closed and is never followed, truncated, or
removed by the failing process. `membrane trace` and `membrane quarantine`
arrive in later slices with their own evidence; their minimal contracts are
frozen separately in `docs/trace-quarantine-cli-spec.md` (ADR 0007) and no
general CLI framework precedes these commands. CLI paths are operator-supplied
arguments to a trusted local tool; the approval action itself is the user's
explicit command, never a guest request.

## 8. Phase D consumption boundary

`egress-firewall`, `phantom-secret-proxy`, and `ui-frame-guard`
(`docs/host-policy-spec.md`) are retained unchanged and stay **outside** the OS
sandbox in the host mediation layer: egress decisions and secret substitution
happen only at the host egress boundary, and UI frames are guarded only on the
host render path. They are not prerequisites for the first sandbox-launcher
slice, and their surfaces remain `not-run` until real host-IO slices consume
them with target-specific evidence. A pure decision-layer test is never
counted as runtime mediation evidence.

## 9. Explicit non-claims

This specification does not implement or prove:

- General Tier 2 execution, OS-sandbox confinement, or guest cleanup beyond the
  exact checked-in harness fixtures and targets evidenced under §6.
- A supported host, Tier 0/1/2 compatibility, or production confinement.
- Real network egress, secret injection, or UI rendering for Tier 2 guests.
- macOS, ARM, DSH/Cordis, `dsh-Go`, Web/TUI, or scanner behavior.

Each claim requires its own passing, target-specific evidence under §6.
