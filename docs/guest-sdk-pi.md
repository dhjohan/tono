# pi guest SDK mapping

- Status: Frozen for implementation slice `feat/guest-sdk-core`
- Date: 2026-12-10
- Companion documents: `docs/guest-sdk-core.md`, `docs/pi-launch-policy.md`,
  `docs/adr/0001-trust-bootstrap.md`

## 1. Purpose and boundary

This document maps the frozen guest SDK vocabulary in `docs/guest-sdk-core.md` onto pi's
public, unpatched extension surface. It adds no wire method, no payload schema, and no code.
It is the contract a future pi adapter (`feat/pi-guest-adapter`, Phase F) must honor;
nothing here implements that adapter or proves host behavior.

The mapping is one-directional: the SDK vocabulary stays exactly as frozen. This document
only states which adapter phase supplies each payload and which pi surface carries them.
Where this document and `docs/guest-sdk-core.md` disagree, the core specification wins.

## 2. Public surface only

The adapter enters pi exclusively through the documented extension surface described in
`docs/pi-launch-policy.md` and `docs/host-entry-point-analysis.md`:

- One managed launch shape: `--no-extensions` plus one wrapper-owned
  `--extension <verified-absolute-adapter>`, through `membrane-pi` only.
- No host-core patches. Patching pi's trusted implementation is prohibited, and any design
  that requires one is rejected.
- No private pi APIs, internal modules, or undocumented exports. The adapter uses only the
  public extension contract of the pinned host version.
- Sibling-extension load order is never treated as a trust boundary; discovery is disabled
  by the wrapper, not argued away.

## 3. Wrapper-owned launch invariants

Per ADR 0001, the wrapper — never the adapter, and never the guest — owns:

- Executable identity and the exact host pin (`@earendil-works/pi-coding-agent@1.8.0`).
- The complete argument array, built and validated without caller input.
- The environment allowlist, including all provider credential variables.
- Wrapper-owned agent and session state directories.
- Adapter path, ownership, and digest.

Adapter digest verification precedes any guest: preflight verifies adapter path, digest,
ownership, and protocol version before spawn, and trusted readiness (`membrane_ready`) is
bound to launch ID, adapter digest, and process identity. No guest payload traffic exists in
a launch whose adapter identity was not verified. Direct pi invocation is outside this
boundary and carries no protection claim.

## 4. Payload mapping across adapter phases

The deterministic boot batch from `docs/guest-sdk-core.md` §10 maps onto adapter phases in
this fixed order. Each phase supplies exactly one payload family; no phase reorders the
sequence and no phase may skip a failing step.

| Adapter phase        | Guest SDK payload                       | Source of truth                 |
| -------------------- | --------------------------------------- | ------------------------------- |
| Adapter readiness    | none (`membrane_ready` evidence only)   | bootstrap verification contract |
| Capability decisions | `capability.request` requests/decisions | core specification §2           |
| Hook subscription    | `event.subscribe` and host-guest events | core specification §7, §10      |
| Registration batch   | `tool.register` batch                   | core specification §3           |
| Optional UI commit   | `ui.commit_frame` frames                | core specification §9           |

Rules that hold at every phase:

- Capability decisions are resolved against the approved manifest and lockfile scope only.
  There is no dynamic escalation path; a request outside approved scope is denied.
- Hook subscriptions name only hooks inside the manifest `hooks.subscribe` enum.
- The `tool.register` batch commits atomically, sorted by tool name, or not at all.
- A UI frame commit is optional and only for slots inside the manifest `ui.slots` enum.

## 5. What the guest never receives

The guest side of the pi mapping receives validated `membrane.v1` frames and nothing else.
Specifically, the guest never receives:

- A pi host object, extension context, plugin handle, or event-bus reference.
- A raw terminal writer, TUI renderer handle, or any ANSI-capable stream.
- Host secrets, environment variables, sockets, file handles, or timers.
- Any value that fails `validateFrame`; functions and host references cannot cross.

## 6. TUI non-claim

The pi TUI is explicitly unclaimed. This mapping carries no interactive smoke test, no
rendering evidence, and no claim that declarative frames render correctly in the pi
interface. A `committed` decision from `ui.commit_frame` means the frame passed validation
and quota checks; it is not a rendering result. Any future TUI claim requires its own
surface-specific evidence on the retained matrix.

## 7. Pinned host and retained matrix

- pi `1.8.0` is the only pinned host for this mapping.
- Exact Node.js `22.19.0`.
- Retained matrix: Windows 11 x64 and Ubuntu 24.04 x64.

Nothing in this document is host support beyond that matrix. Evidence does not inherit
across host versions, Node.js versions, operating systems, architectures, or launch
surfaces.

## 8. Explicit non-claims

This document does not implement or prove:

- Capability enforcement at runtime; capability policy remains unimplemented.
- Guest confinement or isolation of any kind.
- Tier enforcement or Tier 0/1/2 runtime behavior.
- Production deployment readiness.
- Host support beyond the retained matrix (pi `1.8.0`, Node.js `22.19.0`, Windows 11 x64,
  Ubuntu 24.04 x64).
- Private-API dependence: this mapping uses no private pi API and authorizes none later.
- DSH/Cordis or `dsh-Go` support; macOS support; Web/TUI surfaces.
