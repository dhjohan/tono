# Host policy specification

- Status: Frozen for implementation slice `feat/policy-engine`
- Date: 2026-12-11
- Governing decision: `docs/adr/0002-capability-membrane.md` (decisions 2, 5, 6, 7, 9)
- Companion documents: `docs/capability-rpc-wire-spec.md`, `docs/capability-manifest-spec.md`,
  `docs/capability-lock-format.md`, `docs/declarative-ui-spec.md`, `docs/guest-sdk-core.md`

## 1. Purpose and boundary

This document is the Phase D contract for the host-side safety systems: the Capability Policy
Engine, Tool Namespace Guard, Disposer Arena, Circuit Breaker, UI Frame Guard (the roadmap's
UI Frame Sanitizer), Phantom Secret Proxy, and Egress Firewall. The layer runs host-side,
inside the wrapper/adapter host controller after trusted adapter readiness, and evaluates
requests against the approved manifest and lockfile scope. It never executes guest code,
loads a guest module, or inspects guest bytes — the static audit is the pre-flight analysis
surface, and this layer consumes its outcomes. It is not a guest runtime and not a kernel;
the isolation kernel is a later phase and remains the only confinement boundary. Every system
here is a pure decision layer: structured inputs in, decision records out; clocks, timers,
sockets, DNS resolution, secret material, and renderers live in the host adapter. Wire codes
come only from the frozen RPC error taxonomy (`docs/capability-rpc-wire-spec.md` §5); this
document invents none.

## 2. Decision records

Every evaluation produces exactly one decision record, plain JSON data returned frozen:

```text
granted  { decision: 'granted', decisionId, scope }
denied   { decision: 'denied', decisionId, scope }
payload  { code: 'E_CAP_DENIED', decisionId, scope }
```

- `decisionId` matches `^dec-[0-9a-f]{16}$`, unique per emitted decision.
- `scope` is a single string naming the group, capability, and — where one exists — the exact
  target (`net.egress api.example.com:443`); a denial's `scope` names the requested scope
  verbatim: never normalized, truncated, or repaired.
- The payload record is host-side. The host adapter translates it onto the wire `error`
  frame, which keeps its closed field set (exactly `code` and `message`, RPC spec §5) with a
  sanitized message naming the scope and the `decisionId`; surfaces whose governing code
  differs (§4, §6, §7) keep the same record discipline with their own frozen code.
- Every denial is durable and recorded with its `decisionId`, which flows into
  `capabilityDecisionIds` of the evidence report (guest SDK spec §2).
- Nothing is negotiated, reinterpreted, or retried into a different outcome: a denied request
  is denied identically against the same approved scope, a denial is never converted into a
  validation error, and a validation failure is never converted into a denial (RPC spec §5,
  guest SDK spec §11).

## 3. Capability group evaluation

The Capability Policy Engine evaluates `capability.request` calls (guest SDK spec §2) against
the closed group set of the manifest schema:

```text
tools, hooks, ui, fs, net, secrets, kv, limits
```

- The approved manifest `capabilities` object, pinned by the lockfile digests and matched at
  mount (lock format §5), is the only scope source; policy code can never widen it: no
  default grants, no implicit groups, no "empty means all", no fallback to
  declared-but-unapproved state. Absent group, empty array, and explicit `false` all mean no
  capability (manifest spec §3.8).
- Unknown group or malformed target: `E_SCHEMA_INVALID` at the frame/SDK layer — a validation
  failure, not a denial. Policy evaluates only structurally valid requests.
- Structurally valid but outside approved scope — including an identity mismatch, a `pluginId`
  or stale `instanceEpoch` other than the mounted instance — is denied with `E_CAP_DENIED`
  and a durable denial record.
- Denial is never repair: no trimmed targets, clamped limits, near-miss substitutions, or
  over-budget requests degraded into smaller grants.

## 4. Tool namespace guard

Registrations commit with an owner, `pluginId` + `instanceEpoch`; ownership never transfers.
The guard evaluates each registration in a fixed order, so the same input always yields the
same frozen code:

1. Reserved name (`host`, `membrane`, `system`, `admin`): `E_RESERVED_TOOL`. Reserved names
   are host-owned whether or not the host currently defines a tool by that name (manifest
   spec §5.1).
2. Entry identity: a registration whose `pluginId` or `instanceEpoch` does not equal the
   mounted instance's: `E_CAP_DENIED`. Reserved names keep their higher-priority
   `E_RESERVED_TOOL` (step 1 runs first); nothing about identity relaxes the reserved rule,
   and a reserved name is never reached by a foreign-identity entry undetected — the entry is
   denied either way, at the earliest step.
3. Name outside the approved `tools.register` allowlist: `E_CAP_DENIED`.
4. A live registration with the same name owned by another `pluginId` or `instanceEpoch`:
   `E_TOOL_OWNERSHIP`.
5. The instance's own live registration targeted as an override: `E_CAP_DENIED` without
   signed lockfile authorization.

An override is any registration targeting a name that has a live registration, including the
instance's own; a batch that committed nothing (atomic abort, guest SDK spec §3) leaves no
live registration, so a conforming retry is not an override. In `membrane.v1` no approved
lockfile can authorize an override — `allowOverrideBuiltins` admits only `false`, and the
lockfile pins those exact bytes by digest — so every override attempt fails closed. A future
authorization path requires a schema version bump, new approval, and remount, never a
policy-layer flag.

## 5. Disposer arena

- Host-side registrations are tracked per `pluginId` + `instanceEpoch`: committed tools, hook
  subscriptions, UI slot state, and KV allocations. Nothing is registered without an owner;
  no entry outlives its epoch.
- Reload and crash sweeps are deterministic: entries are released in a fixed order (sorted by
  resource key), and a reload sweeps the outgoing epoch completely before the new epoch
  commits anything.
- A sweep leaves zero retained registrations for the swept epoch. Zero retained is the only
  success criterion; a sweep ending with retained entries is a structured failure recorded
  with `code` and `stage`, never a warning and never a success.
- A sweep never touches another live instance's registrations: the same plugin at a different
  epoch, and every other plugin, remain untouched and live.
- Sweeping is synchronous and fail-closed: teardown completes only after the sweep; a failed
  individual disposal is recorded and the epoch is still destroyed, never resumed, its
  pending requests ending with `E_TRAP_DESTROYED` or `E_GUEST_QUARANTINED` (guest SDK
  spec §7).

## 6. Circuit breaker

A per-instance (`pluginId` + `instanceEpoch`) pure state machine over the states `closed`,
`open`, and `half_open`. No timer and no IO in the pure layer: time-based transitions arrive
as host-supplied inputs.

- `closed` -> `open`: a configured failure threshold (host input) of structured failure
  records trips the breaker; the trip quarantines the instance's request flow rather than
  degrading open (ADR 0002 decision 7).
- `open`: every request from the tripped instance is denied fail-closed, never passed
  through, with a denial record whose code is `E_GUEST_QUARANTINED`.
- `open` -> `half_open`: only on a host-supplied observation input (cooldown elapsed).
- `half_open`: exactly one probe request is admitted; all other requests are denied as in
  `open`. A failed probe returns to `open`; a successful probe resets to `closed` with
  failure counters cleared.
- Every transition emits a structured record carrying the governing code and the stage, so
  trip, probe admission, probe result, and reset are each individually auditable.
- A denial record is final even when the breaker later resets: a new request after a reset is
  a new decision, never a reinterpretation of a prior denial. One instance's breaker never
  gates another instance's requests.

## 7. UI frame guard

Frame limits are enforced synchronously on the host render path: the checks run in the same
synchronous step as `ui.commit_frame` handling, before any render; an over-limit frame never
waits in an async queue.

- `ui.maxFrameBytes`: the per-slot frame payload bound from the approved manifest `ui` group.
- `revision`: strictly increasing per slot; a non-increasing revision is dropped.
- `ui.maxHz`: commits per slot per second from the approved manifest.

Over-limit frames are dropped whole with `E_RATE_LIMITED` — never repaired, truncated, or
partially rendered — and recorded as `ui_frame_drop` with the slot, the reason class, and the
instance epoch (declarative UI spec §6). The guest never receives a raw terminal writer,
terminal handle, host DOM object, or ref.

## 8. Phantom secret proxy

Approved `secrets.proxyHeaders` entries (`host` + `header` + `secretRef`, manifest spec §5.6)
are resolved only inside the host egress call; a real secret never crosses into a guest
payload.

- Where a guest-visible record would show an injected header's value, the guest receives a
  placeholder reference `$SECRET:<secretRef>`, derived only from the `secretRef` grammar
  (`^[A-Z][A-Z0-9_]{0,63}$`); the placeholder carries no material.
- Substitution happens exactly once, inside the host egress call at the boundary. The value
  is never cached in a guest-reachable structure, logged, traced, or recorded; traces name
  the `secretRef`, never the value.
- There is no resolution path outside the egress call: any attempt to read the placeholder as
  the secret — a tool, hook, API, or response-field request that would return the referent —
  fails closed with `E_CAP_DENIED` and a durable denial record.

## 9. Egress firewall

Allowlist matching at the host boundary. A request target must equal an approved `net.egress`
entry exactly — DNS host and port both — using the same DNS-host grammar as the SDK egress
rules (guest SDK spec §4, manifest spec §4), evaluated host-side. Matching is exact: no
wildcard, suffix, or subdomain widening.

- A requested host that parses as an IP literal is denied without IO, regardless of the
  allowlist; the manifest grammar already rejects IP-literal form, and this denial is the
  host-side backstop (`allowPrivateIps` is always `false` in `membrane.v1`).
- Resolved addresses are classified at the boundary: private, loopback, link-local, and
  otherwise reserved ranges are denied before any connection is opened. Resolution is IO and
  belongs to the adapter; the classification result enters the pure layer as input.
- The pure matching layer performs no IO: it matches strings and grammars and returns
  decision records. A non-allowlisted target is denied with `E_CAP_DENIED` before any request
  is emitted (guest SDK spec §4).

## 10. Trace and error shape

- Denials surface only as the frozen wire codes of the RPC taxonomy with a decision record;
  no surface in this document introduces a new code.
- Traces record `code` and `stage`: the frame guard records at stage `ui`, as fixed by the
  declarative UI specification §6; the other systems record at stage `policy`. Traces and
  records never contain secret material, raw frame content beyond sanitized size counts,
  host absolute paths, or environment values.
- The `policy` stage these records carry is not a new failure shape and does not widen the
  frozen code list: it is cross-noted in the guest SDK core specification §11, which freezes
  the wire codes and leaves the per-layer stages to each layer's own specification.
- Evidence keeps the repository discipline: a surface without target-specific passing
  evidence is recorded `not-run` or `unsupported`, and neither status is ever a pass.

## 11. Explicit non-claims

This specification does not implement or prove:

- A guest runtime, an isolation kernel, or confinement of any tier.
- Capability enforcement beyond the tested pure-layer surface of the `feat/policy-engine`
  slice; schema and integration tests are not runtime enforcement evidence.
- Tier classification or tier enforcement.
- Host support of any kind, on any platform.
- DSH/Cordis or `dsh-Go` support; both remain excluded until their own evidence gates pass.
- macOS support, Web/TUI surfaces, or production deployment.
- Signed lockfile infrastructure, TOCTOU-hardened on-disk integrity, or approval distribution
  (lock format §8).

Freezing this contract fixes the decision shapes and failure codes before implementation. It
does not make any guest safe: the kernel and adapter phases remain the only sources of
confinement evidence.
