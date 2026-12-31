# ADR 0008: Guest-initiated network capability contract (`net.fetch`)

- Status: Accepted; the guest-initiated network contract is frozen before any wiring. Runtime
  implementation and target-specific evidence slices are not yet run: `MI-NET-001`/`MI-NET-002`
  remain `not-run`
- Date: 2026-12-31
- Depends on: ADR 0002 capability membrane (default deny; validated crossings), ADR 0004 kernel
  runtime and supply chain (frozen envelope bounds), ADR 0006 hooks and UI mediation
  (journaled-before-effect decisions; host-owned sender identity)
- Roadmap: `docs/membrane-roadmap.md` Phase F (network evidence slice)
- Contract: `docs/guest-sdk-core.md` §4, `docs/host-policy-spec.md` (egress allowlist and secret
  proxy), `docs/kernel-runtime-spec.md` §4, `docs/bootstrap-verification-contract.md` §9
  (`MI-NET-001`/`MI-NET-002`), `docs/host-adapter-spec.md`

## Context

Guest-initiated network behavior is currently split across three layers that do not yet form one
contract:

1. The SDK schema layer (analysis only; enforces nothing at runtime). The fetch payload schemas
   (`src/membrane/sdk/fetch-proxy.mjs`) freeze an https-only absolute URL, a six-method vocabulary
   (`GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `HEAD`), `MAX_REQUEST_BODY_LENGTH = 65536`,
   `MAX_RESPONSE_BODY_LENGTH = 1048576`, and `MAX_TIMEOUT_MS = 60000`. `assertEgressAllowed` is a
   pure `host:port` allowlist match over an already-parsed URL: it never performs IO and never
   classifies an address. The fake-transport session models `fetch()` as a `tool.call` request
   carrying `tool: 'fetch'` (`src/membrane/sdk/session.mjs`), matching
   `docs/guest-sdk-core.md` §4, which documents the fetch proxy as a host-provided `fetch` tool
   invoked via `tool.call` with "no method added" and states `allowPrivateIps` is always `false`
   in `membrane.v1`.
2. The Phase D pure decision layer. The egress firewall
   (`src/membrane/policy/egress-firewall.mjs`) is two-phase: `authorizeTarget` refuses IP literals
   outright and requires the exact `host:port` to equal an approved `net.egress` entry, issuing a
   single-use resolution permit plus a decision record; `authorizeResolved` then requires every
   resolution candidate to be a well-formed, safe address under the pure lexical deny table
   (`src/membrane/ip-address.mjs`: loopback, private, link-local, reserved, documentation,
   benchmarking, multicast, special-purpose, and transitional ranges; intentional over-denial),
   denies empty or any-unsafe results for the whole target, and consumes the permit before
   evaluating the result so a denied resolution can never be retried with different addresses.
   `allowPrivateIps` is accepted only as `false` or absent, and group evaluation requires it to be
   exactly `false`. The phantom-secret proxy plans header injection, denies reserved and protected
   headers, and checks responses for reflected secret material.
3. The Tier 2 host-mediation consumer (`src/membrane/host/tier2-mediation.mjs`; real public egress
   remains `not-run`). `createTier2EgressMediator` wires the chain above into one operation:
   request validation (target `host:port`, methods `GET`/`HEAD`/`POST`, single-line path ≤ 2048
   bytes, body ≤ 65536 UTF-8 bytes, no body on `GET`/`HEAD`) → `authorizeTarget` (journaled before
   effect) → one host-side resolution → `authorizeResolved` (rebinding denies here; granted or
   denied decision durable before the DNS effect) → phantom-secret proxy evaluation (journaled) →
   `sendPinnedHttpRequest`, whose `lookup` override returns only the already-authorized pinned
   address while SNI and normal verification remain → bounded response (`DEFAULT_MAX_RESPONSE_BYTES
= 65536`, option ceiling `MAX_RESPONSE_BYTES = 1048576`) → response secret-reflection checks.

Meanwhile the Phase E kernel harness — the Tier 0/1 guest runtime — gives guests a closed
guest-to-host surface of exactly four `membrane.kernel.v1` envelope methods (`capability.request`,
`tool.register`, `event.subscribe`, `ui.commit_frame` in `KERNEL_METHODS`,
`src/membrane/kernel/envelope.mjs`); `tool.call` and `event.publish` are host-to-guest only. A
kernel-harness guest therefore has no network path at all, and the frozen `membrane.v1` wire
vocabulary (`RPC_METHODS` in `src/membrane/rpc/wire-schema.mjs`) contains no fetch method.

Three mismatches must be reconciled before any wiring:

- **Size.** A fetched response body can be up to 1 MiB at the SDK schema layer but the kernel
  envelope carries at most `MAX_KERNEL_PAYLOAD_BYTES = 65536` UTF-8 bytes
  (`src/membrane/kernel/diagnostics.mjs`) for every frame in both directions. A fetched body
  cannot cross the kernel envelope at full size; even the SDK request-body ceiling (65536) exceeds
  the effective envelope budget once frame overhead is counted.
- **Enforcement point.** The SDK's pure `host:port` match admits an approved hostname that
  resolves to a loopback, private, link-local, or metadata address. Only the host firewall's IP
  classification stage denies those. This is the rebinding/localhost trap: SDK matching alone is
  not an enforcement point.
- **Method set and request shape.** The SDK fetch vocabulary (six methods, URL-shaped) differs
  from the mediated Tier 2 chain (three methods, `target`/`path`-shaped). A guest-initiated
  contract must name one vocabulary and one request mapping.

The frozen `membrane.v1` surface must not grow: `docs/guest-sdk-core.md` §4 ("no method added")
and `RPC_METHODS` stay frozen. The kernel envelope is explicitly a harness detail — `event.publish`
is already a harness-local method that "is not a `membrane.v1` wire method" — and
`docs/kernel-runtime-spec.md` does not enumerate the envelope method set, which the code owns.

## Decision

### 1. `net.fetch` is a guest-to-host kernel-harness method; the wire surface is unchanged

- `net.fetch` joins `KERNEL_METHODS` as the fifth closed guest-to-host `membrane.kernel.v1`
  envelope method. It is a harness detail, not a `membrane.v1` wire method: `RPC_METHODS` and the
  `membrane.v1` frame shapes stay frozen, following the `event.publish` precedent.
- The `net.fetch` params are exactly the SDK-validated fetch request (`validateFetchRequest`):
  https-only absolute URL, no embedded credentials, closed keys, bounded headers, bounded body,
  bounded `timeoutMs`. The host maps the URL to the mediated `target` (`host:port`) plus `path`;
  the URL host must equal an approved `net.egress` entry's DNS host and port exactly.
- The mediated method allowlist is `GET`, `HEAD`, `POST` — the set the mediation chain actually
  supports. Any other method is denied with a durable `E_CAP_DENIED` before any resolution or
  connection. The SDK schema's wider six-method vocabulary remains the `membrane.v1`-side model;
  widening the mediated set requires a future gate and is not authorized here.
- `net.fetch` is capability-gated: it is available only when the manifest and lock approve the
  `net` capability group (`net.egress` entries; `allowPrivateIps` false-only). A guest without the
  approved group is denied with `E_CAP_DENIED` at stage `policy` before any envelope work.
- The kernel harness performs no network IO itself. The guest never opens a socket; the host
  performs the single pinned connection through the mediation chain of decision 3.
- The SDK fake-transport session's `tool.call`-fetch model stays the `membrane.v1`-side model.
  `docs/guest-sdk-core.md` §4 receives a reconciliation note: guest-initiated fetch over the
  kernel harness is the `net.fetch` envelope method; over a `membrane.v1` host it remains the
  host-provided `fetch` tool via `tool.call`.

### 2. Oversized bodies are rejected fail-closed; one aligned budget; never clamped

- `MAX_KERNEL_PAYLOAD_BYTES` stays at 65536. It is a frozen bound shared by every kernel frame;
  raising it to carry fetch bodies would enlarge the per-frame budget of all kernel methods and
  is disproportionate to this one capability.
- A fetched response body larger than the effective kernel envelope budget (the envelope budget
  minus the validated frame overhead and the `status`/`headers`/`decisionId` response fields) is
  rejected with a bounded, durable `E_CAP_DENIED` at stage `policy`. There is no truncation or
  clamping: silent data loss would let a guest misparse a partial body and hide the bound from
  the guest, and the repository convention is bounded whole-frame rejection (drop-whole UI
  frames, `E_SCHEMA_INVALID` bounded errors), never repair. The frozen error taxonomy gains no
  new code.
- The same budget applies symmetrically to the guest-to-host request: a `net.fetch` request whose
  URL, headers, or body exceed the effective request budget is rejected at the envelope before any
  mediation runs.
- One shared budget constant, derived from `MAX_KERNEL_PAYLOAD_BYTES` and exported for both
  layers, replaces the divergent ceilings:
  - `MAX_RESPONSE_BODY_LENGTH` (1048576) and `MAX_REQUEST_BODY_LENGTH` (65536) in
    `src/membrane/sdk/fetch-proxy.mjs` are lowered to the derived request/response budgets, so the
    schema layer never accepts a payload the kernel harness would reject.
  - The Tier 2 mediator's `MAX_RESPONSE_BYTES` option ceiling (1048576; its default is already 65536) is aligned to the same budget.
  - These are tightenings only; no layer's bound is raised, and the frozen error taxonomy gains no
    new code (bounded denials use the existing codes).
- `docs/guest-sdk-core.md` §4's fetch bounds are amended by reconciliation note to the shared
  budget; the schema-layer contract and the harness contract then tell one story.

### 3. The host egress firewall is the only enforcement point; SDK matching is a pre-check

- The guest-initiated fetch path must never treat `assertEgressAllowed` (SDK pure match) as an
  enforcement point: it admits approved hostnames that resolve to loopback, private, link-local,
  or metadata addresses. It remains a pre-check only. Enforcement is the host egress firewall
  chain, which every `net.fetch` must pass:
  1. Target authorization: IP literals are always denied; the exact `host:port` must equal an
     approved `net.egress` entry; a single-use resolution permit and a decision record are issued,
     journaled before any effect (`INV-HOST-003`).
  2. Resolution authorization: one host-side resolution; every candidate must be a well-formed,
     safe address under the pure IP deny table; an empty result or any unsafe candidate denies the
     whole target; the permit is consumed before the result is evaluated, so a denied resolution
     can never be retried with different addresses.
  3. Pinned connection: `sendPinnedHttpRequest` connects to the already-authorized address via a
     `lookup` override that returns only the pinned address, with SNI and normal verification
     intact. Connecting to any other address is a protocol failure. This closes the
     authorization-to-connection window that DNS rebinding exploits (`MI-NET-002`).
- `allowPrivateIps` stays a false-only flag (accepted only as `false` or absent; group evaluation
  requires exactly `false`). No configuration makes loopback, private, link-local, reserved, or
  metadata targets reachable; there is no `allowPrivateIps: true` grant path and none may be
  added without a superseding ADR.
- Redirects: each redirect hop is a new target requiring its own target and resolution
  authorization; a redirect to an unapproved or unsafe target is denied. The mediated chain
  performs at most one re-authorized hop per guest request in this gate; unlimited redirect
  following is out of scope and a future gate decides it.
- The phantom-secret proxy applies to every `net.fetch`: injection planning, reserved and
  protected header denial, and response secret-reflection checks run before any body crosses back
  to the guest; secret material never reaches the guest.

### 4. Decisions are journaled before effects; denials are durable and bounded

- Every target, resolution, and secret decision — granted or denied — is appended to the decision
  journal before its effect, reusing the Phase D journal pattern (`INV-HOST-003`).
- Denials surface to the guest as bounded `E_CAP_DENIED` wire denials at stage `policy` using the
  frozen `RPC_ERROR_CODES` taxonomy. No new wire method, error code, or raw remote content is ever
  attached to a denial.

### 5. Implementation order and evidence gate

- **Runtime slice (before any evidence claim):** add `net.fetch` to the kernel envelope and
  supervisor routing; introduce the shared derived budget constants and align the SDK and Tier 2
  ceilings; wire the host mediation chain behind the egress firewall and phantom-secret proxy;
  extend the architecture and boundary guards; add negative controls (oversized request and
  response bodies, non-allowlisted methods, missing `net` group, loopback/private/link-local/metadata
  resolutions, empty resolution, rebinding retry, redirect to an unapproved hop, secret reflection
  in a response, connection to a non-pinned address).
- **Evidence slice:** target-specific fixture-scoped `MI-NET-001` (SSRF/private/loopback/metadata
  targets denied before connection) and `MI-NET-002` (rebinding denied after address pinning;
  redirects re-authorized) cases on the retained matrix through both retained backends, using faux
  resolution and transport doubles; `AGENTS.md` and the status docs update only for passing
  targets, with `not-run` recorded honestly everywhere else.
- Real public egress, real DNS, and real renderer surfaces remain out of scope for the fixture
  cases; no network evidence beyond the fixture-scoped cases is claimed by this ADR.

## Consequences

- Kernel-harness guests gain exactly one bounded, policy-mediated network method. The envelope
  contract change is contained: the method list is code-owned, `docs/kernel-runtime-spec.md` does
  not enumerate it, and the frozen `membrane.v1` wire surface is untouched.
- The SDK schema layer and the Tier 2 mediator lose their looser ceilings (1 MiB); every layer now
  promises only what the kernel envelope can carry, and all bound changes are tightenings.
- The guest-facing fetch story has two documented models (kernel `net.fetch`; `membrane.v1`
  `tool.call`-fetch) reconciled by note in `docs/guest-sdk-core.md` §4, with one shared payload
  schema and one shared budget.
- `MI-NET-001`/`MI-NET-002` remain `not-run` until the evidence slice lands with target-specific
  passing evidence; this ADR authorizes the surface, not the result.
- Bundle regeneration is required for any adapter-import-closure change in the runtime slice, per
  the standing rule.

## Explicit non-claims

- No `MI-NET-001`/`MI-NET-002` pass claim exists; both remain `not-run` until target-specific
  passing evidence is recorded. `not-run` and `unsupported` are never passes.
- No real public egress, real DNS, or real renderer claim is made; the evidence slice uses faux
  resolution and transport doubles only.
- No Tier 2 guest network-compatibility claim follows; the Tier 2 mediator consumer remains real
  public egress `not-run`.
- No claim that the pure IP deny table covers every IANA allocation; it is an intentional,
  conservative over-denial table, and non-listed ranges are admitted only as "outside this table".
- No new `membrane.v1` wire method or error code is introduced; `RPC_METHODS` stays frozen.
- No host/Node/OS support, guest-capability enforcement beyond the mediated boundary, or
  production-confinement claim is introduced.
- Sole-maintainer review is not independent security approval; this limitation is recorded here
  explicitly.
