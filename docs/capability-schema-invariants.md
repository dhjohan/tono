# Capability schema invariants

- Status: Frozen for remediation slices starting with `fix/membrane-canonical-ingestion`
- Date: 2026-12-09
- Companion documents: `docs/capability-manifest-spec.md`,
  `docs/capability-lock-format.md`, `docs/capability-rpc-wire-spec.md`

## 1. Purpose and boundary

This document is the executable invariant checklist for the Membrane capability schema
validators. Each invariant is a required behavior that must fail closed. Passing
`tests/architecture/` and `tests/membrane/` is the minimum evidence for the
`fix/membrane-canonical-ingestion` and `fix/membrane-rpc-boundary` slices.

These invariants define parsing, canonicalization, field validation, and boundary ownership.
They do not claim capability enforcement, guest confinement, isolation, tier classification,
secret protection, egress enforcement, or host support. Those remain later roadmap phases.

## 2. Invariant identifiers

| ID               | Area        | Invariant                                                                                                                                                                                                                                                               |
| ---------------- | ----------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `INV-CANON-001`  | Canonical   | Canonical bytes sort object keys by UTF-16 code unit, independent of input insertion order and JavaScript integer-key property order.                                                                                                                                   |
| `INV-CANON-002`  | Canonical   | Canonicalization rejects values that cannot cross the boundary as plain JSON data.                                                                                                                                                                                      |
| `INV-CANON-003`  | Canonical   | Canonicalization rejects `__proto__`, `constructor`, and `prototype` own keys at any depth.                                                                                                                                                                             |
| `INV-CANON-004`  | Canonical   | Canonicalization rejects object keys containing C0 control characters.                                                                                                                                                                                                  |
| `INV-CANON-005`  | Canonical   | Canonicalization does not convert hole, accessor, class-instance, or non-object host state into data.                                                                                                                                                                   |
| `INV-INGEST-001` | Ingestion   | Manifest and lockfile byte/string ingestion rejects duplicate JSON keys at any depth before schema validation.                                                                                                                                                          |
| `INV-INGEST-002` | Ingestion   | Manifest ingestion requires exactly one `membrane.manifest.json` object and lockfile ingestion requires exactly one `membrane.lock` object.                                                                                                                             |
| `INV-DNS-001`    | Field value | DNS host validation rejects IPv4 and IPv6 literals, numeric all-label hosts, malformed numeric hosts, empty labels, and trailing dots.                                                                                                                                  |
| `INV-FIELD-001`  | Field value | Field validators do not normalize, rewrite, repair, or canonicalize the source value beyond removing prohibited syntax.                                                                                                                                                 |
| `INV-TEST-001`   | Evidence    | Every schema negative test asserts the structured `SchemaError` code and stage; "throws" alone is not sufficient.                                                                                                                                                       |
| `INV-RPC-001`    | RPC         | Local frame validation failures are `E_SCHEMA_INVALID`; `E_PROTOCOL_INVALID` is a peer-sent `error` frame code, not a local validator result.                                                                                                                           |
| `INV-RPC-002`    | RPC         | RPC diagnostic messages reject empty values, oversized values, line breaks, POSIX absolute paths, Windows absolute paths, and UNC paths.                                                                                                                                |
| `INV-RPC-003`    | RPC         | `validateFrame` returns a deeply frozen clone; it must not freeze or mutate the caller's payload data.                                                                                                                                                                  |
| `INV-BOOT-001`   | Bootstrap   | A protected rejection case passes only with its exact expected stage, a clean non-zero wrapper exit, and zero host/adapter/canary/plugin events.                                                                                                                        |
| `INV-BOOT-002`   | Bootstrap   | Lifecycle reload evidence requires a post-reload `adapter_dispose` followed by a post-reload `membrane_ready`; startup-only events never qualify.                                                                                                                       |
| `INV-SDK-001`    | SDK         | Every guest payload crossing the boundary is validated by `validateFrame` in both directions; functions, class instances, and host handles never reach the guest.                                                                                                       |
| `INV-SDK-002`    | SDK         | SDK-local validation failures use `SchemaError` at stage `sdk`; they are never sent as wire `error` frames. Denials use only the frozen wire codes, and `E_CAP_DENIED` is durable, never a validation error.                                                            |
| `INV-SDK-003`    | SDK         | No dynamic capability escalation: a request outside the approved manifest+lockfile scope is denied, never negotiated.                                                                                                                                                   |
| `INV-SDK-004`    | SDK         | Tool registration batches are atomic: a single invalid entry commits zero registrations, and boot order is sorted by tool name and deterministic.                                                                                                                       |
| `INV-SDK-005`    | SDK         | Cancellation is the host-published `rpc.abort` event; aborting another instance's request is rejected, and a destroyed instance is never resumed.                                                                                                                       |
| `INV-SDK-006`    | SDK         | Fetch payloads are validated against the approved `net.egress` allowlist before any request is emitted; IP literals and private ranges are denied. No network, disk, or storage IO occurs in this phase.                                                                |
| `INV-SDK-007`    | SDK         | UI frames are validated per `docs/declarative-ui-spec.md`; over-quota or stale-revision frames are dropped with `E_RATE_LIMITED`, never repaired.                                                                                                                       |
| `INV-SDK-008`    | SDK         | KV operations are scoped by `pluginId` + `instanceEpoch`; cross-epoch reads or writes are denied, and over-`kv.maxBytes` writes are `E_RATE_LIMITED` budget failures.                                                                                                   |
| `INV-STATIC-001` | Static      | The audit runs before tier classification and fails before the lexical scan when entry bytes do not hash to `manifest.entrySha256`.                                                                                                                                     |
| `INV-STATIC-002` | Static      | Forbidden signal tokens inside string literals, template literal text, or comments never raise a finding; the `SA-NATIVE-ADDON` string-path exception is the only string-borne class.                                                                                   |
| `INV-STATIC-003` | Static      | Lexical ambiguity (unterminated string/template/comment, unbalanced delimiters, unrecognized numeric forms) fails closed with `E_AUDIT_BLOCKED` at stage `static-audit`.                                                                                                |
| `INV-TIER-001`   | Static      | `classifyTier` requires a declared tier to be at least as strong as the evidence demands; native-addon evidence requires tier 2 and never promotes a guest.                                                                                                             |
| `INV-TIER-002`   | Static      | A declared-tier mismatch fails with `E_TIER_MISMATCH` at stage `static-audit` and an explainable, non-empty reasons list.                                                                                                                                               |
| `INV-AUDIT-001`  | Code guard  | Membrane schema modules do not call raw `JSON.parse`; they use the strict ingestion parser.                                                                                                                                                                             |
| `INV-AUDIT-002`  | Code guard  | `src/membrane/**` audit modules never evaluate, import, or execute audited bytes; the scanner is the only consumer of guest source text.                                                                                                                                |
| `INV-AUDIT-003`  | Code guard  | First-party `.mjs` sources contain no raw suppression directives; the guard scans comments and has a synthetic positive control.                                                                                                                                        |
| `INV-SDK-009`    | SDK         | Every SDK payload validator ingests caller data through the shared strict plain-JSON path before reading fields; accessors, hidden properties, symbol keys, and non-JSON values fail closed without executing getters.                                                  |
| `INV-SDK-010`    | SDK         | DNS and egress validation rejects IP literals, malformed numeric hosts, IPv6 hosts, and noncanonical ports on every SDK surface and preserves source text.                                                                                                              |
| `INV-POL-001`    | Policy      | Every host policy decision is a structured record `{ decision, decisionId, scope }` with `decisionId` matching `/^dec-[0-9a-f]{16}$/`; a denied request outside approved manifest+lockfile scope is durable and recorded, never negotiated, repaired, or reinterpreted. |
| `INV-POL-002`    | Policy      | The approved manifest+lockfile is the only scope source; policy code can never widen a granted scope at runtime.                                                                                                                                                        |
| `INV-POL-003`    | Policy      | Reserved tool names are host-owned and denied with `E_RESERVED_TOOL`; a registration owned by another `pluginId` + `instanceEpoch` is denied with `E_TOOL_OWNERSHIP`; an override of an existing registration fails closed without signed lockfile authorization.       |
| `INV-POL-004`    | Policy      | Disposer-arena sweeps are deterministic in order, scoped to one plugin+instance epoch, and leave zero retained registrations for the swept epoch; a sweep never touches another live instance.                                                                          |
| `INV-POL-005`    | Policy      | The circuit breaker denies fail-closed while open; a half-open probe is a single trial; every transition is a structured record. No timer or IO exists in the pure layer.                                                                                               |
| `INV-POL-006`    | Policy      | UI frame limits are enforced synchronously on the host render path; over-limit frames are dropped with `E_RATE_LIMITED`, never repaired or truncated.                                                                                                                   |
| `INV-POL-007`    | Policy      | A real secret never crosses into a guest payload: the guest receives a placeholder reference and substitution happens only inside the host egress call.                                                                                                                 |
| `INV-POL-008`    | Policy      | The egress firewall denies non-allowlisted hosts, IP literals, and private/reserved ranges at the host boundary; the pure matching layer performs no IO.                                                                                                                |
| `INV-GUEST-001`  | Guest sess. | The guest session validates outgoing and incoming frames, proves request identity before abort, cleans pending state, and keeps schema failures and wire denials distinct.                                                                                              |
| `INV-BOOT-003`   | Bootstrap   | The bootstrap source graph is acyclic, ootstrap-error.mjs remains a dependency leaf, and lower-level modules never import the launch planner.                                                                                                                           |

## 3. Canonicalization invariants

Canonical JSON is defined as:

```text
object keys sorted ascending by UTF-16 code unit
no whitespace
numbers use the shortest JSON representation selected by the canonical serializer
strings pass through without semantic rewriting
```

The serializer must not construct a JavaScript object and rely on ordinary property order when
integer-index-like keys are present. JavaScript orders integer-index-like keys numerically
before string keys, which violates the defined UTF-16 ordering.

Examples that must produce the listed canonical bytes:

```json
{
  "input": { "2": "two", "10": "ten", "a": "a" },
  "canonical": "{\"10\":\"ten\",\"2\":\"two\",\"a\":\"a\"}"
}
```

```json
{
  "input": { "b": 1, "a": { "d": 4, "c": 3 } },
  "canonical": "{\"a\":{\"c\":3,\"d\":4},\"b\":1}"
}
```

## 4. Ingestion boundary

Schema validators receiving already-parsed objects remain defensive, but the documented byte
ingestion path is strict:

```text
parseManifestJson(text)
parseLockfileJson(text)
```

Both reject duplicate keys. The parser never silently merges duplicate object members. This
is required because approval digests identify canonical semantics, not last-wins parser
behavior.

## 5. DNS and egress boundaries

The manifest grammar accepts fully qualified DNS host names, not IP literals.

Rejected examples include:

```text
127.0.0.1
10.0.0.1
169.254.169.254
::1
1.2.3.4
999.999.999.999
```

Egress entries must preserve the source `host:port` text after validation. A noncanonical
port spelling such as `0443` is rejected rather than normalized to `443`, because changing
the value would violate the no-repair rule and could alter byte identity semantics.

## 6. Boundary ownership

The RPC validator returns a deeply frozen clone. It does not freeze the caller's original
`params`, `result`, or `event.data` values. Input mutation is not validation behavior.

RPC payload rules:

- `params` must be a plain object or dense array.
- `result` may be any JSON-safe value, including `null` and scalars.
- `event.data` may be any JSON-safe value, including `null` and scalars.

RPC diagnostic rules:

- Local validator failures use `E_SCHEMA_INVALID` at stage `rpc`.
- Peer error frames may carry `E_PROTOCOL_INVALID`; that code is not produced by the local
  frame validator.
- Diagnostic messages reject absolute host paths and line-break injection. Specific
  environment/secret sanitization remains the responsibility of the diagnostic producer and is
  not implemented by this schema layer.

## 6.5 Static audit invariants

The static audit (`docs/static-audit-spec.md`) is analysis only. Its invariants:

- Entry integrity precedes any lexical analysis.
- Findings are raised on source positions, never on string, template, or comment text,
  with the single documented `SA-NATIVE-ADDON` exception.
- Block-severity findings fail the audit run; there is no warning-only severity in
  `membrane.v1`.
- The classifier can only demand a stronger tier than declared; it never promotes.
- Audit code never executes audited bytes (guarded by `INV-AUDIT-002`).

These invariants do not claim capability enforcement, guest confinement, isolation, tier
enforcement, or host support.

## 6.6 Guest SDK invariants

The `INV-SDK-*` rows define the analysis-layer contracts for the guest SDK payload schemas of
`docs/guest-sdk-core.md` (`src/membrane/sdk/`): frame validation in both directions, the
`SchemaError`-at-`sdk` versus frozen wire-code layering, denial durability, atomic tool
registration, epoch-scoped cancellation, egress-allowlist pre-validation, UI frame validation,
and KV scoping and budgets. They are payload-schema contracts only.

These invariants do not claim or implement a guest runtime, an isolation kernel, capability
enforcement, confinement of any tier, or host support. Passing SDK validation means a payload
is well-formed for the boundary, and nothing more.

## 6.7 Host policy invariants

The `INV-POL-*` rows define the analysis-layer contracts for the Phase D host policy
components of `docs/membrane-roadmap.md` §4 (Capability Policy Engine, Tool Namespace Guard,
Disposer Arena, Circuit Breaker, UI Frame Sanitizer, Phantom Secret Proxy, and Egress
Firewall): structured decision records with stable `decisionId`s, the approved
manifest+lockfile as the only scope source, reserved-name and ownership denials,
deterministic epoch-scoped disposer sweeps, fail-closed circuit-breaker behavior,
synchronous UI frame limit enforcement, secret placeholder substitution only at the host
egress boundary, and allowlist-only egress matching with no IO in the pure layer. They are
pure-layer contracts only.

These invariants do not claim or implement a guest runtime, an isolation kernel, capability
enforcement beyond the tested pure layer, confinement of any tier, tier enforcement, or host
support. Passing a policy-schema test means a decision record or match is well-formed for the
boundary, and nothing more.

## 6.8 Host-adapter invariants

The Phase F host-adapter contract is frozen separately in `docs/host-adapter-spec.md` as
`INV-HOST-001..010`. Those invariants cover the public pi surface, wrapper-owned adapter
inputs, persistent kernel sessions, policy-before-effect ordering, tool/event/UI mediation,
egress/secrets, disposal, and public-API-only adapter composition. They are implementation
requirements, not evidence: no Phase F runtime case passes until its real host harness does.

## 7. Invalid test evidence

The following are not passes:

- A negative test that only asserts a throw.
- A schema exit path that returns `null`, `undefined`, partial data, or a typed error without
  `code` and `stage`.
- A test that deletes an assertion to accommodate a parser or canonicalizer regression.
- A "not-run" or "unsupported" status presented as a pass.

## 8. Explicit non-claims

This document does not implement or prove:

- Runtime capability policy.
- Guest isolation of any tier.
- Network egress enforcement.
- Secret material handling.
- UI sanitization beyond schema-level value rules.
- OS sandboxing.
- Host or platform support.

It defines required validator contracts only.
