# Guest SDK core specification

- Status: Frozen for implementation slice `feat/guest-sdk-core`
- Date: 2026-12-10
- Companion documents: `docs/capability-rpc-wire-spec.md`, `docs/capability-manifest-spec.md`,
  `docs/capability-lock-format.md`, `docs/declarative-ui-spec.md`,
  `docs/guest-sdk-pi.md`, `docs/guest-sdk-cordis.md`

## 1. Purpose and boundary

This document defines the guest-side vocabulary: the payload schemas a guest builds for the
frozen RPC methods, and the rules those payloads must obey. It is the contract for
`src/membrane/sdk/`. It implements no transport, no kernel, no host adapter, and no runtime
policy enforcement.

Rules that govern every payload in this document:

1. Every crossing is a frame validated by `validateFrame` in both directions. Functions,
   host object references, module handles, timers, streams, and any non-JSON value cannot
   cross the boundary. The guest never receives or constructs a real host object.
2. The wire method namespace of `membrane.v1` is frozen. This document **adds no methods**.
   All SDK APIs are payload schemas over the existing methods:

   ```text
   capability.request    capability requests and decisions
   tool.register         tool registration batches
   tool.call             host-side tool invocation (host->guest direction uses events)
   event.subscribe       hook subscriptions; host->guest events including abort
   ui.commit_frame        declarative UI frames (see docs/declarative-ui-spec.md)
   manifest.validate     reserved, deferred, rejected at mount until implemented
   tier2.consent         Tier 2 consent flow (later phase; payload unused here)
   tier2.process.start   Tier 2 process start (later phase; payload unused here)
   ```

3. Error codes come only from the frozen wire taxonomy. SDK-local validation failures use the
   `SchemaError` shape at stage `sdk` — they are validator diagnostics, not wire error codes,
   and must never be sent as `error` frames. Denials are durable: `E_CAP_DENIED` means
   structurally valid and permanently denied by approved policy; a guest cannot reinterpret
   it as retryable, and a validation failure is never a denial.
4. Cancellation is a host-published event (`rpc.abort`), not a new method. Event types follow
   the wire §4 grammar and are not methods, so no schema version bump is needed.
5. Everything the guest requests must already be inside the approved manifest + lockfile
   scope. There is no dynamic capability escalation path: a request outside approved scope
   is denied, never negotiated.

## 2. Capability request (`capability.request`)

Request params:

```json
{
  "capability": "net",
  "target": "api.example.com:443",
  "pluginId": "working-activity",
  "instanceEpoch": 1
}
```

| Field           | Rules                                                                                         |
| --------------- | --------------------------------------------------------------------------------------------- |
| `capability`    | One of the closed group names: `tools`, `hooks`, `ui`, `fs`, `net`, `secrets`, `kv`, `limits` |
| `target`        | Grammar depends on the capability group (egress `host:port`, scope token, tool name)          |
| `pluginId`      | Must equal the mounted manifest `pluginId`                                                    |
| `instanceEpoch` | Positive integer; the current live epoch of the requesting instance                           |

Response result (approved):

```json
{
  "decision": "granted",
  "decisionId": "dec-0000000000000001",
  "scope": "net.egress api.example.com:443"
}
```

Denied response is an `error` frame with code `E_CAP_DENIED` and a sanitized message naming
the capability only. The denial is recorded as a capability decision with a stable
`decisionId` that flows into `capabilityDecisionIds` of the evidence report.

## 3. Tool registration batch (`tool.register`)

Registration is a **batch**: the whole `params.registrations` array is validated before any
registration commits. A single invalid entry aborts the batch with zero registrations
committed — atomic all-or-nothing, never partial.

```json
{
  "registrations": [
    {
      "name": "activity_status",
      "description": "bounded constant text",
      "parameters": { "type": "object", "additionalProperties": false, "properties": {} },
      "pluginId": "working-activity",
      "instanceEpoch": 1
    }
  ]
}
```

Batch rules:

- Tool names match `^[a-z][a-z0-9_]{0,63}$` and are unique within the batch.
- Reserved names `host`, `membrane`, `system`, `admin` are rejected with `E_RESERVED_TOOL`
  (wire code) because the registration is denied by policy, not malformed.
- `name` must be inside the manifest `tools.register` allowlist; a name outside it is
  `E_CAP_DENIED`.
- `description` is a single-line bounded string (1..1024 bytes, no line breaks).
- `parameters` must be a plain JSON Schema subset object (plain JSON data only; no functions).
- Boot order is deterministic: registrations are sorted by `name` before commit, so two
  batches with the same set commit in the same order. The committed set is exposed read-only.

## 4. Fetch proxy (host-provided `fetch` tool invoked via `tool.call`; no method added)

> Reconciliation note (ADR 0008, decisions 1 and 2): over the kernel harness, guest-initiated
> fetch is the `net.fetch` envelope method — a harness detail, not a `membrane.v1` wire
> method — whose params are this same fetch request schema and whose enforcement point is the
> host egress firewall (the pure `assertEgressAllowed` match described here is a pre-check
> only, never an enforcement point). Over a `membrane.v1` host it remains the host-provided
> `fetch` tool via `tool.call` described in this section. The frozen `RPC_METHODS` surface is
> unchanged. The kernel-mediated method allowlist is `GET`, `HEAD`, `POST`; the six-method
> vocabulary below is the `membrane.v1`-side model. Body bounds are the shared kernel-envelope
> budget: `MAX_KERNEL_FETCH_BODY_BYTES` = 63488 UTF-8 bytes (the frozen 65536-byte
> `MAX_KERNEL_PAYLOAD_BYTES` minus the validated frame overhead), for the request body and the
> response body alike.

The guest never opens a socket. It calls the host-provided `fetch` builtin through the frozen
`tool.call` method with the request payload below as `params`; the host validates the payload
against the approved `net.egress` allowlist and performs the connection in a later phase.
Calling `fetch` without an approved egress entry yields `E_CAP_DENIED` before any request is
emitted. There is no network IO in this phase.

Request payload fields:

| Field       | Rules                                                                                                                                                                                                 |
| ----------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `url`       | Absolute `https://` URL; host must match an approved `net.egress` entry's DNS host and port exactly; IP literals and private ranges are denied (`allowPrivateIps` is always `false` in `membrane.v1`) |
| `method`    | Closed enum `GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `HEAD`                                                                                                                                           |
| `headers`   | Record of `name` -> bounded string; header names `^[A-Za-z0-9-]{1,64}$`; the host injects `secrets.proxyHeaders` at the egress boundary, never into the guest                                         |
| `body`      | Optional string, bounded by the shared `net.fetch` budget (63488 UTF-8 bytes; ADR 0008 decision 2)                                                                                                    |
| `timeoutMs` | Integer 1..60000, must be <= manifest `limits.callTimeoutMs`                                                                                                                                          |

Response payload (host->guest): `{ "status": 100..599, "headers": {...allowlisted...}, "body": string <= 63488 bytes (shared `net.fetch` budget; ADR 0008 decision 2), "decisionId": string }`.

## 5. Virtual filesystem (payload schema; no disk IO in this phase)

Operations: closed set `readFile`, `writeFile`, `stat`, `mkdir`, `delete`.

Each operation payload:

```json
{ "op": "readFile", "scope": "$WORKSPACE", "path": "src/index.mjs", "instanceEpoch": 1 }
```

- `scope` is exactly `$WORKSPACE` or `$STATE`, and must be inside the manifest `fs.read` /
  `fs.write` arrays as appropriate; otherwise `E_CAP_DENIED`.
- `path` is a relative POSIX path with the same segment rules as manifest `entry` (no `..`,
  no absolute, no backslash, no control characters). Leading `./` is rejected, not normalized.
- Results are bounded plain data (`stat` returns size/mtime fields; `readFile` returns at
  most 1 MiB of UTF-8 text). Writes are capped by a per-epoch byte budget derived from the
  manifest `limits` group in a later phase; in this phase the budget field is validated but
  no quota is enforced at runtime.

## 6. KV storage (payload schema; in-memory fake in this phase)

Operations: closed set `get`, `set`, `delete`, `list`.

```json
{ "op": "set", "key": "prefs.theme", "value": "dark", "instanceEpoch": 1 }
```

- `key` matches `^[a-z0-9][a-z0-9._-]{0,127}$`; `list` takes an optional `prefix` with the same grammar.
- `set` value is JSON-safe data; the running total of stored bytes per plugin instance must
  not exceed manifest `kv.maxBytes`; an over-budget write yields `E_RATE_LIMITED` (budget
  accounting, not a denial).
- Keys are scoped by `pluginId` + `instanceEpoch`; one instance can never read another's keys.
  Cross-epoch access yields `E_CAP_DENIED`.

## 7. Cancellation (`rpc.abort` host-published event)

Host publishes:

```json
{
  "frame": "membrane.v1",
  "type": "event",
  "id": "r-0000000000000001",
  "event": {
    "type": "rpc.abort",
    "data": {
      "requestId": "r-0123456789abcdef",
      "reason": "instance_epoch_swept",
      "instanceEpoch": 2
    }
  }
}
```

- `requestId` must reference an in-flight request of the same `pluginId` + `instanceEpoch`;
  aborting another instance's request is `E_CAP_DENIED`-equivalent and never delivered.
- The SDK marks the target request cancelled only after the host acknowledges the abort
  event with a valid response frame. If delivery or acknowledgement fails, the target
  request stays pending and the abort may be retried; a failed abort never poisons the
  in-flight request.
- A guest may request cancellation of its own in-flight call via the payload of `tool.call`
  `cancelFor` field (bounded, same epoch); the host answers with the terminal frame.
- A trapped or swept instance's pending requests end with `E_TRAP_DESTROYED` /
  `E_GUEST_QUARANTINED`; a destroyed instance is never resumed.

## 8. Console capture

```json
{ "level": "info", "message": "build ok", "pluginId": "working-activity", "instanceEpoch": 1 }
```

- `level` is the closed enum `debug`, `log`, `info`, `warn`, `error`.
- `message` is a non-empty string of at most 1024 bytes, no line breaks, no absolute host
  paths (same sanitization rules as RPC error messages).
- The guest never receives a raw terminal writer. Captured entries are host-side records,
  sanitized at capture, quota-counted per epoch.

## 9. UI frame commit (`ui.commit_frame`)

Params are exactly the declarative tree from `docs/declarative-ui-spec.md` §3 plus envelope
fields:

```json
{
  "slot": "statusline",
  "revision": 1,
  "nodes": [{ "kind": "text", "text": "build ok", "style": ["bold"] }]
}
```

- `slot` must be inside the manifest `ui.slots` enum (`statusline`, `widget`, `panel`, `notification`).
- Node kinds and styles are the closed enums from the UI spec; `text` rejects control
  characters and escapes.
- Quotas: frame payload bytes <= `ui.maxFrameBytes`; commits per slot per second <= `ui.maxHz`;
  `revision` must be strictly increasing per slot. Violations are `E_RATE_LIMITED` and the
  frame is dropped, never repaired.
- The response is a decision record `{ "decision": "committed" | "dropped", "decisionId": string, "reason"?: string }`.

## 10. Deterministic boot batch

Boot sequence (all in `membrane.v1` order):

1. `manifest.validate` is deferred and rejected at mount until implemented; boot does not call it.
2. Capability requests for declared groups are resolved against approved scope; denials are recorded, not fatal to boot unless a required capability is denied.
3. `event.subscribe` for declared hooks; subscription names must be inside the manifest `hooks.subscribe` enum (`session_start`, `session_end`, `tool_call`, `tool_result`, `install`, `unload`).
4. `tool.register` batch commits atomically (§3).
5. Optional initial `ui.commit_frame` for declared slots.

Determinism invariant: for the same approved manifest and the same declared inputs, the boot
batch commits the same registrations in the same sorted order, with the same decision IDs
pattern. Any step failing closed leaves no partial registration state.

## 11. Failure contract

- SDK validator failures: `SchemaError` shape `{ membrane: "schema-fail", code: "E_SCHEMA_INVALID", stage: "sdk", expected, actual }`. The `sdk` stage is a validator stage, not a wire code; SDK code never sends it as an `error` frame.
- Wire-visible denials use the frozen codes: `E_CAP_DENIED` (durable), `E_RESERVED_TOOL`, `E_TOOL_OWNERSHIP`, `E_BACKPRESSURE`, `E_RATE_LIMITED` (transient budget), `E_TRAP_DESTROYED`, `E_GUEST_QUARANTINED`.
- Denial stage. A wire denial carries a second, distinct label: `stage`, naming the emitting layer. The guest SDK layer emits `sdk`; `policy` is accepted for host policy surfaces (`docs/host-policy-spec.md` §10); `ui` is accepted for the host UI frame guard (`docs/declarative-ui-spec.md` §6). This section freezes the _code_ list above, not the stage list: the stage is a diagnostic label, and a new layer's stage is a code change plus that layer's own specification citing this one, never a silent widening of either list.
- A guest must never be able to turn a denial into a validation error or vice versa; the two
  shapes are distinct and tested.

## 12. Explicit non-claims

This specification does not implement or prove:

- Any transport, kernel, sandbox, or guest runtime.
- Capability enforcement at runtime; approvals are decided by later phases.
- Network, filesystem, or storage IO; the schemas are payloads only.
- Tool execution, hook firing, UI rendering, or quota enforcement in practice.
- Tier 0/1/2 runtime behavior or tier enforcement.
- DSH/Cordis or `dsh-Go` support; macOS; Web/TUI surfaces; production deployment.
- Host or platform support of any kind beyond the retained tested matrix.

The guest SDK vocabulary is the contract a future kernel and adapter must honor. Passing
validation means a payload is well-formed for the boundary, and nothing more.
