# Declarative UI specification

- Status: Frozen for implementation slice `feat/static-audit`
- Date: 2026-12-10
- Governing decision: `docs/adr/0002-capability-membrane.md` (decision 6)
- Companion documents: `docs/capability-manifest-spec.md`,
  `docs/capability-rpc-wire-spec.md`, `docs/static-audit-spec.md`

## 1. Purpose and boundary

This document defines the declarative frame contract a Tier 1 guest commits to a host. It is
the Phase B document deliverable that Phase D's UI Frame Sanitizer validates against. It is
a contract, not an implementation: no renderer, host bridge, or sanitizer exists in this
phase.

The core rule from ADR 0002:

> A Tier 1 guest emits validated declarative frames. It never receives a raw terminal
> writer, terminal handle, host DOM object, or React ref.

## 2. Frame envelope

A frame is JSON-serializable data that crosses the capability RPC boundary, subject to the
RPC wire rules (`validateFrame`). Frames are values, not host objects.

```json
{
  "frame": "membrane.v1",
  "type": "request",
  "id": "r-0123456789abcdef",
  "method": "ui.commit_frame",
  "params": {
    "slot": "statusline",
    "revision": 1,
    "nodes": [{ "kind": "text", "text": "build ok", "style": ["bold"] }]
  }
}
```

The `data` payload is the declarative tree in §3. Frame-level validation (envelope, method,
payload rules) belongs to the RPC schema; node-tree validation belongs to this document and
is implemented in Phase D.

Wire-format note: frames travel as the `ui.commit_frame` request method already present in
the frozen RPC method namespace, with the payload in §3 as `params`. No wire-spec change is
required for Tier 0/1 admission; the contract in this document is the node-tree and quota
validation the host performs on `params`. Nothing here amends
`docs/capability-rpc-wire-spec.md`.

## 3. Declarative tree

Closed node kinds:

| Kind     | Fields                  | Rules                                                                                                           |
| -------- | ----------------------- | --------------------------------------------------------------------------------------------------------------- |
| `text`   | `text`, `style`         | `text` 1..4096 bytes, no control characters; `style` closed enum                                                |
| `label`  | `labelKey`, `values`    | `labelKey` 1..64 lowercase-dot segments; `values` plain JSON record with recursively sanitized strings and keys |
| `list`   | `items`, `maxItems`     | dense array of `text` nodes; `maxItems` 1..64                                                                   |
| `group`  | `children`, `direction` | dense array of nodes; `direction` `row` or `column`                                                             |
| `spacer` | `size`                  | integer 1..64 (declarative units)                                                                               |

Closed style enum:

```text
bold, dim, italic, underline, inverse, warn, ok, bad
```

`text` and every string or record key inside `label.values` may not contain C0/C1
controls (including ESC, OSC, and DCS), line separators, bidi overrides/isolates, or
invisible formatting characters. A frame containing any of those is rejected before
rendering: normalization, stripping, and rewriting are not permitted on the host path.

Slot names come from the manifest `ui` group (`statusline`, `widget`, `panel`,
`notification`) and may not be invented by a frame.

## 4. Quotas and ordering

Manifest declarations are ceilings, enforced synchronously on the host path by Phase D.
Before the first deep clone, raw input is bounded to 32 nesting levels, 256 items per
array, 2048 total JSON values, and 65536 aggregate UTF-8 string bytes. Exceeding a
preflight bound is a structural validation failure, never an allocation-heavy quota
bypass. The committed-frame quotas are:

- `ui.maxFrameBytes` — committed frame payload bound (manifest grammar `1..65536`).
- `ui.maxHz` — commits per second per slot (manifest grammar `1..10`).

Ordering rules:

- Each frame carries a monotonic per-slot `revision`; a non-increasing revision is dropped
  and counted as a quota violation.
- A dropped frame is a drop event, never a retry that bypasses the quota.
- Late frames beyond the host render deadline are dropped whole; there is no partial render.

## 5. Lifecycle

- **Commit**: the guest calls `ui.commit_frame`; the host validates the tree, applies
  quotas, renders, and emits `ui_frame_commit` or `ui_frame_drop` traces.
- **Install**: the slot is reserved at adapter readiness from the approved manifest; a
  guest cannot claim a slot it did not declare.
- **Unload**: frames for an unloaded plugin/instance epoch are dropped; a reload must
  re-declare and re-approve.
- **Disposal**: no frame outlives its guest instance epoch.

## 6. Failure contract

Frame validation failures use the RPC diagnostics shape at stage `ui`:

```text
E_SCHEMA_INVALID   stage ui   unknown node kind, unknown style, closed-set violation
E_SCHEMA_INVALID   stage ui   control characters or escapes in text
E_RATE_LIMITED     stage ui   byte, rate, or revision violation (dropped, never repaired)
```

A dropped frame is recorded as `ui_frame_drop` with the slot, the reason class, and the
instance epoch. No frame content beyond sanitized size counts is retained in evidence.

## 7. Sanitization boundary

- Only the SGR style tokens in the closed enum are representable; no other terminal escape
  can be expressed in a tree.
- The host renders through its own writer; the guest never receives a handle, stream, or
  ref.
- Over-frequency and oversized frames are dropped, quota-counted, and optionally strike the
  circuit breaker (Phase D). Flooding degrades the sender, not the host renderer.

## 8. Explicit non-claims

This specification does not implement or prove:

- A renderer, bridge, sanitizer, or quota enforcer.
- Tier 1 UI safety in practice; no host renders frames today.
- pi TUI, DSH Web/TUI, or any other surface support.
- Interactive input handling from the guest side.
- Host or platform support of any kind.

It defines the frame vocabulary and validation contract only.
