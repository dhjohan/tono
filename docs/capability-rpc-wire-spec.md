# Capability RPC wire specification

- Status: Frozen for implementation slice `feat/manifest-schema`
- Date: 2026-12-09
- Companion documents: `docs/capability-manifest-spec.md`, `docs/capability-lock-format.md`

## 1. Purpose and boundary

This document defines the Membrane frame: the only payload shape that may cross the
guest/host capability boundary. It defines syntax, the method namespace surface, and the
error taxonomy. It does not implement transport, isolation, or policy; those belong to later
phases.

The wire format is JSON-serializable data only. Functions, host object references, module
handles, descriptors, timers, streams, and any non-JSON value cannot be expressed in a frame.
A guest never receives a real Node.js object; the frame is the whole boundary vocabulary.

## 2. Frame envelope

Every frame carries:

```json
{
  "frame": "membrane.v1",
  "type": "request | response | error | event",
  "id": "r-0123456789abcdef"
}
```

| Field   | Rules                                             |
| ------- | ------------------------------------------------- |
| `frame` | Exactly `membrane.v1`                             |
| `type`  | Enum `request`, `response`, `error`, `event`      |
| `id`    | `^r-[0-9a-f]{16}$` — unique per in-flight request |

Each frame type has a **closed** field set. Cross-type fields are rejected: a `response`
carrying `params`, or an `event` carrying `result`, is a protocol violation, not a
tolerable extra.

| Type       | Required fields        | Optional fields | Forbidden fields                      |
| ---------- | ---------------------- | --------------- | ------------------------------------- |
| `request`  | `frame,type,id,method` | `params`        | `result`, `error`, `event`            |
| `response` | `frame,type,id,result` | none            | `method`, `params`, `error`, `event`  |
| `error`    | `frame,type,id,error`  | none            | `method`, `params`, `result`, `event` |
| `event`    | `frame,type,id,event`  | none            | `method`, `params`, `result`, `error` |

A frame is rejected by the local validator with `E_SCHEMA_INVALID` when its field set does not
match its `type` exactly. A peer may answer a protocol violation with an `error` frame whose
code is `E_PROTOCOL_INVALID`; those are distinct layers and must not be conflated. The sender's
frame type governs which payload key holds its data; there is no mixed frame.

Payload rules:

- `params` must be a plain object or a dense array, subject to the value rules in §3.
- `result` may be any JSON-safe value, including `null` and scalars.
- `event.data` may be any JSON-safe value, including `null` and scalars.

`validateFrame` returns a deeply frozen clone. It does not freeze or mutate the caller's
original `params`, `result`, or `event.data` value.

## 3. Value rules (applied recursively to `params`, `result`, `event.data`)

Rejected values:

- Functions, symbols, `undefined`, and `bigint`. A frame containing one of these where a
  payload is expected is malformed — but see the note below: a wire **encoder** may not
  emit non-JSON values, and the validator rejects them defensively if they appear.
- `NaN`, `Infinity`, `-Infinity`.
- Objects with a `__proto__`, `constructor`, or `prototype` own key, at any depth. This is
  prototype-pollution rejection at the boundary, not a lint rule.
- Objects with a prototype other than `Object.prototype` or `Array.prototype` (class
  instances, `Map`, `Set`, `Buffer`, sockets, streams, timers). This is the structural form
  of the rule that a host object cannot cross the boundary.
- Object keys containing C0 control characters (`\u0000`–`\u001F`).

Accepted values: `null`, booleans, finite numbers, strings, arrays, and plain objects.
Strings, including strings containing control characters, are passed through unmodified: the
wire layer never rewrites content. Sanitization is defined per channel (error messages §5,
UI frames in the UI specification), not here. The control-character rule applies to keys,
because keys are structural identifiers; the control-character rule for message _values_ is
stated per channel, not here.

## 4. Method namespaces

Method and event-type names are dotted, lowercase, two to four segments. Each segment
starts with a lowercase letter and continues with lowercase letters, digits, or underscores:

```text
^[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*){1,3}$
```

Frozen initial namespaces for `membrane.v1`. This list registers names, not capabilities:
implementing a method requires its policy, kernel, and adapter phases, and this document
grants no runtime.

```text
manifest.validate      Deferred: manifest validation is a local operation, not RPC
capability.request     Guest requests a capability; host answers from approved scopes
tool.register          Guest registers declared tools; host hashes them
tool.call              Host invokes a guest tool; guest invokes a permitted host tool
event.subscribe        Guest subscribes to declared hooks
ui.commit_frame         Guest submits one declarative UI frame
tier2.consent          Tier 2 explicit consent flow
tier2.process.start    Tier 2 external process start
```

Every listed method name must match the §4 dotted-lowercase grammar. An earlier draft listed
`ui.commitFrame` in camelCase, which the grammar itself forbids and the frame validator
rejects; that spelling was a defect and is corrected here to `ui.commit_frame`. This is a
defect fix in the frozen list, not a schema version bump: the grammar is unchanged.

Unknown methods are rejected with `E_SCHEMA_INVALID` by the frame validator
(`E_PROTOCOL_INVALID` is the code a peer sends back in an `error` frame, not the code the
local validator throws). New methods require a schema version bump; a frame naming an unknown
method never falls through to a default handler.

`manifest.validate` is reserved-but-deferred and rejected at mount time until implemented;
listing it reserves the name against guest-visible naming, it does not imply the method
exists.

## 5. Error frame and taxonomy

An `error` frame carries exactly `code` and `message`:

```json
{
  "frame": "membrane.v1",
  "type": "error",
  "id": "r-0123456789abcdef",
  "error": { "code": "E_CAP_DENIED", "message": "capability denied: net.egress" }
}
```

`message` must be a non-empty string, at most 256 characters, containing no line breaks, no
host absolute paths, and no environment or secret values. Sanitized means: a message may
name capability identifiers and schema conditions; it may not leak host state.

Frozen `membrane.v1` error codes:

| Code                   | Meaning                                                                   |
| ---------------------- | ------------------------------------------------------------------------- |
| `E_SCHEMA_INVALID`     | Input is malformed for its declared stage (manifest, lockfile, rpc)       |
| `E_INTEGRITY_MISMATCH` | Well-formed input disagrees with approved bytes (lock/digest)             |
| `E_CAP_DENIED`         | Capability not approved or not granted; a durable denial                  |
| `E_RESERVED_TOOL`      | Registration targeted a reserved or host-owned tool name                  |
| `E_TOOL_OWNERSHIP`     | Guest acted on a tool it does not own                                     |
| `E_BACKPRESSURE`       | Guest is over its frame/queue budget; transient                           |
| `E_RATE_LIMITED`       | Call exceeded its rate budget; transient                                  |
| `E_TRAP_DESTROYED`     | Guest instance trapped and destroyed, never resumed                       |
| `E_GUEST_QUARANTINED`  | Guest is quarantined after a policy violation; later requests fail closed |
| `E_PROTOCOL_INVALID`   | Frame syntax, method, or code violates this document                      |

The distinction this taxonomy enforces:

- **Denial is durable, not a validation error.** `E_CAP_DENIED` means "this request is
  structurally valid and permanently denied by policy". A guest must never be able to
  reinterpret a denial as `E_PROTOCOL_INVALID` (retryable after conforming) or vice versa.
- **Validation failure is the sender's fault.** `E_SCHEMA_INVALID` and `E_PROTOCOL_INVALID`
  mean the guest must fix its request; a conforming retry may succeed.
- **Transient throttle codes** (`E_BACKPRESSURE`, `E_RATE_LIMITED`) carry no trust signal;
  they are budget accounting, not policy.

Unknown codes are rejected. A new code is a schema version bump.

## 6. Event frames

```json
{
  "frame": "membrane.v1",
  "type": "event",
  "id": "r-0000000000000001",
  "event": { "type": "hook.tool_call", "data": { "toolName": "activity_status" } }
}
```

`event` carries exactly `type` and `data`. `type` names a host-published event and must match
the §4 grammar, so an event type such as `hook.tool_call` is valid; `data` is subject to §3.
Guest-published events are not a concept in `membrane.v1`: events flow host-to-guest, and a
guest declaring interest is `event.subscribe` traffic.

## 7. Failure contract

Frame validation failures use the schema-fail shape from the manifest specification, stage
`rpc`:

```json
{
  "membrane": "schema-fail",
  "code": "E_SCHEMA_INVALID",
  "stage": "rpc",
  "expected": "<expected condition>",
  "actual": "<actual condition>"
}
```

Note the layering: the schema-fail object is the **validator's diagnostic shape**, and an
`error` frame is the **wire's response shape**. A frame validator reports diagnostics in the
schema-fail shape; a remote peer's error arrives as an `error` frame. The two are distinct
messages and must not be conflated.

`validateFrame` must return owned data: the returned `params`, `result`, and `event.data`
values are deep clones and are frozen only in the returned frame. Validation is not permitted
to freeze or mutate caller-supplied data.

## 8. Explicit non-claims

This specification does not implement or prove:

- Any transport (pipe, socket, in-process channel).
- Any isolation kernel; the format is deliberately kernel-agnostic.
- Serialization-level defense against a malicious encoder; a hostile guest that can write
  bytes to the channel is a kernel problem, and this document's recursive value rules are
  the boundary vocabulary, not the confinement.
- Denial behavior itself; `E_CAP_DENIED` is defined, not produced, here.

Frame validation is necessary and not sufficient. It rejects malformed and non-serializable
input at the seam; it does not make an in-process guest safe.
