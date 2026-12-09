# Capability manifest specification

- Status: Frozen for implementation slice `feat/manifest-schema`
- Date: 2026-12-09
- Schema version: `membrane.v1`
- Companion documents: `docs/capability-lock-format.md`, `docs/capability-rpc-wire-spec.md`

## 1. Purpose and boundary

A capability manifest declares what a guest **asks for**. It is not approval, and it is not
proof of runtime confinement.

Three documents govern a guest mount, in order:

1. This manifest: what the guest declares.
2. The lockfile (`docs/capability-lock-format.md`): what a user has approved.
3. The RPC wire format (`docs/capability-rpc-wire-spec.md`): what may cross the boundary at
   runtime.

A manifest that validates is merely well-formed. It grants nothing. Runtime enforcement is
implemented in later phases and is not claimed here.

## 2. Canonical form

The manifest file is JSON. Canonical bytes are the JSON object serialized with keys sorted by
UTF-16 code unit, no whitespace, and no field reordering permitted to change meaning. The
canonical bytes are hashed for `manifestSha256` in the lockfile; see
`docs/capability-lock-format.md`. Formatting differences that canonicalize to the same bytes
do not change approval.

Byte ingestion is strict. `parseManifestJson` and `parseLockfileJson` reject duplicate JSON
keys at any depth before schema validation; a manifest or lockfile with duplicate members is
never merged and never silently resolved to last-wins. `docs/capability-schema-invariants.md`
records these invariants as executable requirements.

## 3. Top-level fields

The top-level key set is closed. An unknown key is rejected with `E_SCHEMA_INVALID`, stage
`manifest`. There is no forward-compatible "ignore unknown fields" behavior.

| Field           | Type   | Required | Rules                                          |
| --------------- | ------ | -------: | ---------------------------------------------- |
| `schema`        | string |      yes | Exactly `membrane.v1`                          |
| `pluginId`      | string |      yes | Identifier grammar (§4)                        |
| `version`       | string |      yes | Strict semver (§4)                             |
| `tier`          | number |      yes | Enum `0`, `1`, `2`                             |
| `entry`         | string |      yes | Relative POSIX entry path (§4)                 |
| `entrySha256`   | string |      yes | Lowercase SHA-256 hex digest (§4)              |
| `hostContracts` | record |      yes | At least one supported key (§4)                |
| `capabilities`  | record |       no | Capability groups (§5); absent means no grants |

### 3.1 `schema`

Exactly the string `membrane.v1`. Any other value, including `membrane.v2` or
`membrane.v1.0`, is rejected. Schema evolution requires a version bump and a new document.

### 3.2 `pluginId`

```text
^[a-z][a-z0-9-]{0,62}$
```

Lowercase ASCII only, 1–63 characters, first character a letter, and no trailing hyphen. The
identifier is guest identity in the lockfile and in traces.

### 3.3 `version`

Strict semver, no `v` prefix, no ranges. The canonical semver grammar applies:

```text
^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)
 (?:-((?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*))*))?
 (?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$
```

Ranges and wildcards are illegal in `version`. Ranges appear only in `hostContracts`
(§4.5). This separation exists so that a manifest names exactly one artifact, while host
contract compatibility may be expressed as a range.

### 3.4 `tier`

| Tier | Meaning                | Confinement contract                           |
| ---- | ---------------------- | ---------------------------------------------- |
| 0    | Logic, tools, hooks    | Capability membrane (later phase)              |
| 1    | Host-safe custom UI    | Capability membrane plus declarative UI bridge |
| 2    | OS/native-bound plugin | External OS-sandboxed subprocess (later phase) |

`tier` is an integer. String values such as `"1"` are rejected. The tier field is a declared
intent; it grants no isolation by itself.

### 3.5 `entry`

A relative POSIX path to the guest entry module inside the plugin root:

```text
^(?:[A-Za-z0-9._-]+/)*[A-Za-z0-9._-]+\.(?:mjs|cjs)$
```

In addition, every path segment is checked and the path is rejected if it:

- is absolute (`/` prefix), a Windows path (`X:` prefix), or UNC (`\\`);
- contains a `..` or `.` segment, including a leading `./`;
- contains an empty segment (`//`, leading `/`, trailing `/`);
- contains a backslash;
- contains NUL or control characters;
- or fails the regex above.

Leading `./` is rejected rather than normalized: the manifest is never rewritten to make it
validate. A host resolving `dist/bundle.mjs` is resolving a plain relative path.

### 3.6 `entrySha256`

```text
^[0-9a-f]{64}$
```

Lowercase hexadecimal SHA-256 digest of the entry file bytes. Uppercase, mixed case, or short
digests are rejected. A manifest and its lockfile entry must agree on this digest; a mismatch
is `E_INTEGRITY_MISMATCH`.

### 3.7 `hostContracts`

A record with at least one key from the closed set:

```text
piExtensionApi
dshStd
```

Each value is a supported semver **range** (§4). Unknown keys are rejected, so a manifest
cannot invent a host contract. A host adapter evaluates the range against its own supported
contract version at launch time; the manifest schema does not resolve ranges itself.

The manifest naming at least one host contract is required. A host-agnostic guest cannot
mount: each host has an independent adapter, and compatibility must be declared per host.

### 3.8 `capabilities`

A record whose keys must come from the closed set of capability groups:

```text
tools, hooks, ui, fs, net, secrets, kv, limits
```

Rules:

- An absent `capabilities` key and an empty `capabilities` object are both valid and mean
  exactly the same thing: the guest requests nothing.
- An absent group is the same as no capability in that group.
- An empty array or an explicit `false` allow-flag is the same as no capability.
- Unknown groups and unknown keys inside a group are rejected; they are never ignored. This
  is the default-deny posture of the schema: a guest cannot smuggle a request into an
  unrecognized slot.

## 4. Shared value grammars

| Grammar   | Pattern                                                                             |
| --------- | ----------------------------------------------------------------------------------- |
| Digest    | `^[0-9a-f]{64}$`                                                                    |
| Tool name | `^[a-z][a-z0-9_]{0,63}$`                                                            |
| DNS host  | `^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?)*$` |
| Port      | `1..65535` as an integer                                                            |

Semver **range** grammar (host contract values only):

```text
^(\^|~|>=)?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)
 (?:-((?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*))*))?$
```

Range restrictions:

- Only `exact`, `^`, `~`, `>=` operators. No `||` unions, no wildcards (`*`, `x`), no `<`
  upper bounds, no spaces.
- Prerelease ranges are allowed only in exact pins, to avoid an empty resolved set.

DNS host grammar notes:

- ASCII lowercase; labels are lowercase letters, digits, hyphens; no leading/trailing hyphen
  in a label.
- A host without a dot (`localhost`, single-label names) is rejected. Internal services are
  addressed explicitly in a later phase, not silently accepted here.
- IP literals, IPv6 literals, underscores, unicode, and trailing dots are rejected.
- A purely numeric dotted host such as `1.2.3.4` is an IPv4 literal in IPv4 form and is
  rejected. A malformed numeric host such as `999.999.999.999` is rejected rather than
  accepted as a numeric-looking DNS name.
- Validation does not correct, lowercase, normalize, or otherwise rewrite the source host.

## 5. Capability groups

### 5.1 `tools`

```json
{
  "register": ["activity_status"],
  "allowOverrideBuiltins": false
}
```

| Key                     | Type             | Rules                                              |
| ----------------------- | ---------------- | -------------------------------------------------- |
| `register`              | array of strings | Tool name grammar; unique; reserved names rejected |
| `allowOverrideBuiltins` | boolean          | Only `false` is valid; `true` is rejected          |

Reserved tool names: `host`, `membrane`, `system`, `admin`. A guest tool must not shadow a
reserved name even if the host does not currently define a tool by that name. Runtime
protection against host-builtin shadowing is the Phase D Tool Namespace Guard; this schema
rejects only the obviously reserved names.

`allowOverrideBuiltins: true` is rejected in `membrane.v1`. Overriding a host built-in tool
is a preemption threat. If authorized override ever becomes a requirement, it requires a
schema version bump, lock approval, and static audit — never a silent v1 flag.

### 5.2 `hooks`

```json
{
  "subscribe": ["session_start", "tool_call"],
  "canMutateToolArgs": false,
  "canBlockToolCall": false
}
```

| Key                 | Type             | Rules                                     |
| ------------------- | ---------------- | ----------------------------------------- |
| `subscribe`         | array of strings | Closed enum below; unique entries         |
| `canMutateToolArgs` | boolean          | Only `false` is valid; `true` is rejected |
| `canBlockToolCall`  | boolean          | Boolean; default `false`                  |

Closed hook enum:

```text
session_start, session_end, tool_call, tool_result, install, unload
```

`canMutateToolArgs: true` is rejected in `membrane.v1`. Mutating tool arguments is the exact
side channel the threat model forbids for unapproved code; mutation may only be re-enabled
through a schema version bump with explicit approval and audit.

`canBlockToolCall` may be declared `true`: blocking a tool call is a legitimate guarded
behavior. Declaration is a request. The Capability Policy Engine still decides per call, and
the capability is approved only when the lockfile digest covers it.

### 5.3 `ui`

```json
{
  "slots": ["statusline"],
  "maxFrameBytes": 16384,
  "maxHz": 4
}
```

| Key             | Type    | Rules                     |
| --------------- | ------- | ------------------------- |
| `slots`         | array   | Closed enum below; unique |
| `maxFrameBytes` | integer | `1..65536`                |
| `maxHz`         | integer | `1..10`                   |

Closed slot enum:

```text
statusline, widget, panel, notification
```

Frames are declarative data validated and rendered by the host. A guest never receives a raw
terminal writer; escape-sequence injection is the threat this group exists to bound.

### 5.4 `fs`

```json
{
  "read": ["$WORKSPACE"],
  "write": []
}
```

| Key     | Type  | Rules                                             |
| ------- | ----- | ------------------------------------------------- |
| `read`  | array | Scope tokens only (§4 grammar note below); unique |
| `write` | array | Scope tokens only; unique                         |

Scope tokens are exactly `$WORKSPACE` and `$STATE`. No raw paths, relative paths, globs, or
`~` are expressible in `membrane.v1`: a path string cannot be validated for safety without
the host's mount layout, so the schema admits only two resolved-by-the-host tokens. An empty
array means no granted scope of that kind.

### 5.5 `net`

```json
{
  "egress": ["api.example.com:443"],
  "allowPrivateIps": false
}
```

| Key               | Type    | Rules                                                  |
| ----------------- | ------- | ------------------------------------------------------ |
| `egress`          | array   | `host:port`; DNS host grammar; port `1..65535`; unique |
| `allowPrivateIps` | boolean | Only `false` is valid; `true` is rejected              |

`allowPrivateIps: true` is rejected in `membrane.v1`. Egress to private address space is a
pivot primitive; the Egress Firewall resolves and denies private destinations regardless of
declaration, and this schema will not encode the intent to bypass it.

### 5.6 `secrets`

```json
{
  "proxyHeaders": [
    { "host": "api.example.com", "header": "Authorization", "secretRef": "EXAMPLE_TOKEN" }
  ]
}
```

| Key            | Type  | Rules                                           |
| -------------- | ----- | ----------------------------------------------- |
| `proxyHeaders` | array | Entry record below; unique by `host` + `header` |

Each entry has exactly these keys:

| Key         | Type   | Rules                                           |
| ----------- | ------ | ----------------------------------------------- |
| `host`      | string | DNS host grammar (must contain a dot)           |
| `header`    | string | `^[A-Za-z0-9-]{1,64}$`; no colon, no whitespace |
| `secretRef` | string | `^[A-Z][A-Z0-9_]{0,63}$`                        |

There is no `value`, `token`, `credential`, or `password` key, so a literal secret cannot be
expressed in a manifest. `secretRef` is a symbolic reference to a host-held secret that is
injected only at the host egress boundary by the Phantom Secret Proxy. The host never hands
the guest the secret material.

### 5.7 `kv`

```json
{ "maxBytes": 1048576 }
```

| Key        | Type    | Rules         |
| ---------- | ------- | ------------- |
| `maxBytes` | integer | `1..16777216` |

### 5.8 `limits`

```json
{
  "memoryBytes": 33554432,
  "initTimeoutMs": 500,
  "callTimeoutMs": 5000,
  "fuelPerCall": 50000000,
  "maxInflightHostCalls": 16
}
```

| Key                    | Type    | Rules           |
| ---------------------- | ------- | --------------- |
| `memoryBytes`          | integer | `1..536870912`  |
| `initTimeoutMs`        | integer | `1..10000`      |
| `callTimeoutMs`        | integer | `1..60000`      |
| `fuelPerCall`          | integer | `1..1000000000` |
| `maxInflightHostCalls` | integer | `1..64`         |

All limits are finite integers. `NaN`, `Infinity`, non-integers, and out-of-range values are
rejected. Limits are declared ceilings; the kernel enforces them outside guest control in a
later phase, and a declaration here does not itself confine anything.

## 6. Failure contract

All manifest failures are structured schema failures:

```json
{
  "membrane": "schema-fail",
  "code": "E_SCHEMA_INVALID",
  "stage": "manifest",
  "expected": "<expected condition>",
  "actual": "<actual condition>"
}
```

Validators never repair input, never drop unknown fields, and never coerce types. A manifest
that fails validation produces a structured failure and nothing else. A validated value also
preserves the source string for fields that remain strings; for example a valid egress entry
is returned as the exact accepted `host:port` text, not a reconstructed canonical spelling.

## 7. Examples

### 7.1 Minimal Tier 0 manifest (no capabilities)

```json
{
  "schema": "membrane.v1",
  "pluginId": "hello-logic",
  "version": "0.1.0",
  "tier": 0,
  "entry": "dist/bundle.mjs",
  "entrySha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "hostContracts": { "piExtensionApi": "^1.1.0" },
  "capabilities": {}
}
```

### 7.2 Tier 1 manifest with bounded grants

```json
{
  "schema": "membrane.v1",
  "pluginId": "working-activity",
  "version": "1.4.0",
  "tier": 1,
  "entry": "dist/bundle.mjs",
  "entrySha256": "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
  "hostContracts": { "piExtensionApi": "^1.1.0" },
  "capabilities": {
    "tools": { "register": ["activity_status"], "allowOverrideBuiltins": false },
    "hooks": {
      "subscribe": ["session_start", "tool_call", "tool_result"],
      "canMutateToolArgs": false,
      "canBlockToolCall": true
    },
    "ui": { "slots": ["statusline"], "maxFrameBytes": 16384, "maxHz": 4 },
    "fs": { "read": ["$WORKSPACE"], "write": [] },
    "net": { "egress": ["api.example.com:443"], "allowPrivateIps": false },
    "secrets": {
      "proxyHeaders": [
        { "host": "api.example.com", "header": "Authorization", "secretRef": "EXAMPLE_TOKEN" }
      ]
    },
    "kv": { "maxBytes": 1048576 },
    "limits": {
      "memoryBytes": 33554432,
      "initTimeoutMs": 500,
      "callTimeoutMs": 5000,
      "fuelPerCall": 50000000,
      "maxInflightHostCalls": 16
    }
  }
}
```

Note that Tier 2 plugins use the identical schema. The tier changes the confinement contract
and the approval flow; it does not add or remove manifest fields.

## 8. Explicit non-claims

This specification does not implement or prove:

- Capability enforcement.
- Guest isolation of any tier.
- Static analysis of guest bundles.
- Tier classification.
- Host support of any kind.

Those belong to later phases. A manifest that passes validation is `membrane.v1`
grammatically, and nothing more.
