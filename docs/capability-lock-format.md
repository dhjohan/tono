# Capability lockfile format

- Status: Frozen for implementation slice `feat/manifest-schema`
- Date: 2026-12-09
- Companion documents: `docs/capability-manifest-spec.md`, `docs/capability-rpc-wire-spec.md`

## 1. Purpose and boundary

The lockfile records what a user has **approved**, not what a guest asks for. It is the only
input that turns a valid manifest into a mountable guest. This document defines the format,
the approval semantics, and the matching rules. It does not implement enforcement; the
Capability Policy Engine and mount path arrive in later phases.

File name: `membrane.lock`, located at the plugin root next to the manifest file. The
manifest file name is `membrane.manifest.json`.

## 2. Canonical form

The lockfile is JSON with the same canonicalization rules as the manifest: keys sorted by
UTF-16 code unit, no whitespace, duplicate keys rejected at parse by the strict ingestion
parser. Canonical bytes are hashable so the host controller can verify its own integrity
check of the lockfile.

Digest fields are SHA-256 hex digests (`^[0-9a-f]{64}$`) of **canonical** bytes:

- `manifestSha256` — SHA-256 of the canonical manifest object bytes.
- `capabilitiesSha256` — SHA-256 of the canonical `capabilities` object bytes, hashed
  independently of the rest of the manifest.

The independent capabilities digest exists so that a cosmetic metadata edit (a description
field added by a future schema version, a comment-like key in another group) cannot be
confused with a capability change, while any change inside the capabilities object always
changes the approved digest.

## 3. Lockfile schema

```json
{
  "lockVersion": 1,
  "entries": [
    {
      "pluginId": "working-activity",
      "version": "1.4.0",
      "tier": 1,
      "entrySha256": "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
      "manifestSha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      "capabilitiesSha256": "89abcdef0123456789abcdef0123456789abcdef0123456789abcdef01234567",
      "hostContracts": { "piExtensionApi": "^1.1.0" },
      "approvalId": "appr-2026-12-09-0001"
    }
  ]
}
```

The top-level key set is closed: exactly `lockVersion` and `entries`.

- `lockVersion`: the integer `1`. Any other value is rejected with `E_SCHEMA_INVALID`, stage
  `lockfile`.
- `entries`: an array of lock entries. It may be empty. Duplicate entries are rejected: the
  key `pluginId@version` must be unique within the file. Two entries with the same
  `pluginId` but different versions are distinct entries.

### 3.1 Entry fields

Each entry has exactly these fields. Unknown entry fields are rejected.

| Field                | Type   | Rules                                                                  |
| -------------------- | ------ | ---------------------------------------------------------------------- |
| `pluginId`           | string | Manifest identifier grammar                                            |
| `version`            | string | Strict semver, identical to the manifest version                       |
| `tier`               | number | Enum `0`, `1`, `2`, identical to the manifest                          |
| `entrySha256`        | string | Lowercase SHA-256 hex digest                                           |
| `manifestSha256`     | string | Lowercase SHA-256 hex digest                                           |
| `capabilitiesSha256` | string | Lowercase SHA-256 hex digest                                           |
| `hostContracts`      | record | Same closed key set and range grammar as the manifest                  |
| `approvalId`         | string | Non-empty user-visible identifier, `1..128` characters, no line breaks |

## 4. Approval semantics

- Approval is a user action. Installing a host, installing a plugin, or running a manifest
  through validation creates **no** approval.
- The approval scope is expressed by digests, not by field lists: the user approves a
  specific manifest bytes identity (`manifestSha256`) and a specific capability object
  identity (`capabilitiesSha256`). Anything else inside the entry is a copy of the manifest
  that must match it.
- `approvalId` is user-visible and stable. It is recorded in traces and shown by the future
  `membrane inspect` command. It has no secret function.
- A lock entry may never be used to promote a Tier 2 plugin to Tier 0 or Tier 1. Changing the
  tier in the manifest without re-approval is rejected by matching (see §5); editing the
  lockfile by hand to lower a tier is not an approval path and is detected the same way.
- A lockfile that contains an entry for a manifest that does not exist, or that is missing an
  entry for a manifest that does exist, fails matching with `E_INTEGRITY_MISMATCH`. There is
  no partial-mount rule.

## 5. Manifest–lock matching rules

Matching is byte-identity based, not field-by-field diff based. For a manifest M and candidate
entry L:

1. Key: `L.pluginId === M.pluginId` and `L.version === M.version`. Otherwise the entry is
   not a match: a manifest without a matching entry cannot mount (`E_INTEGRITY_MISMATCH`).
2. `L.tier === M.tier`. A tier change is a new approval, never an edit.
3. `L.entrySha256 === M.entrySha256`.
4. `L.manifestSha256 === SHA-256(canonical(M))`. A manifest whose bytes were edited — even
   harmlessly — after approval fails matching. The remedy is re-approval, not a lockfile
   edit.
5. `L.capabilitiesSha256 === SHA-256(canonical(M.capabilities))`. Added, removed, or modified
   capability requests fail matching. A capability absent from the approved digest cannot
   silently enter scope; a capability removed by a new manifest simply stops being approved.
6. `L.hostContracts` key set equals `M.hostContracts` key set, and each value range matches
   the manifest's value exactly. A widened host contract range is a scope change and
   requires re-approval.

Rules 1–6 are exact equality. There are no tolerance rules, no fuzzy semver comparison at
this layer, and no notification-and-continue behavior.

## 6. Failure contract

Lockfile validation failures:

```json
{
  "membrane": "schema-fail",
  "code": "E_SCHEMA_INVALID",
  "stage": "lockfile",
  "expected": "<expected condition>",
  "actual": "<actual condition>"
}
```

Manifest–lock integrity failures:

```json
{
  "membrane": "schema-fail",
  "code": "E_INTEGRITY_MISMATCH",
  "stage": "lockfile",
  "expected": "<expected condition>",
  "actual": "<actual condition>"
}
```

The two codes are deliberately distinct: `E_SCHEMA_INVALID` means the lockfile is malformed
as a format, including duplicate-key ingestion failure; `E_INTEGRITY_MISMATCH` means a
well-formed lockfile disagrees with a well-formed manifest. A caller must not swallow either
one.

## 7. Lifecycle

- **Create**: an approval action produces a lock entry from a validated manifest, with the
  user-supplied `approvalId`. Creation is a separate, later-phase command and tool; schema
  validation does not create approvals.
- **Verify**: on every guest mount, the manifest is validated, matched to its entry, and the
  entry is checked against the lockfile digest. Any failure aborts the mount before host
  spawn.
- **Revoke**: removing an entry revokes the approval. The next mount attempt fails matching.

## 8. Explicit non-claims

This specification does not implement or prove:

- Lockfile signature or code-signing infrastructure.
- Multi-user or multi-machine approval distribution.
- TOCTOU-hardened on-disk integrity of `membrane.lock` itself; the host controller's own
  integrity check is a later-phase concern, and the canonical hash defined here is its input.
- Tier enforcement of any kind.

The digest binding defined here is the necessary input to those mechanisms, and it is not a
substitute for them.
