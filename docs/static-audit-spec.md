# Static audit specification

- Status: Frozen for implementation slice `feat/static-audit`
- Date: 2026-12-10
- Governing decision: `docs/adr/0003-static-audit-and-tier-classification.md`
- Companion documents: `docs/capability-manifest-spec.md`,
  `docs/capability-lock-format.md`, `docs/declarative-ui-spec.md`

## 1. Purpose and boundary

The static audit is one pre-flight analysis over a declared guest: it reads the approved
manifest, the lockfile entry, and the entry file bytes, and it reports findings. It is the
mechanical half of the Phase B gate. It is **analysis, not enforcement**.

The audit must:

- verify the entry file bytes hash to `manifest.entrySha256` before any other check;
- detect the forbidden signal classes listed in §4 with stable finding IDs;
- fail closed on anything it cannot confidently lex;
- never execute, import, link, transform, or write the audited bytes.

The audit does not:

- load a module, evaluate code, or spawn anything;
- prove a bundle is safe;
- grant, deny, or enforce any capability;
- classify a guest into support, or claim any host support;
- replace the isolation kernel, which remains the only confinement boundary.

## 2. Inputs and ordering

Inputs to one audit run:

```text
manifest     parsed + validated by validateManifest (membrane.v1)
lockEntry    parsed + validated and matched by validateManifestAgainstLock
entryBytes   raw bytes of the entry file named by manifest.entry
```

Execution order is fixed:

1. Manifest validation (schema stage).
2. Lockfile validation and manifest-lock matching (lockfile stage, `E_INTEGRITY_MISMATCH`
   on disagreement).
3. Entry integrity: `SHA-256(entryBytes) === manifest.entrySha256`
   (`E_INTEGRITY_MISMATCH`, stage `static-audit`).
4. Lexical scan of `entryBytes`.
5. Tier classification from declared tier and findings.

A failure at any step stops the run with that step's structured diagnostic.

## 3. Canonical form

`entryBytes` are UTF-8 text of a single entry module. The scanner is a hand-written,
comment/string/template-literal-aware tokenizer specified by ADR 0003 (no parser
dependency). The scanner emits a token stream that records, for each recognized element:

- kind: `identifier`, `keyword`, `string`, `template`, `number`, `punct`, `comment`;
- whether the token was raw source, a string literal, a comment, or a template chunk.

Findings may only be raised on tokens that are matched on **source code positions**, never
inside string literals, template literal text, or comments, with the documented exception in
§4 for addon-file references that can only be expressed as text (`SA-NATIVE-ADDON`; the
implementation applies it to both string literals and template literal text).

Ambiguity that the scanner cannot resolve fails closed:

```text
unterminated string, template, or comment
unrecognized numeric form
unbalanced braces or brackets
```

## 4. Finding taxonomy

Every finding has a stable ID, a severity, and at most one bounded evidence record (line
number, column, and a sanitized single line of at most 200 bytes with no host absolute
path). Raw source dumps are not findings and are not recorded.

| ID                  | Severity   | Class                                                                                                                                                         |
| ------------------- | ---------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `SA-IMPORT-BUILTIN` | block      | `node:` specifier in import, export-from, require, or dynamic form; a `require` call whose argument is anything other than a plain non-`node:` string literal |
| `SA-DYNAMIC-EVAL`   | block      | `eval`, `Function` (bare, global-object alias, or `new`), and global-object aliases of `Function`                                                             |
| `SA-DYNAMIC-IMPORT` | block      | dynamic `import()` with a non-literal specifier                                                                                                               |
| `SA-PROCESS-GLOBAL` | block      | `process` identifier access as a global                                                                                                                       |
| `SA-NATIVE-ADDON`   | tier-gated | `.node` artifact path in a string literal, `process.dlopen` call sequence                                                                                     |
| `SA-NETWORK-DIRECT` | block      | direct `fetch`, `XMLHttpRequest`, `WebSocket`; guest egress goes through the host boundary in a later phase                                                   |
| `SA-WORKER-THREAD`  | block      | `Worker` and `MessageChannel` identifiers (bare or global-object aliases); `node:worker_threads` / `node:vm` imports are blocked as `SA-IMPORT-BUILTIN`       |
| `SA-LEX-FAILED`     | block      | scan ambiguity per §3                                                                                                                                         |

Global-alias access is class membership for direct, optional, and computed forms. Ordinary
client or object property access remains silent.
A `require` reference is class membership for a direct call, an optional call, `.call` or
`.apply` indirection, a statically known computed `call`/`apply` member, and a direct
identifier alias of `require`. Only a plain non-`node:` string-literal argument and inert
property reads remain silent; a `require` reference passed around as a value (for example
`Reflect.apply(require, …)`) is not resolvable by a token scanner and stays silent.
Severity `block` means the audit run fails closed. There is no `warn` severity in
`membrane.v1`: a warning that does not block is indistinguishable from a miss.

Severity `tier-gated` (`SA-NATIVE-ADDON` only): the finding is block for a declared Tier 0 or
Tier 1 guest and is expected-but-recorded for a declared Tier 2 guest. This is the only
tier-dependent rule, because native-bound code is exactly what Tier 2 exists for: a native
signal with a weaker declared tier is a tier mismatch, never permission to run in-process.

Rationale for the classes: a guest that cannot import a Node builtin, evaluate code, load a
native addon, open a socket directly, spawn a worker, or reach `process` has no in-process
host access as far as source text can express. Compliance at the source level is a
pre-condition for the future kernel's per-call enforcement, not a substitute for it.

## 5. Tier classification

Declared tier versus required tier, computed from findings and the manifest:

```text
native evidence (SA-NATIVE-ADDON)  -> required tier 2 (a stricter tier can only be declared)
no native evidence                 -> required tier equals declared tier
block-severity finding             -> audit failure; tier classification is not emitted
```

In `membrane.v1` the classifier never lowers a declared tier and never raises one above
the declared value: an audit can only require the guest to run under a **stronger**
confinement contract than declared, which is a mismatch, never a promotion.

Run outcomes:

```text
block findings present                      -> E_AUDIT_BLOCKED (recorded finding IDs)
native finding with declared tier 0 or 1    -> E_TIER_MISMATCH (required tier 2)
native finding with declared tier 2         -> audit passes; finding recorded, not blocked
no findings                                 -> audit passes with zero findings
```

- `classifyTier` returns `{ declaredTier, requiredTier, reasons[] }`.
- `declaredTier !== requiredTier` fails with `E_TIER_MISMATCH`, stage `static-audit`, and
  the explainable `reasons` list.
- The classifier never promotes a guest to a safer tier than declared, and never demotes a
  declared Tier 2 without an approval change: tier is identity, and identity changes are new
  approvals (lock format §4).

## 6. Failure contract

Failures are structured, stage-tagged diagnostics:

```text
E_SCHEMA_INVALID      stage manifest | lockfile     (existing validators)
E_INTEGRITY_MISMATCH  stage lockfile                 (manifest-lock disagreement)
E_INTEGRITY_MISMATCH  stage static-audit             (entry bytes hash disagreement)
E_AUDIT_BLOCKED       stage static-audit             (block-severity finding)
E_TIER_MISMATCH       stage static-audit             (declared tier versus required tier)
```

Each diagnostic carries `expected` and `actual` as bounded strings. No diagnostic contains
raw guest source beyond the §4 evidence rule, a host absolute path, or an environment
value.

## 7. Lifecycle

- **Audit:** runs as part of mount pre-flight, after manifest/lock validation, before any
  guest runtime exists. No host is spawned by an audit run.
- **Evidence:** audit results contribute finding IDs and counts to the perimeter evidence
  builder; raw findings are sanitized per §4.
- **Change:** new finding IDs require a schema/adr change. Suppressing a finding for one
  plugin is not expressible in `membrane.v1`; false positives are fixed in the scanner or
  escalated through a dependency ADR.

## 8. Explicit non-claims

This specification does not implement or prove:

- Capability enforcement.
- Guest isolation, confinement, or cleanup of any tier.
- That an audited bundle is safe or non-hostile.
- Tier runtime behavior, tier enforcement, or host support.
- Network egress enforcement; the egress classes are source-signal detection only.
- macOS, DSH/Cordis, `dsh-Go`, Web/TUI, or production deployment support.

The audit is a gate that fails closed. Passing it means the source text does not contain the
forbidden signal classes, and nothing more.
