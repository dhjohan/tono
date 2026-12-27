# ADR 0007: Trace and quarantine CLI contract

- Status: Accepted; contract freeze with `membrane trace` implemented as a CLI/schema-layer slice and `membrane quarantine` implemented as a CLI/store/launch-gate slice; the mandatory quarantine gate is proven before `host_spawn` on the two retained Tier 2 launcher harnesses (2026-12-27); enforcement on any other host/platform/launcher/Tier 2 backend remains `not-run`
- Date: 2026-12-26
- Depends on: ADR 0002 capability membrane (decision 7: fail closed), ADR 0005 Tier 2 OS sandbox and consent (approval lockfile and CLI), ADR 0006 hooks and UI mediation (per-instance breaker quarantine)
- Roadmap: `docs/membrane-roadmap.md` Phase G
- Contract: `docs/trace-quarantine-cli-spec.md`

## Context

Phase G already ships the wrapper-owned `membrane approve` and `membrane inspect`
commands (`scripts/cli/membrane.mjs`, `src/membrane/cli/approval.mjs`). The roadmap
names two further CLI commands, `membrane trace` and `membrane quarantine`, and ADR
0005 and `docs/tier2-os-sandbox-spec.md` §7 defer them behind the consent and
launcher slices. Both now need a frozen contract before any implementation code.

Existing trace surfaces are strict but separate:

- the bootstrap trace JSONL schema (`src/bootstrap/trace.mjs`) has a closed record
  shape and seven event types;
- the wrapper-owned host evidence JSONL schema (`src/membrane/host/host-evidence.mjs`,
  `membrane.host.evidence.v1`) has a closed record shape and five event types;
- evidence reports (`src/bootstrap/evidence-report.mjs`,
  `src/membrane/kernel/evidence.mjs`, Tier 2 reports) use a different status
  vocabulary and are not trace files.

There is no operator command that validates a trace file and prints a bounded
summary, and no command should be allowed to turn a schema-valid trace into an
evidence pass: `not-run` and `unsupported` never count as passes.

Quarantine currently exists only as an in-memory per-instance breaker state
(`docs/host-policy-spec.md` §6, ADR 0006 decision 6) and as kernel-harness trace
events. An operator has no wrapper-owned way to durably quarantine an approved
identity before its next launch. The manifest and lockfile schemas are frozen and
carry no quarantine field, and approval revocation remains removal of the lock
entry (`docs/capability-lock-format.md` §7). Adding a quarantine field to either
frozen schema would break that freeze and blur approval with runtime control.

## Decision

### 1. `membrane trace` is a read-only strict trace validator and summarizer

`membrane trace --schema <bootstrap-trace|host-evidence> --file <path>` reuses the
existing strict JSONL validators unchanged, rejects duplicate keys, unknown fields,
unknown events, mixed or wrong schemas, and malformed records, and prints only a
closed JSON summary containing the schema name, total record count, and zero-filled
counts for every event in that schema's closed vocabulary. It never prints raw
records, identifiers, paths, digests, timestamps, or secrets, never writes files,
spawns processes, or opens the network, and never reports or changes an evidence
status. A missing or unreadable path is a failure, never an empty trace. Other
trace and report formats (kernel reports, parity reports, Tier 2 reports, evidence
reports, directories) are outside this minimal slice and require a contract update
before being added.

### 2. `membrane quarantine` manages a separate wrapper-owned quarantine store

A quarantine is represented in a new wrapper-owned canonical JSON file with schema
`membrane.quarantine.v1`, addressed by an explicit operator-supplied
`--quarantine <path>`. It is not a manifest field and not a lockfile field, so the
frozen manifest and lockfile schemas are unchanged. `membrane quarantine --action
quarantine` and `membrane quarantine --action release` revalidate the same Tier 2
manifest, entry, artifact closure, audit, tier, and lock match as `membrane
inspect` before touching the store; both replace the store atomically and are
serialized per resolved store path with the existing approval-replacement
durability discipline. A malformed or unreadable existing store fails closed and
is never repaired or overwritten.

The stored identity is the approved content identity shared with lock matching:
`pluginId`, `version`, `tier`, `entrySha256`, `manifestSha256`,
`capabilitiesSha256`, and `hostContracts`. `approvalId` is deliberately not part
of the match, so re-approving identical content does not silently clear an
operator quarantine; only an explicit release (or removal of the matching content
identity) does. Release removes only an exact matching entry and never creates,
widens, or restores approval; removing the lock entry remains the separate
revocation action.

### 3. Quarantined admission refuses before any spawn

Every wrapper-owned managed launch path that accepts a `membrane.lock` entry must
consult the wrapper-configured quarantine store after approval, identity, closure,
and profile validation and before any guest execution or `host_spawn`. A matching
entry refuses fail-closed with the already-frozen `E_GUEST_QUARANTINED` code at
stage `policy`, using the host-policy decision discipline; no new wire code or
schema-error code or stage is introduced. A malformed or unreadable existing store
also refuses before spawn; an absent store is an empty quarantine set. Quarantine
refusal is a host policy block, distinct from the consent/identity failures of
`docs/tier2-os-sandbox-spec.md` §2.3, and is never guest-visible or retryable.
Refusal evidence must prove the absence of `host_spawn`, matching the bootstrap
rejection rule.

The CLI is an offline operator action: it never signals, attaches to, or mutates a
running instance. Runtime breaker quarantine stays the in-memory per-instance
mechanism of ADR 0006; the durable store takes effect at the next admission.
Guests can never invoke the CLI or read or write the store.

### 4. No new schemas, codes, or general CLI framework

Neither command adds manifest fields, lockfile fields, wire methods, frame types,
wire error codes, schema-error codes, schema-error stages, or new trace/evidence
formats. Both keep the existing CLI conventions: thin argv/file adapters over pure
text/bytes cores, plain usage errors with exit 2, structured schema-fail JSON on
stderr with exit 1 for validation failures, closed JSON summaries on stdout with
exit 0, and no guest or network invocation. No general CLI framework precedes
these two commands.

### 5. Implementation order and evidence gate

Both commands land in separate short-lived implementation slices after this ADR:

1. `membrane trace` — pure trace-validation/summary core, CLI wiring, and
   automated positive and negative-control tests (including read-only and
   no-raw-echo proofs). This is CLI/schema-layer evidence only; it makes no
   host/platform claim and changes no case status.
2. `membrane quarantine` — store schema and strict ingestion, immutable matcher,
   CLI set/release actions, atomic serialized replacement, and admission
   consumption with a proof of refusal before `host_spawn`. Any platform or
   launcher enforcement claim requires target-specific passing evidence on that
   target; until then quarantine enforcement on that path remains `not-run` and
   the CLI/store tests alone are not runtime containment evidence.

If an implementation adds a new verification-contract scenario ID it must record
it honestly under the existing case rules; this ADR invents no `MI-*` case ID and
widens no existing case semantics.

## Consequences

- `membrane trace` and `membrane quarantine` become implementable without touching
  the frozen manifest, lockfile, RPC, guest SDK, or Phase D policy contracts.
- Operators gain a read-only trace validator/summarizer over existing wrapper trace
  surfaces and a durable, explicitly reversible pre-spawn quarantine brake that
  stays separate from approval revocation and in-memory breaker quarantine.
- The quarantine store becomes wrapper-owned trusted configuration: launchers must
  be configured with its exact path, and a malformed store fails closed.
- Raw traces remain local and gitignored; validation summaries are not committed
  evidence, not authentication, and never upgrade a case's evidence status.
- Sole-maintainer review is not independent security approval; this limitation is
  recorded explicitly.

## Explicit non-claims

This ADR froze two CLI contracts and an admission rule. It added no trace or
evidence format and proves nothing by itself. The separate `membrane trace` and
`membrane quarantine` implementation slices now exist; the `membrane quarantine`
admission gate is mandatory on both wired Tier 2 launchers and its pre-spawn
refusal is proven on the two retained Tier 2 launcher harnesses
(`docs/trace-quarantine-cli-spec.md` §4.3, 2026-12-27). Enforcement on any
other host/platform/launcher/Tier 2 backend is not established. Neither the
ADR nor the CLI slices establish:

- Trace authenticity, completeness, tamper resistance, or signature verification;
  schema-valid traces are not evidence passes.
- Runtime quarantine enforcement, launch refusal before `host_spawn` on any
  target beyond the two retained Tier 2 launcher harnesses recorded in
  `docs/trace-quarantine-cli-spec.md` §4.3, or cleanup of running or quarantined
  instances until target-specific implementation evidence passes on the claimed
  target; CLI/store/matcher/launch-gate unit tests are not runtime containment.
- OS-sandbox confinement, Tier 0/1/2 compatibility, a supported host, real
  network/secret/renderer mediation, DSH/Cordis or `dsh-Go`, macOS, Web/TUI, or
  production deployment.
- Any change to existing case semantics, evidence statuses, or the frozen
  manifest, lockfile, wire, SDK, policy, kernel, or host-adapter contracts.

Those require their own passing, target-specific evidence.
