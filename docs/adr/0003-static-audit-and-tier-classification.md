# ADR 0003: Static audit and tier classification as pre-flight analysis

- Status: Proposed design; implementation not started
- Date: 2026-12-10
- Depends on: ADR 0002 capability membrane, `docs/capability-manifest-spec.md`,
  `docs/capability-lock-format.md`
- Roadmap: `docs/membrane-roadmap.md` Phase B

## Context

The manifest and lockfile schemas are frozen and validated. The Phase B gate also requires a
static audit (forbidden Node imports, dynamic code, native dependency signals) and tier
classification, plus a declarative UI specification. None of these may claim enforcement or
containment: the isolation kernel is the only confinement boundary, and it does not exist yet.

ADR 0002 decision 8 and the repository hardening rules establish that installing a package is
an execution boundary. A JavaScript parser dependency (for example `acorn` or `meriyah`)
would require its own dependency and supply-chain ADR before any code, and it would run on
every guest bundle during pre-flight.

## Decision

1. **Zero new dependencies.** The static audit is implemented with a conservative,
   comment/string/template-literal-aware scanner written in this repository. No parser
   package is added in this phase.
2. **Fail closed on ambiguity.** The scanner fails closed when it cannot confidently lex a
   bundle: unterminated strings, comments, or template literals, or token shapes it does not
   recognize. An unlexable bundle is an audit failure, not a pass.
3. **False positives are safe; false negatives are the threat.** A scanner that flags benign
   code fails closed and can be relaxed by a later schema version with a supply-chain ADR
   for a real parser. A scanner that misses hostile code fails open. The implementation
   therefore errs toward flagging.
4. **Analysis only.** The audit and the tier classifier are pre-flight analysis. They do not
   load, execute, import, or transform guest code, and they do not enforce anything at
   runtime. `docs/static-audit-spec.md` records the finding taxonomy.
5. **Tier classification is declared-tier verification, not assignment.** The manifest
   declares `tier`. The classifier checks the declared tier against observed signals:
   native-addon signals require Tier 2, and a mismatch fails closed with an explainable
   reason list. The classifier never silently promotes a guest to a safer tier.
6. **Findings are structured and sanitized.** Findings carry stable IDs, severity, and
   bounded evidence (one sanitized line and column per finding, no raw source dumps, no host
   paths). Findings never enter trace evidence directly; the evidence builder consumes only
   findings IDs and counts.
7. **The parser alternative remains open.** If a future phase needs full-syntax fidelity
   (for example to accept minified bundles with confidence), that is a dependency ADR, not a
   silent version change.

## Consequences

- Phase B slices 3 and 4 close with fixture-backed positive and negative evidence, including
  a real Tier 2 positive fixture.
- `docs/declarative-ui-spec.md` is frozen so Phase D has a closed frame contract to validate
  against.
- No guest code is executed by the audit; the analysis runs before any mount and any host.
- A hostile bundle that defeats the conservative scanner is contained by the future kernel,
  not by this audit. That limit is documented, and no doc claims otherwise.

## Non-goals

- Claiming static analysis proves a bundle is safe.
- Claiming capability enforcement, guest confinement, isolation, tier enforcement, or host
  support of any kind.
- Accepting an allowlist of "known good" import specifiers in `membrane.v1`.
- Executing, importing, or transforming guest code in any way.
