# HANDOFF

Session handoff for the guest SDK remediation and the host-side policy engine work.
Written 2026-12-11/12. Everything here is scoped to the guest SDK / policy review
remediation line of work; unrelated branches are noted only where they interact.

## State at a glance

| Item                             | State                                                                                                          |
| -------------------------------- | -------------------------------------------------------------------------------------------------------------- |
| Working state at time of writing | `docs/handoff` (this PR), clean working tree                                                                   |
| `main` (origin)                  | `4995d27` — contains the merged SDK remediation (PR #21) **and** the merged policy engine (PR #22)             |
| PR #21 (SDK remediation)         | **MERGED** into `main`, all post-merge CI green, branch deleted                                                |
| PR #22 (policy engine)           | **MERGED** into `main` (merge commit `4995d27`, 2026-12-12T03:50:16Z), all post-merge CI green, branch deleted |
| Local `main` ref                 | stale at `820b29c`, 11 behind `origin/main` (harmless; refresh when needed)                                    |
| Open work by me                  | none; this file is the only pending change                                                                     |

## What's done

### 1. SDK remediation, Phases 1–6 — merged to `main` (PR #21)

Six atomic Conventional Commits, rebased onto `main` so the PR contains exactly these
and nothing unrelated:

- `08edaa0` fix(sdk): measure payload quotas in UTF-8 bytes
- `53d0666` fix(sdk): serialize kv and ui quota state
- `6afd8ce` fix(sdk): validate the boot initial frame before dispatch
- `9ca3239` fix(sdk): single-source the wire denial taxonomy
- `b669c38` refactor(manifest): reuse the shared dns host grammar
- `a56480f` fix(rpc): reject non-plain frame and payload containers

Net: 18 files, +779/-147. Schema/payload layer only — no capability enforcement, guest
runtime, confinement, isolation, OS sandbox, or host support is claimed or implemented,
and that boundary is stated in the PR body. No existing test, negative control, timeout,
or assertion was weakened, deleted, or skipped; every change adds or strengthens
assertions.

Post-merge CI on `main` (push trigger), all success: `Check` on ubuntu-24.04 and
windows-latest against Node 22.19.0 and 24.9.0; `Secret Scan` (gitleaks); Bootstrap
Baseline direct canaries; CodeQL analyses.

### 2. Verification gaps that were previously unproven — now closed

- **Runtime.** `package.json` requires `node >= 22.19.0`; the machine default was
  v22.17.0, outside the declared matrix, so all earlier local results were not in-matrix.
  The full gate was re-run on a **digest-verified Node v22.19.0** and matches CI exactly
  (383/383). Details in "Reproducing the verification" below.
- **Secret scanning.** gitleaks **8.30.1** (the version CI pins) run locally three ways —
  working tree, branch-scoped commits, and full history — all clean, plus
  `pre-commit run --all-files` (gitleaks hook) passing. `pre-commit install` was **not**
  run, so no commit hook was added to the repository.
- **PR body accuracy.** One overstated claim was found and fixed: the body had attributed
  full-history scanning to CI, which was inferred from workflow configuration rather than
  observed. CI's `Secret Scan` on a pull request covers the **PR commit range**; only the
  local gitleaks run covers full history, and the body now says so.

### 3. Host-side policy engine — PR #22 merged

Five atomic commits, rebased onto `main` after PR #21 landed. Post-merge identities on
`main`:

- `66f6493` docs: freeze host policy invariants and MI-POL case matrix
- `345858f` docs: freeze the host policy specification for Phase D
- `f920bec` feat(policy): decision core with scope and identity evaluation
- `e9455ee` feat(policy): derive approved scopes and evaluate capability groups
- `4995d27` feat(policy): tool namespace guard with fixed-order authorization

Pure decision layer: structured plain-JSON in, frozen decision records out. No IO (no
timers, sockets, DNS, filesystem, process state), no guest evaluation. Explicitly does
**not** implement or claim capability enforcement, confinement, an isolation kernel, a
Tier-2 OS sandbox, guest cleanup, or host support. The approved manifest and lockfile
remain the only scope source; policy code can narrow but never widen them.

CI, all green both before merge (PR #22, this branch's first-ever CI run) and after merge
on `main` (push trigger): the four `Check` legs (ubuntu/windows x Node 22.19.0/24.9.0),
`Secret Scan` (gitleaks), Bootstrap Baseline direct canaries, and CodeQL. Post-merge runs
on `main` at `4995d27`: Check `48927346133`, Secret Scan `48927346168`, Bootstrap Baseline
`48927346169`, CodeQL `48927345932`.

## Key decisions, and why

1. **Rebase, not squash, when merging PR #21.** AGENTS.md requires atomic Conventional
   Commits; squashing would have collapsed six independently reviewable fixes into one.
   Rebasing the branch onto `main` (rather than leaving the 7th policy-documentation
   commit attached) kept the PR diff to exactly the remediation. Rebase needed explicit
   approval per AGENTS.md; it was given.
2. **Local verification always precedes pushing.** Order is: gate on the in-matrix
   runtime, then secret scan, then push, then PR. Pushing puts content on a public remote,
   so anything pushing would discover should be discovered locally first. This earned its
   keep during PR #22: see "Known issues" item 3.
3. **Pinned, portable Node runtime instead of a system upgrade.** The system Node is
   machine-wide and version-drifts; a digest-verified v22.19.0 extracted to the approved
   scratch directory and prepended to `PATH` for one shell only leaves the system
   runtime untouched and the version pinned. Also checked for `package-lock.json` drift
   from the different bundled npm (10.9.3 vs system 10.9.2) — there was none.
4. **Conflict resolution rule that must not be simplified away.** PR #21 and the policy
   branch both changed `src/membrane/sdk/errors.mjs`. PR #21 made the wire-code taxonomy
   a single exported frozen array (`SDK_WIRE_CODES`) plus `SDK_WIRE_CODE_SET`; the policy
   branch added a `stage` parameter. The correct resolution keeps **both** and puts the
   membership check on `SDK_WIRE_CODE_SET`. Taking the old `SDK_WIRE_CODES.has(...)` line
   from the policy side would call `.has()` on a frozen array and break every denial path
   at runtime. The merged taxonomy regression tests are the canary for this.
5. **Don't commit evidence artifacts by default.** AGENTS.md forbids committing absolute
   local paths and scratch state, which is exactly what gate/scan logs contain. Durable
   artifacts are the CI run URLs; local records live under the gitignored scratch dir.
   A curated, sanitized, reproducible in-repo record is a separate deliberate decision,
   not a side-effect.
6. **Never disturb the maintainer's tree.** All branch-moving work happened in a temporary
   worktree or via an explicit backup ref plus rollback, and the user's in-flight
   `feat/policy-engine` work was left untouched throughout (their own commits were made
   concurrently and were not modified).
7. **Honest status reporting over green-looking results.** `not-run` and `unsupported` are
   never reported as passes; unverified claims (CI scan scope) were corrected rather than
   defended. Sole-maintainer review is recorded in both PRs as the non-independent-approval
   limitation it is.

## Known issues / open items

1. **Local Node is still v22.17.0**, below the required 22.19.0. Any local `npm ci` or
   `npm test` using the system runtime emits an `EBADENGINE` warning. Use the pinned
   runtime from the scratch dir (see "Reproducing the verification") or upgrade Node.
2. **PR #22 review item — stage vocabulary.** `SdkWireError` now carries a stage in
   `{sdk, policy}`. That extends the _stages_ of the frozen wire taxonomy documented in
   `docs/guest-sdk-core.md` §11, which this change does not update; the code cites
   `docs/host-policy-spec.md` §10 instead. Decide whether §11 should note the policy
   stage or the host-policy spec alone owns the split, and document it deliberately.
3. **Rebase-sequencing bug caught locally (resolved).** The conflict resolution in
   PR #22 introduced a one-line indentation error; `format:check` failed locally before
   the push. It was fixed and folded into the commit that introduced it
   (`fixup` + `rebase --autosquash`), so the branch is still five clean commits. This is
   the evidence for decision 2 above — do not skip the local gate before pushing.
4. **CI secret-scan scope.** On pull requests, `Secret Scan` scans the PR commit range,
   not full history. Full-history coverage comes only from the local gitleaks runs. Don't
   claim CI covers history.
5. **Policy layer imports from `src/membrane/sdk/`.** Intentional and documented in the
   module headers (shared grammar, `validateCapabilityRequest`, the frozen wire denial),
   with consolidation flagged in the code as a separate reviewed change. Not a defect,
   but a reviewer should know it is a deliberate direction.
6. **PR #22 was merged after this file was first drafted.** Verified before recording:
   merge commit `4995d27` at 2026-12-12T03:50:16Z, and post-merge CI on `main` green
   across all four legs, Secret Scan, Bootstrap Baseline, and CodeQL.
7. **Scratch runtimes and logs remain** in the approved OpenCode temp scratch dir
   (pinned Node, gitleaks, the pre-commit venv, and the `.tmp/gate/` logs). Useful for
   re-running the verification; safe to delete.
8. **The policy branch's §11 review item is now on `main`.** The stage-vocabulary question
   (known issue 2) was flagged in PR #22's description but not resolved there; it travels
   with the merged code and should be closed by a small follow-up decision.

## Next steps

1. **Close the §11 stage-vocabulary item** (known issue 2) — the one deliberate open
   review question that travelled with PR #22 into `main`. A small docs decision: either
   note the `policy` stage in `docs/guest-sdk-core.md` §11, or state in §11 that the
   policy stage is owned by `docs/host-policy-spec.md` §10.
2. **Decide whether the policy layer's shared-payload imports should be consolidated**
   (known issue 5). The current direction is deliberate and documented; consolidation is
   scoped in the code as a separate reviewed change.
3. **If a curated evidence record is wanted** beyond this handoff, create it as a
   separate commit with sanitized, reproducible content (no absolute paths, no
   credentials, no real session data), keeping CI run URLs as the durable artifacts.
4. **Refresh local refs when convenient** (local `main` is stale; the remote is
   authoritative). Scratch runtimes and logs can be deleted once the verification above
   no longer needs re-running.
5. **No further remediation phases are outstanding** from the reviewed plan; phases 1–6
   are all landed, and the policy engine's three implementation slices are merged.
6. **Standing rule for future work:** run the local gate and the local gitleaks scan
   before any push, and use architecture guards (module-directory guards, docs-reading
   tests) as the first check when adding new files or directories under `src/`.

## Reproducing the verification

Run from the repository root with the pinned runtime first on `PATH` (adjust to wherever
the scratch dir lives in your session):

```sh
$node = "<scratch>/node-22.19.0/node-v22.19.0-win-x64"
$env:Path = "$node;$env:Path"
node -v                 # expect v22.19.0, and the path must point into the scratch dir
npm ci                  # then confirm `git status --short package-lock.json` is empty
npm run check:ci        # expect: format clean, lint clean, typecheck clean, 383/383, audit 0
```

Secret scan (pinned gitleaks 8.30.1, matching CI's `GITLEAKS_VERSION`):

```sh
$gl = "<scratch>/gitleaks-8.30.1/gitleaks.exe"
& $gl git --version                       # expect 8.30.1
& $gl dir .  --config .gitleaks.toml --no-banner --redact   # working tree
& $gl git --config .gitleaks.toml --no-banner --redact       # full repository history
```

All gitleaks runs must exit 0 with "no leaks found"; never silence a finding with an
unreviewed allowlist entry. The optional pre-commit route is an isolated venv outside the
repository plus `pre-commit run --all-files` — but do **not** run `pre-commit install`
unless you intend local commits to be gated by it.

Executable acceptance criteria for this handoff's claims: PR #21 and PR #22 both merged
with post-merge CI on `main` green (run `48927346133` at `4995d27` is the most recent);
local gate 383/383 on v22.19.0 with zero lockfile drift; all local gitleaks scans clean;
this file committed on its own `docs:` branch with no other change.
