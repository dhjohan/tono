# Contributing

## Branch and commit discipline

- Never commit directly to `main`. Use one short-lived `chore/`, `feat/`, `fix/`, `sec/`, `ci/`, or `docs/` branch per logical task.
- Create pull requests from an up-to-date default branch. Keep each PR limited to one plan step or reviewable sub-step.
- Use focused Conventional Commits. Do not mix unrelated formatting, tooling, and feature changes.
- Run `git status` and `git diff` before staging. Stage intended paths explicitly; do not blindly stage scratch files.
- Never use `--no-verify`, force-push shared history, or amend/rebase pushed shared commits.
- Do not commit credentials, sessions, raw traces, AI scratchpads, machine-specific paths, or generated evidence that was manually altered.

## Required verification

Install exactly locked dependencies, then run:

```sh
npm ci
npm run check:ci
```

For secret scanning, install `pre-commit` in an isolated environment and run:

```sh
pre-commit install
pre-commit run --all-files
```

`.gitleaks.toml` allows exactly one tracked dummy placeholder: the `MEMBRANE_TEST_CREDENTIAL=replace-with-local-dummy-value` line in `.env.example`. Never widen that allowlist to cover a real credential or another path; `tests/architecture/secret-scan-config.test.mjs` fails if the exception grows. If a new placeholder is genuinely needed, add it with the same dummy-value pattern and update the guard test in the same change.

Every PR must report checks actually run and their observed results. An unrun or skipped case is not a pass. Fix root causes rather than suppressing rules, deleting assertions, or weakening fixtures.

## Dependencies and actions

Commit `package-lock.json`. Add dependencies only after verifying the exact package/version on the official registry, its maintenance history, and license compatibility. Use exact versions and keep lifecycle scripts disabled unless a reviewed exception is necessary.

Pin third-party GitHub Actions to full 40-character commit SHAs with version comments. Do not introduce `pull_request_target` for untrusted checkouts.

## Security evidence

Protection applies only to explicitly supported managed launchers. Do not claim direct-host protection, guest capability enforcement, guest cleanup, or host/platform compatibility without target-specific executable evidence and working negative controls.

Report suspected vulnerabilities privately through `SECURITY.md`, never through public issues or PRs.
