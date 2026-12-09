## Purpose

<!-- State the single logical change and link the relevant plan step or issue. -->

## Verification

<!-- Paste actual command output summaries. Never mark an unrun or skipped check as passed. -->

- [ ] `npm run check:ci` passes locally.
- [ ] New behavior has non-vacuous tests, including negative controls where applicable.
- [ ] Unsupported or unrun host/platform combinations are explicitly identified.
- [ ] No generated evidence, credentials, sessions, local paths, or scratch files are included.

## Security and compatibility

- [ ] The protected launch boundary and any residual risks are accurately described.
- [ ] No host-core patch, private API dependency, or unproven support claim was introduced.
- [ ] Dependencies and GitHub Actions were registry/source verified and remain exactly pinned.

Do not use public issues or pull requests to disclose exploitable vulnerabilities; use the private reporting process in `SECURITY.md`.
