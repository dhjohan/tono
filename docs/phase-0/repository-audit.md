# Phase 0 repository audit

## Scope and method

The audit covered the repository owner's public GitHub repository state, default-branch commits, local working directory, Git identity, and the implementation plan's exact host package pins. No runtime host installation or protected-launch testing was performed.

## Public exposure finding and remediation

The original public repository's root commit contained a personal author email in commit metadata. Work stopped before repository modification, and the owner elected to delete and replace the repository rather than preserve that history.

The owner deleted the original repository and a clean replacement was initialized as a separate public repository, then established under the final `dhjohan/tono` name. No old commits, branches, files, or author identities were carried forward. The replacement starts from a minimal initialization commit authored and committed with the owner's GitHub noreply identity.

This replacement prevents further exposure through this repository's history. It cannot retract data from external caches, copies, or prior viewers. The personal address is intentionally not reproduced here.

All new local commits use the repository owner's GitHub noreply identity. No `.env` files, keys, tokens, sessions, private URLs, local absolute paths, or proprietary content were present in the empty replacement.

## Current repository state

- Visibility: public.
- Remote history: a single clean initialization commit, followed only by reviewed Phase 0 work.
- Default branch protection: not yet configured on the replacement repository.
- Phase 0 work branch: `chore/repo-hardening`.
- Host runtime implementation: none.
- Supported host/platform declarations: none.
- Unreachable objects from earlier repository instances are not part of this replacement history.

## Package-pin verification

The following exact versions were resolved from the official npm registry during Phase 0:

| Package                           | Version      | Registry-declared Node requirement | License |
| --------------------------------- | ------------ | ---------------------------------- | ------- |
| `@earendil-works/pi-coding-agent` | `1.8.0`      | `>=22.19.0`                        | MIT     |
| `@deepseek-ai/dsh`                | `0.2.2-rc.5` | `>=24.9.0`                         | MIT     |
| `@deepseek-ai/dsh-base`           | `0.2.2-rc.5` | Not declared in queried metadata   | MIT     |
| `@deepseek-ai/dsh-headless`       | `0.2.2-rc.5` | Not declared in queried metadata   | MIT     |

Registry existence is not runtime compatibility evidence. The pinned source, CLI flags, built-ins, discovery behavior, lifecycle behavior, and DSH composition remain subject to Stage 1 investigation and target-specific tests.

## Local verification limitations

The available development Node.js runtime is older than the repository minimum and both host-specific minimums. Phase 0 CI therefore tests exact Node.js 22.19.0 and 24.9.0 installations. Local Phase 0 results must not be represented as host compatibility evidence. macOS remains excluded until tested on macOS.
