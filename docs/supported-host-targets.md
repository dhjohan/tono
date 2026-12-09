# Supported host targets

## Current declaration

**No host target is supported or proven yet.** This document records candidate targets, verified registry metadata, and explicit exclusions. A target becomes `supported` only after Stage 4 startup-order and rejection evidence passes on each retained OS, architecture, Node.js version, host version, and launch surface.

## Registry-verified candidates

| Host         | Package                           | Exact pinned version | Registry Node requirement        | License | Current status                                                |
| ------------ | --------------------------------- | -------------------- | -------------------------------- | ------- | ------------------------------------------------------------- |
| pi           | `@earendil-works/pi-coding-agent` | `1.8.0`              | `>=22.19.0`                      | MIT     | Installed and source-investigated; runtime behavior unproven  |
| DSH          | `@deepseek-ai/dsh`                | `0.2.2-rc.5`         | `>=24.9.0`                       | MIT     | Not investigated; excluded pending Stage 1 DSH reconnaissance |
| DSH base     | `@deepseek-ai/dsh-base`           | `0.2.2-rc.5`         | Not declared in queried metadata | MIT     | Not investigated; excluded pending DSH reconnaissance         |
| DSH headless | `@deepseek-ai/dsh-headless`       | `0.2.2-rc.5`         | Not declared in queried metadata | MIT     | Not investigated; excluded pending DSH reconnaissance         |

Registry metadata is not compatibility evidence. No pi or DSH runtime command, host file write, or protected-launch behavior has been proven.

## Platform and surface matrix

| Platform     | Architecture | Status                  | Evidence boundary                                                                                  |
| ------------ | ------------ | ----------------------- | -------------------------------------------------------------------------------------------------- |
| Windows 11   | x64          | Development target only | Local Phase 0 results use Node.js 22.17.0, below the project minimum; no host runtime was executed |
| Ubuntu 24.04 | x64          | CI target               | CI can validate repository tooling, not host compatibility                                         |
| macOS 14+    | arm64        | Excluded                | Runtime untested on macOS filesystem and terminal behavior                                         |

| Surface                        | Status         | Boundary                                                                    |
| ------------------------------ | -------------- | --------------------------------------------------------------------------- |
| pi TUI                         | Candidate only | No interactive smoke test exists                                            |
| pi non-interactive/RPC modes   | Candidate only | No lifecycle evidence exists                                                |
| DSH shipped `headless` profile | Candidate only | DSH composition not yet investigated                                        |
| DSH Web                        | Excluded       | DSH runtime behavior unknown; headless evidence would not prove Web support |

## Runtime constraints observed during Phase 0

- Repository minimum Node.js is `>=22.19.0`; local development runtime observed in Phase 0 was Node.js `22.17.0`.
- CI uses exact Node.js `22.19.0` and `24.9.0` for repository checks only.
- pi fixture installation with scripts disabled produced two low-severity transitive dependency advisories through `minimatch`. See `docs/host-investigation/sources.json`.
- Do not weaken the audit or downgrade the pinned host to remove those advisories.
