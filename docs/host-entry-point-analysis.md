# pi entry-point analysis

This is a candidate design based on pi `1.8.0` source evidence. It is not a support claim and does not permit direct host invocation.

## Protected boundary

Protection is intended only for `membrane-pi` managed launches. Direct invocation through `pi`, `npx`, npm scripts, IDEs, SDK embeddings, packaged applications, or absolute executable paths is outside the boundary.

## Candidate entry points

| Entry point                                                  | Decision            | Reason                                                                                                                                                                        |
| ------------------------------------------------------------ | ------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Normal sibling extension                                     | Reject              | pi has multiple discovery and package paths; a sibling cannot guarantee adapter precedence (`dist/core/extensions/loader.js:694-730`, `dist/core/resource-loader.js:372-430`) |
| `--no-extensions` plus wrapper-owned `--extension <adapter>` | Preferred candidate | Source supports disabling discovery/built-ins and loading one explicit path (`dist/cli/args.js:193-199`; `dist/core/resource-loader.js:513-541`)                              |
| Node loader hook                                             | Fallback only       | Not investigated in this source slice; requires separate independent evidence and approval                                                                                    |
| PATH shim                                                    | Convenience only    | Cannot establish trusted adapter ordering inside the host                                                                                                                     |
| Host-core patch                                              | Prohibited          | No patching of trusted host implementation                                                                                                                                    |
| Programmatic SDK embedding                                   | Out of v1.0 scope   | Different launch path and different trust problem                                                                                                                             |

## Wrapper-owned launch template (candidate)

The wrapper must not pass caller-controlled policy flags. A candidate protected template is:

```text
pi --no-extensions
   --no-approve
   --offline
   --no-skills
   --no-prompt-templates
   --no-themes
   --no-context-files
   --agent-dir <membrane-owned>
   --session-dir <membrane-owned>
   --tools <membrane-owned>
   --extension <verified-absolute-adapter>
```

`--no-extensions` disables discovery and built-in extensions, but explicit `--extension` paths still load; therefore the adapter path, digest, ownership, and TOCTOU revalidation must be wrapper-controlled and Stage 2-defined.

## Caller-controlled arguments to reject

Reject package management commands (`install`, `remove`, `uninstall`, `update`, `list`) and `config`/`mcp` commands before spawning the host (`dist/main.js:527-546`; `dist/cli/args.js:325-333`).

Reject caller-controlled:

- extension flags (`-e`, `--extension`)
- `--agent-dir`
- `--session-dir`
- trust overrides (`--approve`)
- `--system-prompt`, `--append-system-prompt`
- `--skill`
- `--prompt-template`
- `--theme`, `--use-theme`
- tool expansion beyond the wrapper-owned allowlist
- unknown or ambiguous flags (`dist/cli/args.js:278-293`)
- session-selection flags until session policy and cwd remediation are specified (`--continue`, `--resume`, `--session`, `--session-id`, `--fork`)
- API/credential flags (`--api-key`)

Use an allowlist parser and an argument array. `dist/cli/args.js` explicitly supports `--` termination, unknown flags, and extension-registered flags, so a denylist is insufficient.

## Environment controls

Scrub or allowlist environment before spawn. Source-identified pi-specific variables include:

- `PI_CODING_AGENT_DIR` (`dist/cli/args.js:500`, `dist/cli/agent-dir-arg.js:12-18`)
- `PI_CODING_AGENT_SESSION_DIR` (`dist/cli/args.js:501`)
- `PI_PACKAGE_DIR` (`dist/cli/args.js:502`)
- `PI_OFFLINE` (`dist/cli/args.js:503`; `dist/main.js:501-505`)
- `PI_SELF_UPDATE_COMMAND` (`dist/cli/args.js:504`)
- `PI_SHARE_VIEWER_URL` (`dist/cli/args.js:505`)

Also scrub or reject `NODE_OPTIONS`, `NODE_PATH`, loader/debug overrides, shell/proxy variables, and all provider credential variables listed in help (`dist/cli/args.js:454-499`). A final environment policy must prefer an explicit allowlist and account for Windows environment-name casing.

## Offline mode boundary

`--offline` or `PI_OFFLINE=1` disables startup network operations (`dist/main.js:501-505`). It is not a network sandbox. Stage 2 must separately test startup side effects and controlled provider operation.

## Direct-launch negative baseline

Direct host launch remains a negative baseline for canary tests, not a rejection test. If a canary executes under direct launch, the canary fixture works. If no canary executes under direct launch, the protected-case result is vacuous.

## Open questions for Stage 2

1. Exact executable/package identity verification under the lockfile-controlled fixture, including symlinks and Windows junctions.
2. Preflight versus load TOCTOU policy.
3. Whether package-manager startup work can be fully prevented with owned settings plus offline mode.
4. Session replacement and reload invariant preservation.
5. Proven argument termination behavior across Windows and POSIX spawning.
6. Tool allowlist shape and how `mcp__*`, `+name`, `-name`, and wildcard entries are normalized by the exact host version.
