# pi protected launch policy

- Status: Experimental protected-launch proof policy
- Host pin: `@earendil-works/pi-coding-agent@1.8.0`
- Proof status: Bootstrap, rejection, and lifecycle proof passes for the retained matrix
- Retained matrix: pi `1.8.0`, Node.js `22.19.0`, Windows 11 x64, and Ubuntu 24.04 x64

This policy applies only to managed launches through `membrane-pi`. Direct `pi` invocation is outside the protection boundary.

## Proof boundary

The managed bootstrap, rejection, and lifecycle cases have executable evidence for the retained matrix. These results do not establish capability enforcement, guest confinement, Tier 1/2 compatibility, support for any Tier 0/1/2 guest, DSH/Cordis or `dsh-Go` support, macOS support, Web/TUI support, guest cleanup, or production deployment. No host, platform, or launch-surface support beyond the retained tested matrix is claimed.

## Candidate protected argv

The wrapper constructs and validates the complete argument vector. Caller input never becomes a privileged policy value.

```text
pi --no-extensions
   --no-approve
   --offline
   --no-mcp
   --no-skills
   --no-prompt-templates
   --no-themes
   --no-context-files
   --agent-dir <membrane-owned>
   --session-dir <membrane-owned>
   --tools <membrane-owned-allowlist>
   --extension <verified-absolute-adapter>
```

The final proof-harness template is revalidated against pi `1.8.0` source and runtime evidence. `--offline` suppresses startup network operations; it is not a network capability boundary.

## Argument policy

The wrapper uses an allowlist-oriented parser and spawns with an argument array, never a shell.

Reject:

- package commands: `install`, `remove`, `uninstall`, `update`, `list`
- `config`
- `mcp`
- `auth` subcommands
- caller-supplied `-e` / `--extension`
- caller-supplied `--agent-dir`
- caller-supplied `--session-dir`
- `--approve` or `--no-approve`
- caller-supplied `--system-prompt` or `--append-system-prompt`
- caller-supplied `--skill`
- caller-supplied `--prompt-template`
- caller-supplied `--theme` or `--use-theme`
- caller-supplied tool expansion, including `--tools`, `--exclude-tools`, wildcard, `+name`, and `-name` forms
- caller-supplied `--api-key`
- session selection or replacement flags until their policy is defined: `--continue`, `--resume`, `--session`, `--session-id`, `--fork`
- unknown or ambiguous flags, including flags registered by extensions
- `--` when followed by unapproved values or file arguments

The parser must account for repeated flags, `=` values, dash-prefixed values, Unicode lookalikes, and response-file behavior. A denylist alone is insufficient because pi intentionally preserves unknown flags for extensions.

## Environment policy

Prefer an explicit environment allowlist. At minimum reject or control:

- `PI_CODING_AGENT_DIR`
- `PI_CODING_AGENT_SESSION_DIR`
- `PI_PACKAGE_DIR`
- `PI_OFFLINE`
- `PI_SELF_UPDATE_COMMAND`
- `PI_SHARE_VIEWER_URL`
- `NODE_OPTIONS`
- `NODE_PATH`
- loader, debug, proxy, shell, and credential variables
- all provider API-key variables advertised by the exact host

The wrapper sets `PI_OFFLINE=1` for protected launches and owns all state-directory and credential inputs. Windows environment-name casing must be included in tests.

## State policy

- Wrapper-owned agent and session directories only.
- No imported trust decisions.
- No configured packages in protected settings.
- No automatic skills, prompts, themes, or context files.
- Project-local resources untrusted by default; `--no-approve` is fixed by the wrapper.
- Every session starts with a fresh trace correlation ID and wrapper-owned policy digest.

## Runtime mutation policy

Protected sessions do not support package/profile mutation. Block package lifecycle commands and reload paths that could introduce configured extensions, skills, prompts, themes, project trust, or different state directories.

For `/new`, `/resume`, `/fork`, `/import`, and `/reload`, the wrapper must either preserve the protected invariants or cancel the operation. Foreign-session resume that changes the working directory requires renewed mediation.

## Preflight requirements

Before spawn:

1. Verify exact pi version.
2. Resolve executable/package identity within the lockfile-controlled fixture, including symlink and junction behavior.
3. Verify adapter path, digest, ownership, and protocol version.
4. Verify wrapper-owned state directories.
5. Build environment from an allowed set.
6. Build and validate the exact argument array.
7. Verify the effective tool policy.
8. Emit a unique launch ID and wrapper-owned audit record.

After launch, the adapter must emit trusted readiness evidence bound to the launch ID, adapter digest, and process identity. A canary-writable marker is not sufficient authentication.

## Required evidence

- Protected startup contains adapter import and `membrane_ready`, with no untrusted canary execution.
- A direct-launch baseline demonstrates that the same canary executes when protection is absent.
- Rejections fail before `host_spawn` with structured diagnostics.
- Lifecycle and reload cases preserve the same invariants.
- Offline operation suppresses startup network side effects while controlled model operation still works.
- Every result is recorded per exact OS, architecture, Node.js version, and pi version; unrun cases are not passes.
