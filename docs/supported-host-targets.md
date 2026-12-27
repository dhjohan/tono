# Supported host targets

## Current declaration

**No host or platform is currently declared supported for capability enforcement, guest confinement, Tier 1/2 compatibility, support for any Tier 0/1/2 guest, DSH/Cordis or `dsh-Go` support, macOS support, Web/TUI support, guest cleanup, or production deployment.**

pi has an **experimental bootstrap, rejection, and lifecycle proof slice** for the retained matrix (pinned pi host `@earendil-works/pi-coding-agent@1.8.0`, exact Node.js `22.19.0`, tested Windows 11 x64, and Ubuntu 24.04 x64), not capability support.

The Phase E kernel harness passes checked-in CPU, memory, crash-disposal, and cross-kernel
parity fixtures on Ubuntu 24.04 x64 and the Windows x64 CI environment under Node
22.19.0/24.9.0. That is kernel-harness evidence, not a host adapter and not support for any
host package, plugin tier, guest, or launch surface.

Tier 2 harness evidence (not support): Ubuntu 24.04 x64 CI reports 18 case
entries under bubblewrap + seccomp + cgroup v2 with supervisor uid 0. The
current Windows CI runs on Windows Server 2025 x64 and reports 16 case
entries. Both harnesses include the mandatory quarantine admission cases
(`TIER2-QUARANTINE-DENIED`, `TIER2-QUARANTINE-MALFORMED`,
`TIER2-QUARANTINE-RELEASED`), proving pre-spawn quarantine refusal before
`host_spawn`. Review found that some assertions did not prove their named
control; the targeted fixes and target-specific reruns have landed, but the
entry count is still not evidence that every resource, descriptor, profile, or
lifecycle claim holds. Unprivileged Linux launch and Windows 11 x64 are
`not-run`; Server 2025 evidence cannot be transferred to Windows 11.

The passing target-specific checked-in payload harness evidence explicitly does
not declare Tier 2 supported on either target; the declaration above stands.

These are the only target-classification values used here:

```text
supported
experimental
blocked
excluded
```

---

# 1. Host package targets

| Host         | Package                           | Exact pinned version | Registry Node requirement        | License | Status       | Evidence boundary                                                                                                           |
| ------------ | --------------------------------- | -------------------: | -------------------------------- | ------- | ------------ | --------------------------------------------------------------------------------------------------------------------------- |
| pi           | `@earendil-works/pi-coding-agent` |              `1.8.0` | `>=22.19.0`                      | MIT     | experimental | Bootstrap, rejection, and lifecycle proof passes; host capability adapter unimplemented; kernel harness is not host support |
| DSH          | `@deepseek-ai/dsh`                |         `0.2.2-rc.5` | `>=24.9.0`                       | MIT     | excluded     | Protected composition reconnaissance incomplete; no runtime proof                                                           |
| DSH base     | `@deepseek-ai/dsh-base`           |         `0.2.2-rc.5` | Not declared in queried metadata | MIT     | excluded     | Protected composition reconnaissance incomplete; no runtime proof                                                           |
| DSH headless | `@deepseek-ai/dsh-headless`       |         `0.2.2-rc.5` | Not declared in queried metadata | MIT     | excluded     | Protected composition reconnaissance incomplete; no runtime proof                                                           |
| `dsh-Go`     | Not pinned                        |                 None | None                             | —       | excluded     | Separate target not investigated                                                                                            |

Registry metadata is not runtime evidence. Registry existence and Node ranges do not imply compatibility.

---

# 2. Platform targets

| Platform     | Architecture | Status       | Evidence boundary                                                          |
| ------------ | ------------ | ------------ | -------------------------------------------------------------------------- |
| Windows 11   | x64          | experimental | Current local pi bootstrap, rejection, and lifecycle proof runs on Windows |
| Ubuntu 24.04 | x64          | experimental | Current CI pi bootstrap, rejection, and lifecycle proof runs on Ubuntu     |
| macOS 14+    | arm64        | excluded     | Runtime untested on macOS filesystem and terminal behavior                 |

Windows evidence does not imply macOS evidence. macOS remains excluded until real macOS tests pass.

---

# 3. Launch-surface targets

| Surface                         | Status       | Boundary                                                                             |
| ------------------------------- | ------------ | ------------------------------------------------------------------------------------ |
| pi launch through `membrane-pi` | experimental | Protected startup, rejection, and RPC lifecycle proof passes for the retained matrix |
| pi direct CLI                   | excluded     | Outside the protection boundary; negative baseline only                              |
| pi TUI                          | excluded     | No interactive smoke test                                                            |
| pi RPC                          | experimental | No capability policy claim                                                           |
| DSH shipped `headless` profile  | excluded     | DSH reconnaissance required before re-entry                                          |
| DSH Web/TUI                     | excluded     | DSH runtime behavior unproven                                                        |
| `dsh-Go`                        | excluded     | Separate target not investigated                                                     |

---

# 4. Current evidence status

Current executable evidence:

```text
pi direct canary baselines
pi protected startup ordering
pi rejection before host spawn
pi RPC lifecycle invariants
QuickJS kernel-harness CPU, memory, crash disposal, and parity fixtures
Wasmtime kernel-harness CPU, memory, crash disposal, and parity fixtures
Tier 2 Linux closure/consent, sandbox, output, resource, seccomp, tree-disposal, and quarantine-admission fixtures (18 cases)
Tier 2 Windows closure/consent, sandbox, output, resource, exit-status, profile-cleanup, tree-disposal, and quarantine-admission fixtures (16 cases)
```

The pi lifecycle matrix covers:

```text
PI-LIFECYCLE-NEW
PI-LIFECYCLE-RESUME
PI-LIFECYCLE-IMPORT
PI-LIFECYCLE-FORK
PI-LIFECYCLE-RELOAD
```

For those tests, the exact pi target was `@earendil-works/pi-coding-agent@1.8.0`, exact Node.js was `22.19.0`, and the retained OS/architecture matrix was Windows 11 x64 plus Ubuntu 24.04 x64.

This evidence is not support for:

- Capability enforcement on a supported host.
- Arbitrary guest bundle or plugin compatibility.
- Host-adapter guest confinement.
- Host-adapter guest cleanup.
- Secret protection.
- Real network/filesystem behavior.
- UI rendering or sanitizer behavior.
- Tier 1/2 compatibility.
- DSH/Cordis support.
- `dsh-Go` support.
- macOS support.
- Web/TUI surfaces.
- Production deployment.

---

# 5. Support-decision rules

- A host/platform becomes `supported` only after all retained bootstrap, capability, and adversarial tests pass for that combination.
- `experimental`, `blocked`, and `excluded` targets are excluded from supported-target and release claims.
- Development targets remain `experimental` and cannot be described as supported.
- `blocked` targets cannot be included in release claims.
- `excluded` targets require separate investigation before re-entry.
- One host's evidence never transfers to another host.
- One OS's evidence never transfers to another OS.
- Headless evidence never supports Web or TUI claims.
- A skipped test is not a pass.
