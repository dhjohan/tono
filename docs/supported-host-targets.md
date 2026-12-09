# Supported host targets

## Current declaration

**No host or platform is currently declared supported for capability policy, guest confinement, Tier 0/1/2 compatibility, DSH/Cordis, `dsh-Go`, interactive UI, or production deployment.**

pi has an **experimental bootstrap/lifecycle proof slice**, not capability support.

Classification values used here:

```text
supported
experimental
blocked
excluded
```

---

# 1. Host package targets

| Host         | Package                           | Exact pinned version | Registry Node requirement        | License | Current status                                                                    |
| ------------ | --------------------------------- | -------------------: | -------------------------------- | ------- | --------------------------------------------------------------------------------- |
| pi           | `@earendil-works/pi-coding-agent` |              `1.8.0` | `>=22.19.0`                      | MIT     | Experimental: bootstrap/lifecycle proof passes; capability membrane unimplemented |
| DSH          | `@deepseek-ai/dsh`                |         `0.2.2-rc.5` | `>=24.9.0`                       | MIT     | Blocked pending protected composition recon                                       |
| DSH base     | `@deepseek-ai/dsh-base`           |         `0.2.2-rc.5` | Not declared in queried metadata | MIT     | Blocked pending protected composition recon                                       |
| DSH headless | `@deepseek-ai/dsh-headless`       |         `0.2.2-rc.5` | Not declared in queried metadata | MIT     | Blocked pending protected composition recon                                       |
| `dsh-Go`     | Not pinned                        |                 None | None                             | —       | Excluded pending separate target investigation                                    |

Registry metadata is not runtime evidence. Registry existence and Node ranges do not imply compatibility.

---

# 2. Platform targets

| Platform     | Architecture | Status             | Evidence boundary                                          |
| ------------ | ------------ | ------------------ | ---------------------------------------------------------- |
| Windows 11   | x64          | Development target | Current local pi lifecycle evidence runs on Windows        |
| Ubuntu 24.04 | x64          | CI target          | Current CI pi lifecycle evidence runs on Ubuntu            |
| macOS 14+    | arm64        | Excluded           | Runtime untested on macOS filesystem and terminal behavior |

Windows evidence does not imply macOS evidence. macOS remains excluded until real macOS tests pass.

---

# 3. Launch-surface targets

| Surface                                | Status                               | Boundary                                            |
| -------------------------------------- | ------------------------------------ | --------------------------------------------------- |
| pi launch through future `membrane-pi` | Experimental for bootstrap/lifecycle | Protected startup and RPC lifecycle evidence passes |
| pi direct CLI                          | Outside protection boundary          | Negative baseline only                              |
| pi TUI                                 | Candidate only                       | No interactive smoke test                           |
| pi RPC                                 | Experimental for lifecycle proof     | No capability policy claim                          |
| DSH shipped `headless` profile         | Blocked                              | DSH recon required                                  |
| DSH Web/TUI                            | Excluded                             | DSH runtime behavior unproven                       |
| `dsh-Go`                               | Excluded                             | Separate target not investigated                    |

---

# 4. Current evidence status

Current executable evidence:

```text
pi direct canary baselines
pi protected startup ordering
pi rejection before host spawn
pi RPC lifecycle invariants
```

The pi lifecycle matrix covers:

```text
PI-LIFECYCLE-NEW
PI-LIFECYCLE-RESUME
PI-LIFECYCLE-IMPORT
PI-LIFECYCLE-FORK
PI-LIFECYCLE-RELOAD
```

For those tests, the exact pi target was `@earendil-works/pi-coding-agent@1.8.0`, exact Node.js was `22.19.0`, and the retained OS matrix was Ubuntu 24.04 plus Windows.

This evidence is not support for:

- Capability policy.
- Guest isolation.
- Secret protection.
- Network/filesystem confinement.
- UI sanitization.
- Tier 1/2 compatibility.
- DSH/Cordis.
- `dsh-Go`.
- macOS.
- Web or TUI surfaces.
- Production deployment.

---

# 5. Support-decision rules

- A host/platform becomes `supported` only after all retained bootstrap, capability, and adversarial tests pass for that combination.
- Development targets remain `experimental` and cannot be described as supported.
- `blocked` targets cannot be included in release claims.
- `excluded` targets require separate investigation before re-entry.
- One host's evidence never transfers to another host.
- One OS's evidence never transfers to another OS.
- Headless evidence never supports Web or TUI claims.
- A skipped test is not a pass.
