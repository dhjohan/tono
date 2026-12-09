# ADR 0001: Wrapper-managed trust bootstrap

- Status: Proposed design; runtime proof pending
- Date: 2026-12-09

## Context

Membrane must establish that a managed host reaches a trusted adapter without first executing an untrusted native extension. The host processes are not trusted to enforce this ordering for us: pi supports multiple extension discovery and package-install paths, and DSH composition can inherit home-level patch configuration.

This ADR defines the bootstrap boundary and the launch contracts to implement. It does not claim that any host, platform, or adapter is supported. Support requires the verification contract in `docs/bootstrap-verification-contract.md` to pass for that exact target.

## Decision

1. **The wrapper owns trust.** Protection begins at process launch. Managed launchers control executable identity, environment, arguments, state directories, adapter path, and startup policy.
2. **Adapter before guests.** No untrusted native extension, package lifecycle script, or guest may execute before the trusted adapter reports initialization.
3. **Exact host pins.** Each host version has independent evidence. pi `1.8.0` and DSH `0.2.2-rc.5` are candidate versions; neither is a supported target yet.
4. **pi uses an explicit launch policy.** The preferred pi entry point is `--no-extensions` plus one wrapper-owned `--extension <adapter>`. The wrapper invokes pi without a shell and rejects caller-controlled policy flags and commands.
5. **DSH uses an isolated composition.** DSH must run against a dedicated home, dedicated agents home, and owned profile composition. Inheritance from the normal home is unacceptable. If this cannot be proven with the pinned release, DSH is excluded.
6. **Fail closed.** Invalid host version, executable identity, adapter digest, configuration digest, environment, state directory, argument, or metadata prevents host spawn.
7. **Direct launch is outside the boundary.** Invocation through `pi`, `dsh`, `npx`, npm scripts, IDEs, SDK embeddings, packaged applications, or executable paths receives no protection claim.
8. **No host-core patches or private API dependencies.** A design that requires either is rejected for this phase.
9. **No vacuous evidence.** Every protected startup test requires a working direct-launch canary baseline. A missing or failed baseline invalidates the protected result.
10. **No support inheritance.** Evidence for one host, Node.js version, OS, architecture, or launch surface does not apply to another.

## Trust states

```text
unbootstrapped -> bootstrap-wait -> adapter-ready -> guest-loading -> guest-ready
                                                                   -> quarantined
```

- `unbootstrapped` permits no Membrane guests.
- `bootstrap-wait` permits host launch only after all wrapper preflight checks pass.
- `adapter-ready` does not authorize guest execution; later capability policy still applies.
- `guest-loading` and `guest-ready` require the adapter handshake and a valid guest envelope.
- `quarantined` terminates or isolates the session after a bootstrap, protocol, or integrity failure.
- `dev-unpinned` is an explicit local-development state only; production launches cannot enter it implicitly.
- Direct host sessions are outside this state machine and carry no Membrane protection claim.

## Consequences

- The launch wrappers and adapters are security-critical components, not convenience scripts.
- The wrapper must verify adapter and configuration identity immediately before use and define TOCTOU handling per platform.
- Lifecycle operations that replace sessions or reload plugins must preserve the same invariants or be blocked.
- DSH may be formally excluded if isolated, mutation-free composition cannot be demonstrated.
- The first implementation must prove startup ordering and rejection behavior before any capability policy or guest runtime is built.

## Non-goals

- Patching pi or DSH.
- Treating sibling-extension load order as trust.
- Implementing the full capability policy engine or Tier-2 OS sandbox.
- Loading real guests during bootstrap proof.
- Claiming Web, TUI, or interactive support from headless tests.
- Claiming guest process, socket, or registration cleanup from no-op adapter disposal.
