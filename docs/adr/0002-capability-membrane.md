# ADR 0002: Capability Membrane for Membrane guests

- Status: Proposed design; implementation not started
- Date: 2026-12-09
- Depends on: ADR 0001 wrapper-managed trust bootstrap
- Roadmap: `docs/membrane-roadmap.md`

## Context

ADR 0001 establishes that a managed host reaches a trusted adapter before untrusted native code executes. That is necessary but not sufficient. Once a guest is admitted, it can call tools, subscribe to hooks, register commands, render UI, and access guest-provided storage. In-process Node.js isolation cannot safely contain an actively hostile guest.

`node:vm` is not a security boundary. Modern Node permissions are process-wide and cannot safely contain arbitrary JS once it runs. Bare worker threads share the same OS address space and native addon surface. Membrane therefore needs an explicit capability membrane and compatibility tiers for real-world TypeScript extensions.

## Decision

1. **Bootstrap remains the foundation.** ADR 0001 wrappers and adapters remain the trust boundary. Capability policy begins only after adapter readiness.
2. **Default deny.** Guests receive no host capability unless the approved manifest and lockfile grant it exactly.
3. **No host-core patches.** Guest bridging uses unpatched host extension/loader APIs.
4. **Tiered compatibility.** Tier 0 and Tier 1 run in an isolated capability kernel; Tier 2 runs out-of-process with explicit consent.
5. **No secrets in guest memory.** Host credentials are injected at the host egress boundary only.
6. **Declarative UI.** Tier 1 guests emit validated declarative frames; they never receive raw TTY writers, terminal handles, host DOM objects, or React refs.
7. **Fail closed.** Malformed manifests, tampered artifacts, capability escalation, trap events, circuit-breaker strikes, and protocol violations quarantine or destroy the guest rather than degrade open.
8. **Dual kernel strategy.** A portable QuickJS-WASI worker kernel may be implemented first, but it is not claimed as hardware-isolated security until the Wasmtime/dedicated-sandbox gate is met.
9. **Host-side disposer arena.** Host resources remain host-owned and are swept by plugin and instance epoch, even after guest crash.
10. **Evidence before support.** No kernel, adapter, OS sandbox, or compatibility tier is called supported until adversarial tests pass per target.

## Consequences

- Guests see a small RPC surface, not Node.js objects.
- Host integrations must tolerate two-phase boot and asynchronous guest UI commits.
- Tool registration requires namespace validation.
- Capability denied events become first-class traces.
- Rust/QuickJS runtimes require a dependency and supply-chain ADR before code.
- Existing pi proof tests remain bootstrap evidence only.
- DSH/Cordis and `dsh-Go` are separate targets and must not inherit host support claims.

## Non-goals

- Claiming capability policy is implemented by this ADR.
- Claiming `node:vm` or bare worker threads are sufficient isolation.
- Treating plugin row order as a trust boundary.
- Allowing Tier 2 plugins to run in-process.
- Starting runtime implementation before the manifest and lockfile specification is frozen.
- Claiming macOS, DSH Web, DSH TUI, pi TUI, or `dsh-Go` support.
