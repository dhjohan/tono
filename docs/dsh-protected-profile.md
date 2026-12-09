# DSH protected profile

- Status: Provisional; runtime composition not yet proven
- Host pin: `@deepseek-ai/dsh@0.2.2-rc.5` and matching official packages
- Current decision: **Excluded from support until Stage 1 DSH reconnaissance passes**

This document defines the required DSH composition for `membrane-dsh`. It does not claim that the pinned release supports it. Exact environment-variable names, profile manifests, patch paths, dump commands, and lifecycle controls must be confirmed against the pinned source and runtime before implementation.

## Required composition

The protected launch must use an isolated DSH home containing exactly:

```text
@deepseek-ai/dsh@0.2.2-rc.5
@deepseek-ai/dsh-base@0.2.2-rc.5
@deepseek-ai/dsh-headless@0.2.2-rc.5
Membrane adapter
Membrane-owned profile patch
Membrane-owned home patch
```

The invariant is no untrusted composition before the trusted adapter. The adapter does not have to be the first plugin overall; no untrusted native code may execute first.

## Rejected designs

- Normal profile sibling plugin.
- Dedicated profile under the normal home.
- Patch overlay that attempts to remove untrusted rows from an inherited composition.
- Plugin row ordering as a trust boundary.
- Shared user patch overlays or shared agents content.
- HMR or Plugin Manager mutation surfaces in a protected session.
- Reliance on version compatibility as a Membrane trust decision.
- Private APIs or host patches.

## Clean-room state

The isolated environment must not inherit:

- normal credentials or auth files
- sessions or history
- settings
- skills or instructions
- `.env` files
- normal profile or home patch
- normal agents home

The agents home must be isolated. Shared agents content can inject instructions into model context even without native code execution.

## Preflight and integrity

Before spawn:

1. Verify exact DSH, base, headless, and adapter versions.
2. Resolve executable/package identity and ownership.
3. Verify every manifest, profile patch, home patch, and adapter digest.
4. Verify the isolated home identity and that it contains no unowned composition.
5. Reject caller-controlled profile, patch, package, home, dump, or mutation arguments.
6. Capture a sanitized golden effective configuration.
7. Bind the launch ID to all verified digests.
8. Fail before spawn on missing, inconsistent, or tampered configuration.

## Runtime restrictions

- No user profile or patch overlays.
- No plugin installation, removal, or update commands.
- No HMR-driven composition changes.
- No Plugin Manager mutation surfaces.
- External file changes affect only a later launch after full revalidation.
- No unexpected listener or service may be started by the protected composition.

## Exclusion criteria

DSH must be formally excluded if any of the following cannot be demonstrated with the exact pinned release:

- a reproducible isolated home and profile composition
- no untrusted composition before the adapter
- mutation surfaces safely absent or disabled
- clean-room agents context
- an effective configuration with verified digests
- no requirement for private APIs or host patches

## Evidence boundaries

- DSH headless evidence does not establish DSH Web or TUI support.
- A clean effective config does not prove guest capability enforcement or native sandboxing.
- No protected DSH launch may be claimed until its startup-order and rejection evidence is recorded per OS, architecture, and Node.js version.
