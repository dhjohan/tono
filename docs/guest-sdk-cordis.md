# Cordis/DSH guest SDK sketch

- Status: Contract sketch only; DSH/Cordis remains excluded
- Date: 2026-12-10
- Companion documents: `docs/guest-sdk-core.md`, `docs/dsh-protected-profile.md`,
  `docs/bootstrap-verification-contract.md`

## 1. Purpose and boundary

This document sketches how the frozen guest SDK vocabulary would map onto a future
Cordis/DSH adapter. It is a sketch, not an implementation contract: no Cordis adapter
exists, and this document claims no DSH/Cordis support of any kind.

DSH/Cordis remains excluded from support until Stage 1 DSH runtime composition
reconnaissance passes for the pinned release, as required by `docs/dsh-protected-profile.md`.
In the verification contract, the DSH case matrix is `not-run` or `unsupported`, and those
statuses are never passes.

## 2. Runtime composition reconnaissance comes first

DSH/Cordis support requires runtime composition reconnaissance before any payload mapping
can be implemented. At minimum, the pinned release must demonstrate:

- A reproducible isolated home and profile composition containing exactly the owned set.
- No untrusted plugin, package, or native code executing before the trusted adapter.
- Mutation surfaces (HMR, Plugin Manager, profile and patch overlays) absent or disabled.
- A clean-room agents home with no inherited instructions, sessions, or credentials.
- Verified digests for every manifest, patch, and adapter, bound to the launch ID.

Until reconnaissance records these properties against the exact pinned release
(`@deepseek-ai/dsh@0.2.2-rc.5` and matching official packages), this sketch stays
non-normative and unimplementable.

## 3. The vocabulary is host-agnostic; the support is not

`docs/guest-sdk-core.md` is written host-agnostically: payload schemas over the frozen
`membrane.v1` methods, with no transport, no host objects, and no host-specific surface.
That is deliberate — the same payload vocabulary must be reusable across hosts.

Host-agnostic vocabulary is not host support. No Cordis adapter exists, so nothing has
validated these payloads against a real DSH/Cordis plugin surface. A future adapter would
have to re-derive, per exact host version:

- Which public plugin surface carries adapter readiness and how it is authenticated.
- Which phases resolve `capability.request` decisions from approved scope only.
- Which phases carry `event.subscribe`, the atomic `tool.register` batch, and optional
  `ui.commit_frame` traffic, in the frozen boot order.
- What the guest never receives, mirroring the pi mapping's boundary list.

## 4. Evidence boundaries

- Headless evidence would not establish Web or TUI support. DSH headless passes say nothing
  about any Web/TUI surface; each surface needs its own evidence.
- No macOS evidence exists or is planned by this document; macOS remains excluded until
  tested on macOS.
- Composition evidence would not prove capability enforcement, guest confinement, or native
  sandboxing; those are separate gates with their own evidence.
- DSH/Cordis evidence never inherits to `dsh-Go`, which is a separate uninvestigated target.
- `not-run` and `unsupported` are honest statuses, never passes.

## 5. Explicit non-claims

This document does not implement or prove:

- DSH/Cordis support; DSH/Cordis remains excluded.
- `dsh-Go` support.
- Any Web/TUI surface support.
- macOS support.
- Capability enforcement, guest confinement, or tier enforcement.
- Production deployment readiness.
- Host support beyond any retained, tested, target-specific matrix.
