# ADR 0006: Hook and declarative-UI mediation boundary

- Status: Accepted; runtime implementation and fixture-scoped evidence slices recorded for `MI-HOOK-001`, `MI-HOOK-002`, `MI-UI-001`, `MI-UI-002`, and `MI-RATE-001`; network (`MI-NET-001`/`MI-NET-002`), raw-diagnostic environment (`MI-ENV-002`), and general guest cleanup remain `not-run`
- Date: 2026-12-26
- Depends on: ADR 0002 capability membrane (decision 6: validated declarative frames),
  ADR 0004 kernel runtime and supply chain
- Roadmap: `docs/membrane-roadmap.md` Phase F
- Contract: `docs/host-adapter-spec.md` §9–§10, `docs/declarative-ui-spec.md`,
  `docs/guest-sdk-core.md` §9–§10, `docs/host-policy-spec.md` §6–§7

## Context

At the time this ADR was accepted, the Phase F pi host adapter bridged exactly one guest
surface: approved tool registration and model-issued invocation. The adapter called only
`pi.on("session_start")`, `pi.on("session_shutdown")`, `pi.registerTool`, and
`pi.getAllTools`. There was no guest event-hook bridge and no UI-frame path. The runtime
cases `MI-HOOK-001`, `MI-HOOK-002`, `MI-UI-001`, `MI-UI-002`, and `MI-RATE-001` were
therefore feature-surface work, not evidence-only cases, and remained `not-run` pending the
per-case slices below.

Three layers already freeze the contract this gate must wire, without change:

1. The manifest `hooks` and `ui` groups
   (`src/membrane/manifest/manifest-schema.mjs`): closed hook enum
   `session_start, session_end, tool_call, tool_result, install, unload`;
   `canMutateToolArgs` false-only; `canBlockToolCall` boolean; UI slots
   `statusline, widget, panel, notification`; required `maxFrameBytes` (1..65536) and
   `maxHz` (1..10).
2. The declarative-UI frame contract (`docs/declarative-ui-spec.md`): closed node kinds
   (`text`, `label`, `list`, `group`, `spacer`) and style enum; control characters and
   escapes rejected before rendering, never normalized, stripped, or repaired; per-slot
   monotonic `revision`; byte and rate quotas; `E_SCHEMA_INVALID`/`E_RATE_LIMITED` at
   stage `ui`.
3. The Phase D pure decision modules (`src/membrane/policy/`): `ui-frame-guard`
   (synchronous, two-phase evaluate-then-commit, drop-whole, no raw frame content
   retained), `ui-decision`, `circuit-breaker` (per-instance strike threshold,
   `E_GUEST_QUARANTINED`), `decision-journal`, and `disposer-arena`.

The frozen wire namespace already contains `event.subscribe` and `ui.commit_frame`
(`RPC_METHODS`) and the `event` frame type; the guest SDK already validates
`ui.commit_frame` payloads and the closed hook vocabulary of the boot batch. What does
not exist is the host-side mediation: the kernel host-call surface currently carries only
`tool.call` (`KERNEL_HOST_CALL_METHODS` in `src/membrane/kernel/envelope.mjs`), and the
adapter has no event bridge, no shadow framebuffer, and no render sink.

The pinned pi 1.8.0 public API constrains the design:

- `pi.on("tool_call")` receives a mutable `event.input`; later handlers observe earlier
  mutations and no re-validation occurs. A handler may return a block result.
- `pi.on("tool_result")` supports middleware chaining and partial patches (`content`,
  `details`, `structuredContent`, `isError`, `usage`).
- The public events include `session_start` and `session_shutdown`; there is no
  `session_end`, `install`, or `unload` event.
- The extension UI context exposes text-safe sinks (`notify`, `setStatus`, and
  `setWidget` with a string array) alongside raw-render surfaces (component-factory
  `setWidget`/`setHeader`/`setFooter`/`custom`, `setEditorComponent`, theme access,
  `onTerminalInput`, and interactive dialogs).

## Decision

### 1. Hook mapping is closed, host-owned, and fail-closed

The adapter bridges exactly four manifest hooks:

| Manifest hook   | pi 1.8.0 event     | Bridged as                                             |
| --------------- | ------------------ | ------------------------------------------------------ |
| `session_start` | `session_start`    | plain `membrane.v1` event frame                        |
| `session_end`   | `session_shutdown` | plain `membrane.v1` event frame (guest name unchanged) |
| `tool_call`     | `tool_call`        | observe-only event frame                               |
| `tool_result`   | `tool_result`      | observe-only event frame (forward-only)                |

- `install` and `unload` have no pi 1.8.0 equivalent. A subscription to either is denied
  with a durable `E_CAP_DENIED` decision record; the adapter never fabricates the event.
  Boot continues for the other approved capabilities because neither hook is ever
  required. The manifest enum stays frozen; this is a policy denial, not a schema change.
- `tool_result` is forward-only in this slice. The frozen manifest has no result-patching
  flag, so a guest can never modify `content`, `details`, `structuredContent`, `isError`,
  or `usage`; adding one would be a schema change outside this gate.
- Every other pi event (`agent_*`, `turn_*`, `message_*`, `tool_execution_*`, `context`,
  `user_bash`, `input`, provider events) is never bridged. Default deny.
- No pi event object, `EventBus` reference, or handler closure crosses to the guest
  (`INV-HOST-001`, `INV-HOST-005`). Each bridged event is a frozen plain-data snapshot.

### 2. No argument mutation; blocking is lock-gated

- The guest receives a frozen snapshot of a `tool_call` event. pi's mutable `event.input`
  never crosses the boundary, and a guest-expressed mutation is ignored and logged
  (`MI-HOOK-001`: mutation ignored, denial traced). `canMutateToolArgs` remains
  false-only in the frozen schema; no schema change.
- pi's `tool_call` handler can return a block result. The adapter honors a guest block
  intent only when `canBlockToolCall === true` is approved in the manifest and lock.
  Otherwise the block intent is ignored — the tool proceeds with the original approved
  arguments — and the ignore is journaled. A block result carries only a bounded
  plain-text reason; no guest-controlled renderer or terminal content is ever attached.

### 3. Sender identity is host-owned (`MI-HOOK-002`)

- Every host-to-guest event frame is stamped by the adapter with `pluginId` and
  `instanceEpoch` taken from the wrapper-owned admission state.
- A subscription whose identity does not match the approved admission record is denied
  durably. A guest can never register as, or receive events for, another instance's
  identity, and cannot supply a sender field that the adapter honors.
- A stale event for a disposed or different epoch is dropped and never mutates host
  state; one instance cannot receive another instance's events (spec §9).

### 4. UI pipeline: validate, guard, journal, shadow, render

For every `ui.commit_frame`:

1. Validate the complete declarative tree (`docs/declarative-ui-spec.md` §3). Control
   characters, escapes, bidi overrides, and invisible formatting characters are rejected
   with `E_SCHEMA_INVALID` at stage `ui` — never normalized, stripped, or repaired.
2. Check the approved slot and instance identity.
3. Run the synchronous Phase D `ui-frame-guard`: per-slot byte bound `ui.maxFrameBytes`,
   strictly increasing per-slot `revision`, and accepted-commit rate `ui.maxHz` in a
   rolling 1000 ms window.
4. Journal the commit/drop decision before any effect (`INV-HOST-003`).
5. Update the shadow framebuffer (`slot -> { revision, frameBytes, lastCommittedFrame }`)
   only on commit (spec §10).
6. Render only from host-owned validated state, through the sinks in decision 5.

An over-limit frame is dropped whole with `E_RATE_LIMITED` at stage `ui`, quota-counted,
and journaled as `ui_frame_drop` with the slot, reason class, and instance epoch. No raw
frame content is retained (`INV-POL-006`). A dropped frame is never retried in a way
that bypasses the quota.

### 5. Render sinks: three text-safe methods; everything else is not guest-reachable

The only pi UI methods the adapter may use to render a guest frame:

| Slot           | Sink                       |
| -------------- | -------------------------- |
| `statusline`   | `setStatus(key, text)`     |
| `widget`       | `setWidget(key, string[])` |
| `notification` | `notify(text)`             |

- Slot keys are host-owned, derived from the admission identity, never guest-supplied.
  The guest supplies only declarative nodes; the host flattens the validated tree to
  text for the sink. The frozen SGR vocabulary is validated at the boundary, but the pi
  sinks receive text only: no raw escape is ever forwarded to pi (`INV-HOST-006`).
- `panel` has no pi text-safe sink in this slice. Panel frames are fully validated,
  quota-checked, journaled, and committed to the shadow framebuffer, but not rendered.
  Binding a panel sink, or removing `panel` from the admitted slots, is a documented
  follow-up decision recorded as an addendum to this ADR. Until then, approved panel
  content is shadow-only, and no raw stream, unvalidated render, or guest handle exists.
- Prohibited and never guest-reachable: the component-factory `setWidget` overload,
  `setHeader`, `setFooter`, `custom`, `setEditorComponent`, `theme`/`getAllThemes`/
  `getTheme`/`setTheme`, `onTerminalInput`, the interactive dialogs (`select`,
  `confirm`, `input`), the chrome mutators (`setWorkingMessage`, `setWorkingVisible`,
  `setWorkingIndicator`, `setHiddenThinkingLabel`), and any raw `TUI`, `Component`, or
  theme object.
- This ADR is the separate review that admits `notify`, `setStatus`, and the
  string-array `setWidget` overload as adapter render sinks under the host-adapter-spec
  §3 design-stop rule. All other UI-context surfaces remain prohibited for guest frames.

### 6. Flooding degrades the sender, not the host (`MI-RATE-001`)

- Every `ui_frame_drop` records one failure against the per-instance circuit breaker
  (`docs/host-policy-spec.md` §6) regardless of reason class (`maxFrameBytes`, `revision`,
  or `maxHz`); the tripping drop still returns its `E_RATE_LIMITED` drop response. After the
  configured strike threshold the instance is quarantined: every subsequent guest request is
  denied fail-closed at admission with `E_GUEST_QUARANTINED` /
  scope `ui.quarantine` (journaled per denial). Quarantine does not dispose the instance on
  trip; disposal follows normal session end or explicit disposal with zero retained
  resources. The adapter's configured failure threshold is a host input (currently 5, so the
  three-drop `MI-UI-002` fixture does not trip).
- Quarantined disposal follows the spec §12 sequencing: mark the instance terminal,
  terminate the backend, reject new guest work, settle pending requests, sweep epoch
  resources through the disposer arena, verify zero retained resources, and emit
  backend-exit evidence.
- One instance's breaker never gates another instance, and the shadow framebuffer is
  host-owned state that a dropped frame never mutates.

### 7. Epoch lifecycle

- Hook subscriptions and UI slot reservations are epoch-scoped resources swept by the
  disposer arena on trap, dispose, or reload (spec §12).
- No event or frame outlives its instance epoch. A reload sweeps the old epoch completely
  before the new epoch may subscribe to a hook or commit a frame.

### 8. Implementation surface this gate authorizes

- An adapter event bridge: pi `session_start`, `session_shutdown`, `tool_call`, and
  `tool_result` translated into plain event frames with epoch-scoped delivery.
- The kernel host-request surface extended from `capability.request`/`tool.call` to the
  already-frozen wire methods `event.subscribe` and `ui.commit_frame`. No new wire
  methods, frame types, error codes, or manifest-schema fields are introduced.
- A host UI mediation path: `ui.commit_frame` through the guard, journal, shadow
  framebuffer, and the decision-5 sinks.
- The Phase D pure modules consumed as-is, without modification: `ui-frame-guard`,
  `ui-decision`, `circuit-breaker`, `decision-journal`, and `disposer-arena`.
- One short-lived branch and PR per evidence case — `MI-HOOK-001` (mutation ignored and
  denial traced), `MI-HOOK-002` (forged sender rejected), `MI-UI-001` (escapes rejected
  at the declarative boundary), `MI-UI-002` (oversized, over-frequency, and stale-revision
  frames dropped and quota-counted), and `MI-RATE-001` (flood quarantined after the
  configured strike count) — each on the retained matrix (pi 1.8.0, Node.js 22.19.0,
  Ubuntu 24.04 x64, Windows x64) for both the QuickJS and Wasmtime backends.

### Reconciliation note: `MI-UI-001` wording

The adversarial table in `docs/bootstrap-verification-contract.md` originally stated the
expected result for `MI-UI-001` as "Non-SGR sequences stripped". The Phase F host path
rejects hostile sequences at the declarative boundary with `E_SCHEMA_INVALID` and never
repairs them (`docs/declarative-ui-spec.md` §3 and §6; `docs/host-adapter-spec.md` §15
records "rejected at the declarative boundary"). Rejection is stronger than stripping:
nothing non-SGR can reach the renderer, so the table's expected outcome holds. This
reconciliation PR aligns the table row to the rejection wording and records the passing
`PI-HOST-ADAPTER-UI-ESCAPE` evidence; `MI-UI-002` and `MI-RATE-001` were subsequently
recorded as passing fixture-scoped evidence in their own slices.

## Consequences

- The hooks and UI slices become implementable without new wire methods, frame types, or
  manifest/lock schema changes; the frozen manifest, lockfile, RPC, and SDK surfaces are
  reused as-is.
- `MI-HOOK-001`, `MI-HOOK-002`, `MI-UI-001`, `MI-UI-002`, and `MI-RATE-001` now have
  passing fixture-scoped real-host-adapter evidence on the retained matrix (recorded in
  `docs/bootstrap-verification-contract.md` and `docs/host-adapter-spec.md` §15/§16);
  network (`MI-NET-001`/`MI-NET-002`), raw-diagnostic environment (`MI-ENV-002`), and
  general guest cleanup remain `not-run`. This ADR proves nothing by itself.
- The host renderer surface stays text-only. No guest-controlled component, theme,
  dialog, or terminal input ever reaches pi.
- Panel rendering and styled rendering through the pi sinks are deferred to a later ADR
  addendum; `panel` frames remain shadow-only until then.
- Sole-maintainer review is not independent security approval; this limitation is
  recorded explicitly.

## Explicit non-claims

This ADR selects a mediation boundary and an implementation order. It does not prove:

- Hook enforcement, sender authentication, or block-gating in practice.
- UI-frame validation, quota enforcement, drop accounting, or quarantine in practice.
- Any host or platform support, Tier 1 UI rendering in pi TUI, or styled rendering.
- Guest cleanup for every host resource, or DSH/Cordis behavior.

Those require the per-case evidence named in `docs/bootstrap-verification-contract.md`
and `docs/host-adapter-spec.md` §15.
