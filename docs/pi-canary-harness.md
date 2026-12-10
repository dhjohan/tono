# pi direct canary harness

This document describes the first direct-launch canary slice. It is test infrastructure only and does not claim host support or protected-launch behavior.

## Fixtures

```text
fixtures/bootstrap/trace-event.mjs
fixtures/bootstrap/canary-pi.mjs
fixtures/bootstrap/no-op-adapter-pi.mjs
```

The canary records module import and factory execution. The no-op adapter records import, readiness, and disposal. Both write only to the harness-provided raw trace directory.

## Harness

```text
scripts/bootstrap/run.mjs
```

Run:

```sh
npm ci
npm ci --prefix fixtures/host-investigation/pi --ignore-scripts
node scripts/bootstrap/run.mjs direct
```

The harness requires Node.js `22.19.0` or newer and the exact pi `1.8.0` fixture. It uses pi's `--help` startup path to trigger extension loading without invoking a model or needing provider credentials.

## Direct baselines currently implemented

```text
PI-DIRECT-CLI
PI-DIRECT-GLOBAL
PI-DIRECT-PROJECT
PI-DIRECT-PACKAGE
```

The full direct baseline matrix for pi is implemented.

## Acceptance

A case passes only when:

- the host process exits successfully
- the harness-written `host_spawn` event is present
- the canary's `canary_import` and `canary_factory` events are present
- all trace records validate against the strict trace schema

Raw traces and reports are written under `reports/bootstrap/raw/` and are git-ignored.

## Protected startup proof

Run:

```sh
node scripts/bootstrap/protected-run.mjs protected
```

The wrapper is `scripts/bootstrap/membrane-pi.mjs` with launch logic in `src/bootstrap/membrane-pi.mjs`. It verifies the exact host package/lockfile version, host executable, adapter digest file, trusted adapter digest, protocol version, run ID, and environment overrides before spawn.

Adapter digest files (`fixtures/bootstrap/*.sha256`) are parsed by the single anchored parser in `src/bootstrap/adapter-digest.mjs`: after removing trailing `\r`, `\n`, space, and tab characters, the entire file content must be exactly 64 lowercase hex characters. Any other trailing content — including a `sha256sum`-style filename suffix — is rejected at stage `adapter-digest-config`.

The protected case seeds canaries in all four direct-launch discovery paths and passes only when:

- the host exits successfully
- exactly one wrapper-written `host_spawn` event appears
- one `adapter_import` event appears with the trusted adapter digest
- one `membrane_ready` event appears
- zero canary import, canary factory, or plugin mount events appear

Rejected launches are tested with:

```sh
node scripts/bootstrap/protected-run.mjs reject
```

A rejection case passes only when:

- the wrapper exits nonzero
- stderr contains the structured `membrane`/`stage`/`expected`/`actual` diagnostic
- the trace contains no `host_spawn` event

## Lifecycle invariants

Run:

```sh
node scripts/bootstrap/lifecycle-run.mjs lifecycle
```

This drives protected pi in RPC mode and covers:

```text
PI-LIFECYCLE-NEW
PI-LIFECYCLE-RESUME
PI-LIFECYCLE-IMPORT
PI-LIFECYCLE-FORK
PI-LIFECYCLE-RELOAD
```

Resume, import, and fork use a valid local session artifact. Reload uses a lifecycle-only test adapter command that calls the supported extension reload action. Each case seeds the same external canary surfaces and requires zero canary or plugin events. A trace must contain `host_spawn`, an adapter import, and adapter readiness.

For `PI-LIFECYCLE-RELOAD`, the evidence additionally requires a post-reload `adapter_dispose` followed by a post-reload `membrane_ready`. The pinned host re-initializes the already-loaded adapter module on reload; it does not emit a second `adapter_import`. Startup-only readiness events do not satisfy this case, and the loader-order claim is limited to this tested host/Node/OS combination.

The lifecycle test adapter is a fixture, not a production adapter. No TUI lifecycle claim is made.

## Boundaries

- This pi slice proves protected startup ordering, rejection behavior, and the tested RPC lifecycle paths for the exact host/Node/OS combination tested.
- It does not test TUI interactions, context injection, tool policy, network behavior, guest capabilities, or guest cleanup.
- It does not prove Windows/macOS compatibility by itself; CI runs these baselines on each configured OS.
- DSH is excluded from this slice.
- No-op adapter disposal is not guest cleanup evidence.
