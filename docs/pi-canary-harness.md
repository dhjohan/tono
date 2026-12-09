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
```

The package-discovery baseline is not implemented in this slice. It must be added before claiming the full direct baseline matrix.

## Acceptance

A case passes only when:

- the host process exits successfully
- the harness-written `host_spawn` event is present
- the canary's `canary_import` and `canary_factory` events are present
- all trace records validate against the strict trace schema

Raw traces and reports are written under `reports/bootstrap/raw/` and are git-ignored.

## Boundaries

- This does not prove protected launch ordering.
- This does not test lifecycle, reload, context, tools, network behavior, or guest capabilities.
- This does not prove Windows/macOS compatibility by itself; CI runs the direct baselines on each configured OS.
- DSH is excluded from this slice.
