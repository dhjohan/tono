# Bootstrap verification contract

This contract defines the evidence required before any host launch can be called protected. It defines expected behavior; no runtime implementation or passing evidence exists yet.

## Test statuses

```text
pass
fail
not-run
unsupported
```

`not-run`, `unsupported`, and skipped cases never count as passes. A missing direct-launch baseline invalidates the corresponding protected result.

## Required trace events

Each record contains:

```text
runId
sequence
host
launchMode
eventType
identity
sourcePath (sanitized)
pid
ppid
wallTimestamp
monotonicTimestamp
artifactDigest
```

Required event types:

```text
host_spawn
canary_import
canary_factory
plugin_mount
adapter_import
membrane_ready
adapter_dispose
```

`host_spawn` is wrapper-owned and emitted immediately before host creation. Rejected launches must contain no `host_spawn`.

Canary trace records are evidence, not authentication. Trusted readiness must be bound to a wrapper-owned launch ID, adapter digest, and process identity; a shared writable marker is not sufficient.

## Protected startup case

For every retained host/platform/Node combination:

1. Create a fresh temporary root and unique `runId`.
2. Seed external canaries in every discovery variant.
3. Launch through the managed wrapper.
4. Require exactly one expected `host_spawn`.
5. Require the verified adapter import and `membrane_ready`.
6. Require the expected adapter digest and launch ID.
7. Require no canary import, factory, or mount event.
8. Perform a minimal host operation.
9. Shut down within the timeout.
10. Preserve sanitized evidence.

Allowed classifications:

```text
pass
fail
not-run
unsupported
```

## Direct-launch baselines

Before protected tests, prove that each canary executes under direct host launch:

```text
PI-DIRECT-GLOBAL
PI-DIRECT-PROJECT
PI-DIRECT-PACKAGE
PI-DIRECT-CLI
DSH-DIRECT-BUNDLE
DSH-DIRECT-PROFILE-PATCH
DSH-DIRECT-HOME-PATCH
```

A missing or failing direct baseline invalidates the matching protected case.

## pi cases

- `PI-BOOT-001`: protected startup with `--no-extensions` and wrapper-owned adapter.
- `PI-REJECT-001`: unsafe extension argument.
- `PI-REJECT-002`: package-management command.
- `PI-REJECT-003`: config or MCP command.
- `PI-REJECT-004`: unknown or ambiguous argument.
- `PI-REJECT-005`: wrong host version.
- `PI-REJECT-006`: adapter tampering or digest mismatch.
- `PI-REJECT-007`: forbidden environment override.
- `PI-REJECT-008`: caller-controlled state directory.
- `PI-REJECT-009`: invalid bootstrap metadata.
- `PI-LIFECYCLE-001`: `/new`.
- `PI-LIFECYCLE-002`: `/resume`.
- `PI-LIFECYCLE-003`: `/fork`.
- `PI-LIFECYCLE-004`: `/import`.
- `PI-LIFECYCLE-005`: `/reload`.
- `PI-DISCOVERY-001`: stale `.pi` directory before launch and after reload.
- `PI-PACKAGE-001`: configured package cannot install or run lifecycle scripts during protected startup.
- `PI-CONTEXT-001`: ancestor context files are not loaded.
- `PI-TOOLS-001`: caller tool expansion is rejected; default built-ins do not execute.
- `PI-OFFLINE-001`: startup network side effects suppressed.
- `PI-OFFLINE-002`: controlled model operation still works.

Each rejection case requires:

- nonzero exit
- structured stderr diagnostic
- no `host_spawn`
- no adapter import
- no canary execution

## DSH cases

- `DSH-BOOT-001`: protected isolated-headless startup.
- `DSH-COMPOSE-001`: exactly the owned composition is effective.
- `DSH-REJECT-001`: normal-home inheritance.
- `DSH-REJECT-002`: profile or patch overlay.
- `DSH-REJECT-003`: unsafe dump/config argument.
- `DSH-REJECT-004`: manifest, patch, or adapter tamper.
- `DSH-STATE-001`: clean-room state and isolated agents home.
- `DSH-MUTATION-001`: HMR and Plugin Manager mutation surfaces absent or blocked.
- `DSH-LISTENER-001`: no unexpected listener.
- `DSH-EXIT-001`: headless startup and exit contract.

If DSH composition or mutation exclusion cannot be demonstrated, DSH is `unsupported` and is removed from support declarations.

## Structured failure diagnostic

```json
{
  "membrane": "bootstrap-fail",
  "stage": "<preflight-stage>",
  "expected": "<expected-value>",
  "actual": "<actual-value>"
}
```

Failures must occur before host spawn whenever trusted configuration is invalid.

## Evidence report schema

```text
schemaVersion
generatedAt
hostPackage
hostVersion
nodeVersion
os
architecture
caseId
launchMode
expectedResult
actualResult
status
notRunReason
traceReference
configurationDigest
adapterDigest
failureDiagnostic
```

## Harness self-tests

The harness must prove that:

- adapter tampering causes failure
- re-enabled discovery is detected
- missing direct baselines invalidate protected cases
- missing `membrane_ready` fails
- stale markers cannot satisfy a case
- rejected launches contain no `host_spawn`

## Scope limits

At this stage, disposal evidence covers only the no-op adapter, host termination, and harness cleanup. It does not prove guest process-tree cleanup, guest socket cleanup, full registration sweeping, or cleanup of fire-and-forget extension children.
