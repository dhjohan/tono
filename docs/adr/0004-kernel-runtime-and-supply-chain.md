# ADR 0004: Kernel runtime selection and supply chain

- Status: Accepted for Phase E implementation
- Date: 2026-12-13
- Depends on: ADR 0001 wrapper-managed trust bootstrap, ADR 0002 capability membrane
- Roadmap: `docs/membrane-roadmap.md` Phase E
- Runtime contract: `docs/kernel-runtime-spec.md`

## Context

Phase E requires actual guest execution with resource containment. The Phase B/C/D
schema, SDK, and policy layers are analysis and decision layers only; none of them
executes guest code or confines a guest.

The roadmap fixes the implementation order:

1. QuickJS-WASI worker fallback.
2. Wasmtime Rust daemon.
3. Both kernels produce equivalent host-mediated capability decisions and fail closed.

The isolation kernel is the only future confinement boundary for Tier 0/Tier 1 guests.
No dependency may be added before its provenance, license, advisory state, update path, and
failure behavior are reviewed. The current repository has no build step and no runtime
dependencies outside Node.js.

## Decision

### 1. QuickJS-WASI worker first

Use the following exact npm packages:

```text
quickjs-emscripten-core                 0.32.0
@jitl/quickjs-wasmfile-release-sync    0.32.0
@jitl/quickjs-ffi-types                0.32.0 (transitive)
```

Do not depend on the `quickjs-emscripten` umbrella package or its debug/asyncify variants.
The umbrella package installs variants that Phase E does not use. The `release-sync`
variant carries a separate QuickJS WebAssembly artifact and supports Node.js ESM.

The selected variant vendors QuickJS `2025-09-13+f1139494` from
`https://github.com/bellard/quickjs/commit/f1139494d18a2053630c5ed3384a42bb70db3c53`.
QuickJS and the wrapper are MIT licensed; the licenses are preserved in the installed
package metadata. The distributed WASM artifact SHA-256 observed from
`@jitl/quickjs-wasmfile-release-sync@0.32.0` is:

```text
105c3bed22d457e43e3d1c3c1c6959fda62a8fe06f0fc8a985303c3a2be72232
```

The repository lockfile and installed artifact digest are the runtime provenance record.
A deliberate package or WASM digest change requires a new reviewed dependency change. The
harness verifies the installed digest before instantiation; an absent or mismatched artifact
fails closed and is never downloaded at runtime.

The package contains no native addon and needs no lifecycle script to produce its shipped
WASM artifact; `.npmrc` disables lifecycle scripts for every repository install regardless
of the dependency's maintainer-only `prepare` entry. Runtime loading is performed from the
installed package by the trusted worker entry, never by guest code.

The QuickJS worker uses the host Node.js WebAssembly implementation inside a dedicated
worker. It is an experimental fallback: a Node worker and the Node WebAssembly heap are not
hardware or OS isolation. A native engine or Node.js compromise is outside the guarantee.

### 2. Wasmtime daemon second

Use the exact stable Rust release:

```text
wasmtime       51.0.1
wasmtime-wasi  not used
wat            1.263.0 (harness module parsing only)
```

`52.0.0-rc.1` was available on 2026-12-05 but is a prerelease and is not accepted. `51.0.1`
is the latest stable patch release in the selected line and requires Rust 1.97.0 or newer.
The repository pins Rust 1.100.1 in `rust-toolchain.toml`; Cargo.lock records every
transitive crate.

Wasmtime 51.0.1 was selected after reviewing the upstream advisories published 2026-12-04
and their fix versions. The material finding for this embedding is
`GHSA-pv4f-cfmc-gph7`: under fuel metering, Cranelift LICM could perform computation not
charged to fuel, enabling a high-severity CPU denial of service. It is fixed in 51.0.1.
The release also includes fixes for host-trap, table-growth, resource-destruction, and
component-model issues in the 51.0.0 line. Phase E uses core WebAssembly, no component model,
no call hooks, no host resource destructors, no WASI HTTP, and no WASI at all; those choices
remove additional exposure but do not replace version pinning.

The earlier threat-model text referred to a “preemption-trap concern” without naming a
particular CVE. The concrete verified concern applicable here is the fuel/LICM advisory
above, and it is mitigated by pinning the patched release. No unnamed advisory is treated as
verified.

Run Wasmtime with a minimal feature set:

```text
cranelift, runtime, std, wat
```

Disable the component model, WASI, threads, GC, function references, and call hooks. The
daemon offers no WASI imports, filesystem preopens, environment, sockets, clocks, or process
spawning to guests. It accepts only a core WebAssembly module that imports the
Membrane test-boundary host function.

### 3. One runtime container per guest instance

Use one worker per QuickJS instance and one daemon subprocess per Wasmtime instance. This
gives each instance an independent termination handle and prevents a trap in one instance
from poisoning another.

The Node supervisor owns instance identity, epoch fencing, deadlines, policy mediation,
request cancellation, and evidence. A backend never decides a capability. Every guest
request returns to the shared host mediator, which calls the existing Phase D evaluators and
journals a decision before any associated effect.

### 4. Deadlines are outside guest control

The QuickJS worker contains a QuickJS interrupt handler and a memory limit, but the parent
supervisor always holds an independent wall-clock deadline and terminates the worker on
expiry. The interrupt handler is host code, not guest code.

The Wasmtime daemon configures fuel, epoch interruption, and store memory limits. A daemon
timer advances the epoch and the parent supervisor holds a second wall-clock deadline that
kills the daemon if the daemon itself stops responding. A trap is terminal: the instance is
destroyed and never resumed.

### 5. Transport is bounded plain bytes

QuickJS uses a fixed-size SharedArrayBuffer request/response slot and a notification-only
`postMessage`. Wasmtime uses newline-delimited JSON control frames on stdio with a bounded
base64 payload. Both decode to a bounded UTF-8 string and then to plain JSON before any
policy evaluation. Functions, host objects, handles, and typed-array transferables never
cross the boundary.

Payload limits are derived from the manifest/SDK bounds and are stricter than the transport
buffers:

- At most 65,536 bytes per request or response payload.
- At most 64 in-flight host calls.
- At most one active guest call per instance in the Phase E harness.
- Unknown message fields, malformed base64, invalid UTF-8, duplicate IDs, wrong instance or
  epoch, and oversized payloads fail closed.

### 6. Tier admission and artifact identity

The harness validates a candidate manifest and lockfile with the existing strict ingestion,
manifest/lock matching, static audit, and tier classifier before kernel start. Tier 0 and
Tier 1 proceed to the kernel; Tier 2 is refused. No host adapter exists in Phase E.

The harness reads the guest artifact bytes once, hashes that buffer, compares it to the
approved entry digest, and supplies those same bytes to the backend. QuickJS evaluates those
bytes as a script/module only inside QuickJS; Wasmtime compiles those bytes as a core module.
Node never dynamically imports, evaluates, or executes guest bytes. This rules out a
read-then-reopen substitution in the harness path, but it is not a complete TOCTOU proof for
the surrounding approval distribution and does not satisfy `MI-INTEGRITY-001` by itself.

### 7. Policy parity is host-mediated protocol parity

Capability decisions are made in the Node host mediator for both backends. Parity means that
equivalent guest request sequences produce the same ordered decision semantics, codes,
stages, scopes, registration outcomes, denial side-effect absence, and terminal disposition
after normalizing generated IDs and timestamps.

Phase E does **not** claim that Wasmtime executes the same JavaScript source as QuickJS. The
QuickJS backend's Tier 0/Tier 1 language surface is JavaScript. The initial Wasmtime backend
runs core WebAssembly scenario guests. Running arbitrary JavaScript guest bundles under the
Wasmtime daemon remains `not-run`. This limitation is explicit in evidence and status
documentation; it is not hidden as parity.

### 8. Evidence is backend- and target-specific

Evidence from one backend, OS, architecture, Node version, Rust version, or runtime artifact
does not transfer to another. A QuickJS runtime `pass` is not Wasmtime evidence. A kernel
harness `pass` is not host-adapter, supported-host, Tier 2, or production evidence.

## Consequences

- Phase E adds runtime dependencies and a Rust build, which requires new required CI jobs,
  locked installs, and advisory gates.
- The existing architecture guard must be narrowed deliberately: `node:worker_threads` is
  allowed only in the designated QuickJS worker/supervisor boundary; `node:child_process` is
  allowed only in the designated Wasmtime launcher. The blanket prohibition remains for all
  policy, schema, and SDK sources, and `node:vm` remains forbidden everywhere.
- The kernel test harness becomes a long-running test surface with watchdogs and process
  cleanup assertions. Runtime cases cannot be substituted by schema-layer tests.
- QuickJS remains an experimental fallback. Wasmtime process separation is stronger than a
  bare worker but is not an OS sandbox and is not a Tier 2 contract.
- Phase F host adapters remain required before any claim about real pi, Cordis/DSH, guest UI,
  real egress, real secrets, or host cleanup.

## Explicit non-claims

This ADR selects dependencies and boundaries; it proves no confinement by itself. It does
not establish:

- Capability enforcement for a supported host.
- Guest safety before/after a kernel engine compromise.
- JavaScript compatibility under Wasmtime.
- Tier 2 OS sandboxing or native-bound plugin support.
- Real filesystem, network, secret, timer, renderer, or host-resource behavior.
- macOS, ARM, Web/TUI, DSH/Cordis, `dsh-Go`, production, or supported-host status.
