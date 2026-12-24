# ADR 0004: Kernel runtime selection and supply chain

- Status: Implemented for the Phase E kernel-harness gate; host adapters remain unimplemented
- Date: 2026-12-13
- Depends on: ADR 0001 wrapper-managed trust bootstrap, ADR 0002 capability membrane
- Roadmap: `docs/membrane-roadmap.md` Phase E
- Runtime contract: `docs/kernel-runtime-spec.md`

> **Amended 2026-12-18:** the Wasmtime pin was bumped from `51.0.1` to `51.0.2` in response
> to three upstream advisories published 2026-12-17. See Amendment 1 at the end of this
> document; the original Decision text below records the 2026-12-13 selection unchanged.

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

Use the exact stable Rust and JavaScript-reactor parameters:

```text
wasmtime        51.0.1
wasmtime-wasi   not used
quickjs-wasi    3.7.1 (WASI reactor, QuickJS-NG 0.18.0)
serde_json      1.0.157
sha2            0.11.3
Rust toolchain  1.100.1
```

`52.0.0-rc.1` was available on 2026-12-05 but is a prerelease and is not accepted. `51.0.1`
is the latest stable patch release in the selected line and requires Rust 1.97.0 or newer.
The repository pins Rust 1.100.1 in the root `rust-toolchain.toml`; Cargo.lock records every
transitive crate.

The JavaScript runtime inside the daemon is the `quickjs-wasi` reactor artifact, SHA-256:

```text
4dc2ff0d041a35fa89e2b08158c4fd4b625aafd134a297eb8da33a99f776ee21
```

It is MIT-licensed wrapper code around QuickJS-NG `0.18.0` (MIT). The npm lockfile and the
verified WASM digest are its provenance record. The Node launcher and Rust daemon both
verify the digest; a missing or changed artifact fails closed. The daemon does not download
the artifact at runtime.

Wasmtime 51.0.1 was selected after reviewing the upstream advisories published 2026-12-04
and their fix versions. The material finding for this embedding is
`GHSA-pv4f-cfmc-gph7`: under fuel metering, Cranelift LICM could perform computation not
charged to fuel, enabling a high-severity CPU denial of service. It is fixed in 51.0.1.
The release also includes fixes for host-trap, table-growth, resource-destruction, and
component-model issues in the 51.0.0 line. Phase E compiles only the `cranelift`, `runtime`,
and `std` features, so the component model and WASI implementation crates are absent. The
daemon implements just the six WASI Preview 1 stubs that the QuickJS-WASI reactor imports,
with no filesystem preopens, environment, sockets, process creation, or inherited guest
descriptors. It installs no Wasmtime call hooks or host resource destructors. These choices
remove additional exposure but do not replace version pinning.

The earlier threat-model text referred to a “preemption-trap concern” without naming a
particular CVE. The concrete verified concern applicable here is the fuel/LICM advisory
above, and it is mitigated by pinning the patched release. No unnamed advisory is treated as
verified.

Run Wasmtime with the minimal feature set:

```text
cranelift, runtime, std
```

The component model, threads, and `wasmtime-wasi` are not compiled. The only guest-visible
WASI surface is the six stubs required by the pinned reactor: clock, random, three descriptor
stubs, and a discard-only write path. The reactor also imports explicit host-call,
interrupt, promise-rejection, module, and timezone functions. Only `host_call` can reach the
Node supervisor, and it accepts exactly the bounded `membraneRequest` JSON-string path.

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
JSON string payload. Both decode to a bounded UTF-8 string and then to strict plain JSON
before any policy evaluation. Functions, host objects, handles, and typed-array transferables
never cross the boundary.

Payload limits are derived from the manifest/SDK bounds and are stricter than the transport
buffers:

- At most 65,536 bytes per request or response payload.
- At most 64 in-flight host calls.
- At most one active guest call per instance in the Phase E harness.
- Unknown message fields, malformed JSON, invalid UTF-8, duplicate IDs, wrong instance or
  epoch, and oversized payloads fail closed.

### 6. Tier admission and artifact identity

The harness validates a candidate manifest and lockfile with the existing strict ingestion,
manifest/lock matching, static audit, and tier classifier before kernel start. Tier 0 and
Tier 1 proceed to the kernel; Tier 2 is refused. No host adapter exists in Phase E.

The harness reads the guest artifact bytes once, hashes that buffer, compares it to the
approved entry digest, and supplies those same bytes to the backend. The QuickJS worker
evaluates those bytes only inside QuickJS. The Wasmtime backend writes those exact bytes to a
wrapper-owned temporary file, the daemon verifies the digest again, and QuickJS-NG inside the
WASI reactor evaluates them. Node never dynamically imports, evaluates, or executes guest
bytes. This rules out a read-then-reopen substitution in the harness path, but it is not a
complete TOCTOU proof for the surrounding approval distribution and does not satisfy
`MI-INTEGRITY-001` by itself.

### 7. Policy parity is host-mediated protocol parity

Capability decisions are made in the Node host mediator for both backends. Parity means that
equivalent guest request sequences produce the same ordered decision semantics, codes,
stages, scopes, registration outcomes, denial side-effect absence, and terminal disposition
after normalizing generated IDs and timestamps.

Both backends now execute the same checked-in `.mjs` guest scenarios. The worker runs
Bellard QuickJS `2025-09-13+f1139494`; the daemon runs QuickJS-NG `0.18.0` inside Wasmtime.
Parity therefore means equivalent host-mediated decisions and effects for the same guest
source and scenario corpus, not byte-identical engine behavior or a claim that every
JavaScript language/plugin feature is compatible. The harness corpus is the compatibility
boundary; unsupported syntax, host APIs, plugin bundles, and adapters remain `not-run`.

### 8. Evidence is backend- and target-specific

Evidence from one backend, OS, architecture, Node version, Rust version, or runtime artifact
does not transfer to another. A QuickJS runtime `pass` is not Wasmtime evidence. A kernel
harness `pass` is not host-adapter, supported-host, Tier 2, or production evidence.

## Consequences

- The Phase E kernel-harness gate passes for checked-in fixtures on the retained CI matrix:
  Ubuntu 24.04 x64 and Windows x64 CI, Node 22.19.0/24.9.0, Rust 1.100.1, with 10/10
  normalized parity scenarios and RustSec audit clean.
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
- Compatibility with arbitrary JavaScript plugins, syntax, host APIs, or host adapters under
  either engine.
- Tier 2 OS sandboxing or native-bound plugin support.
- Real filesystem, network, secret, timer, renderer, or host-resource behavior.
- macOS, ARM, Web/TUI, DSH/Cordis, `dsh-Go`, production, or supported-host status.

## Amendment 1 — 2026-12-18: Wasmtime 51.0.2 (advisory response)

- Status: Implemented
- Supersedes: the Wasmtime pin in Decision §2 (`=51.0.1` → `=51.0.2`)

On 2026-12-17 three upstream advisories were published against Wasmtime `51.0.0`/`51.0.1`,
all fixed in `51.0.2` (published the same day):

- `GHSA-gcf4-4grr-pjg8` / RUSTSEC-2026-0691 (Moderate, CVSS v4 6.0): a nested Wasm entry on
  an async fiber receives a fresh `max_wasm_stack` budget, so a guest could exhaust the
  fiber stack and abort the host process. Impact requires the component model, async fibers
  (`call_async`), and a `max_wasm_stack` override larger than about half of
  `async_stack_size`; the default stack configuration is not affected.
- `GHSA-pjcp-54pf-p75p` / RUSTSEC-2026-0692 (High, CVSS v4 7.7): the Winch compiler
  miscompiles `table.copy`, `table.fill`, and `table.init`, which can let a guest corrupt
  host memory (sandbox escape). Impact is limited to the Winch compiler; Cranelift and
  Pulley are not affected.
- `GHSA-2fwf-9c8x-wc25` / RUSTSEC-2026-0693 (Low): a host function that moves its
  `Caller`/`Store` to another thread leaves the original thread's Wasm stack roots untraced
  during GC, so a guest could use dangling GC references to corrupt the GC heap and panic
  the host.

### Exposure analysis for this embedding

Verified against `runtime/wasmtime-daemon/src/main.rs` at this pin:

- The daemon compiles only core Wasm modules with the `cranelift`, `runtime`, and `std`
  features (`default-features = false`). The component model is not compiled, so the
  same-fiber re-entry path of `GHSA-gcf4-4grr-pjg8` cannot occur; no async call path
  (`call_async`) exists, and `Config` keeps the default stack settings, which the advisory
  states are unaffected even where fibers are used.
- The Winch compiler is not compiled: `wasmtime-internal-winch` is absent from the resolved
  lockfile graph, so `GHSA-pjcp-54pf-p75p` cannot occur.
- The daemon's only auxiliary thread is the epoch watchdog: a single thread
  shared by the whole process that holds an `Engine` clone plus a `Mutex`/`Condvar`-guarded
  deadline slot, and calls only `increment_epoch`. The increment happens under the same
  lock that arms and disarms the deadline, so a stale deadline can never interrupt the
  next guest invocation. No host function passes a
  `Caller`/`Store` to another thread, so `GHSA-2fwf-9c8x-wc25` cannot occur. The pinned
  QuickJS-NG guest also does not emit Wasm GC references.

None of the three advisories is exploitable in this configuration. The bump is still
required because the audit gate is version-based, the Decision §2 selection rationale
("latest stable patch release in the selected line") now points at `51.0.2`, and leaving a
known-vulnerable version pinned would contradict this ADR's own advisory-response process.

### Decision

Bump the exact pin `=51.0.1` → `=51.0.2` within the same `51.0.x` line. `52.0.0` remains
unavailable as stable: `52.0.0-rc.1` is still the only artifact on that line and stays
rejected per Decision §2. All ten `wasmtime*` crates move in lockstep to `51.0.2` (their
internal requirements are exact-pinned), and `Cargo.lock` records their registry checksums
as the provenance record. The Rust toolchain pin (1.100.1, root `rust-toolchain.toml`) is
unchanged; `51.0.2` does not raise the MSRV above it. The dependency set, feature set,
daemon configuration, protocol, and evidence semantics are otherwise unchanged.

### Consequences

- Per Decision §8, evidence does not transfer between versions: the kernel-harness direct
  baselines, protected suites, and parity scenarios were re-run on the retained CI matrix
  (Ubuntu 24.04 x64 and Windows x64 CI, Node 22.19.0/24.9.0, Rust 1.100.1) for the new pin
  before merge. The prior `51.0.1` evidence remains historical.
- The `cargo audit` gate is clean again on the locked graph.
- No claim changes: this remains a kernel-harness gate, not an OS sandbox, and proves no
  production confinement.
