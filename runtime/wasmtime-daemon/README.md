# Membrane Wasmtime daemon

One process per kernel-harness guest. The daemon executes an approved `.mjs` guest inside
the pinned `quickjs-wasi` WASI reactor under Wasmtime `51.0.2`.

The daemon:

- verifies the runtime WASM and guest source SHA-256 values supplied by the wrapper;
- implements only the six WASI stubs the reactor imports plus the QuickJS host-call
  bridge;
- exposes one guest host function, `membraneRequest`, which sends a bounded JSON string to
  the Node host supervisor and waits for its response;
- applies Wasmtime fuel, an epoch deadline, and store memory limits;
- never exposes WASI filesystem, sockets, environment, process creation, or CLI arguments
  to guest JavaScript;
- prints only newline-delimited control JSON on stdout.

A trapped guest is destroyed with the process and is never resumed. This daemon is not an
OS sandbox and makes no Tier 2 or supported-host claim.

## Commands

Built and exercised through the repository harness with the root Rust 1.100.1 toolchain:

```sh
cargo fmt --manifest-path runtime/wasmtime-daemon/Cargo.toml -- --check
cargo clippy --locked --manifest-path runtime/wasmtime-daemon/Cargo.toml --all-targets -- -D warnings
cargo test --locked --manifest-path runtime/wasmtime-daemon/Cargo.toml
cargo audit --file runtime/wasmtime-daemon/Cargo.lock
npm run kernel:wasmtime
```

The raw daemon protocol is internal and wrapper-owned.
