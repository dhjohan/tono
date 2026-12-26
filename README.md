# tono

tono is the repository for Membrane: fail-closed launch wrappers intended to ensure that supported pi and DSH coding-agent hosts reach trusted adapter initialization before any untrusted native extension executes.

## Status

**Bootstrap proof, pure policy/schema layers, and Phase E kernel harness.** Repository hardening, pi protected-launch bootstrap/rejection/lifecycle evidence, strict manifest/lock/static-audit validation, guest SDK payload schemas, and the Phase D pure host-policy layer are implemented for their stated evidence levels. The Phase E kernel harness now runs checked-in fixture scenarios through a QuickJS-WASI worker and a pinned Wasmtime daemon, including CPU, memory, crash-disposal, direct-baseline, and cross-kernel parity cases.

This is not host support: no pi/DSH host capability adapter has passed a supported-host gate, and there is no arbitrary guest-bundle compatibility, real host IO evidence, Tier 1/2 support, OS sandbox, or production isolation. Phase F (pi host adapter) has fixture-scoped evidence on the retained targets (startup, tool call, result-bound sanitization, environment probe, reload, lifecycle, crash, tool denials/collision) but remains partial and is not a supported host; Phase G Tier 2 evidence is harness-qualification only. DSH/Cordis remain unproven and excluded until protected composition is verified; `dsh-Go` is a separate excluded target.

The intended protection boundary is limited to future `membrane-pi` and `membrane-dsh` managed launches. Direct host invocation through `pi`, `dsh`, `npx`, npm scripts, IDEs, SDK embeddings, packaged applications, or executable paths is outside that boundary.

## Development

Requirements: Node.js 22.19.0 or newer and npm. The Phase E Wasmtime harness also requires Rust 1.100.1, pinned by `rust-toolchain.toml`.

```sh
npm ci
npm run check:ci
npm run kernel:quickjs
npm run kernel:wasmtime
npm run kernel:parity
```

`npm run check:ci` validates formatting, ESLint rules, strict JavaScript type checking, Node's built-in tests, and dependency advisories. Kernel evidence commands require their documented runtime artifacts and write only ignored raw reports. Dependencies install with lifecycle scripts disabled by default through `.npmrc`.

Optional local pre-commit secret scanning uses the pinned Gitleaks hook:

```sh
pre-commit install
pre-commit run --all-files
```

CI runs the same class of secret scan over complete Git history. See `CONTRIBUTING.md` for Git discipline and `AGENTS.md` for repository-specific engineering rules.

## Security

No security support is claimed until its exact host, Node.js, OS, architecture, and launch-surface tests pass. Report vulnerabilities privately using the process in `SECURITY.md`; do not open public issues for exploitable findings.

## License

MIT. See `LICENSE`.
