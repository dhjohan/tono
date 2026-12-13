import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import test from 'node:test';

const cargoToml = readFileSync(
  new URL('../../runtime/wasmtime-daemon/Cargo.toml', import.meta.url),
  'utf8',
);
const cargoLock = readFileSync(
  new URL('../../runtime/wasmtime-daemon/Cargo.lock', import.meta.url),
  'utf8',
);
const rustToolchain = readFileSync(new URL('../../rust-toolchain.toml', import.meta.url), 'utf8');
const daemonSource = readFileSync(
  new URL('../../runtime/wasmtime-daemon/src/main.rs', import.meta.url),
  'utf8',
);
const backendSource = readFileSync(
  new URL('../../src/membrane/kernel/wasmtime/backend.mjs', import.meta.url),
  'utf8',
);
const packageJson = JSON.parse(
  readFileSync(new URL('../../package.json', import.meta.url), 'utf8'),
);
const workflow = readFileSync(
  new URL('../../.github/workflows/kernel-runtime.yml', import.meta.url),
  'utf8',
);
const gitignore = readFileSync(new URL('../../.gitignore', import.meta.url), 'utf8');

test('the Wasmtime daemon pins Wasmtime, Rust, and the QuickJS-WASI reactor exactly', () => {
  assert.match(cargoToml, /wasmtime\s*=\s*\{ version = "=51\.0\.1"/);
  assert.match(cargoToml, /serde_json = "=1\.0\.157"/);
  assert.match(cargoToml, /sha2 = "=0\.11\.3"/);
  assert.doesNotMatch(cargoToml, /wasmtime-wasi/);
  assert.match(rustToolchain, /channel = "1\.100\.1"/);
  assert.match(cargoLock, /name = "wasmtime"\nversion = "51\.0\.1"/);
  assert.equal(packageJson.dependencies['quickjs-wasi'], '3.7.1');
  assert.equal(packageJson.scripts['kernel:wasmtime'], 'node scripts/kernel/wasmtime-evidence.mjs');
  assert.match(backendSource, /4dc2ff0d041a35fa89e2b08158c4fd4b625aafd134a297eb8da33a99f776ee21/);
});

test('the daemon enforces fuel, epoch, memory, and bounded host-call controls', () => {
  assert.match(daemonSource, /config\.consume_fuel\(true\)/);
  assert.match(daemonSource, /config\.epoch_interruption\(true\)/);
  assert.match(daemonSource, /StoreLimitsBuilder::new\(\)/);
  assert.match(daemonSource, /qjs_set_memory_limit/);
  assert.match(daemonSource, /set_epoch_deadline/);
  assert.match(daemonSource, /host_call/);
  assert.match(daemonSource, /membraneRequest/);
  assert.match(daemonSource, /MAX_PROTOCOL_LINE_BYTES/);
  assert.doesNotMatch(daemonSource, /wasmtime_wasi/);
  assert.doesNotMatch(daemonSource, /std::process::Command/);
  assert.doesNotMatch(daemonSource, /std::env::var/);
  assert.doesNotMatch(daemonSource, /\bunsafe\b/);
  assert.doesNotMatch(daemonSource, /TcpStream|UdpSocket/);
});

test('the daemon source and build output are covered by the kernel boundary', () => {
  assert.equal(
    existsSync(new URL('../../runtime/wasmtime-daemon/src/main.rs', import.meta.url)),
    true,
  );
  assert.match(gitignore, /runtime\/wasmtime-daemon\/target\//);
  assert.match(backendSource, /spawn\(/);
  assert.match(backendSource, /env: \{\}/);
  assert.match(backendSource, /node:child_process/);
  assert.match(backendSource, /parseStrictJson/);
});

test('the Wasmtime workflow pins Rust and runs locked lint, test, and evidence gates', () => {
  assert.match(workflow, /Wasmtime Node/);
  assert.match(workflow, /rustup toolchain install 1\.100\.1/);
  assert.match(workflow, /cargo clippy --locked/);
  assert.match(workflow, /cargo test --locked/);
  assert.match(workflow, /cargo install cargo-audit --version 0\.23\.0 --locked/);
  assert.match(workflow, /cargo audit --file runtime\/wasmtime-daemon\/Cargo\.lock/);
  assert.match(workflow, /npm run kernel:wasmtime/);
  assert.match(workflow, /ubuntu-24\.04/);
  assert.match(workflow, /windows-latest/);
  assert.match(workflow, /22\.19\.0/);
  assert.match(workflow, /24\.9\.0/);
  assert.doesNotMatch(workflow, /continue-on-error/);
});
