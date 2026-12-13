import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import test from 'node:test';

const packageJson = JSON.parse(
  readFileSync(new URL('../../package.json', import.meta.url), 'utf8'),
);
const evidenceSource = readFileSync(
  new URL('../../scripts/kernel/quickjs-evidence.mjs', import.meta.url),
  'utf8',
);
const wasmtimeEvidenceSource = readFileSync(
  new URL('../../scripts/kernel/wasmtime-evidence.mjs', import.meta.url),
  'utf8',
);
const paritySource = readFileSync(
  new URL('../../scripts/kernel/kernel-parity.mjs', import.meta.url),
  'utf8',
);
const admissionSource = readFileSync(
  new URL('../../scripts/kernel/fixture-admission.mjs', import.meta.url),
  'utf8',
);
const workflow = readFileSync(
  new URL('../../.github/workflows/kernel-runtime.yml', import.meta.url),
  'utf8',
);
const gitignore = readFileSync(new URL('../../.gitignore', import.meta.url), 'utf8');

test('the kernel evidence commands are exact package scripts', () => {
  assert.equal(packageJson.scripts['kernel:quickjs'], 'node scripts/kernel/quickjs-evidence.mjs');
  assert.equal(packageJson.scripts['kernel:wasmtime'], 'node scripts/kernel/wasmtime-evidence.mjs');
  assert.equal(packageJson.scripts['kernel:parity'], 'node scripts/kernel/kernel-parity.mjs');
});

test('both harnesses supply direct baselines and admitted protected runs', () => {
  assert.match(evidenceSource, /KRN-QJS-DIRECT-CPU/);
  assert.match(evidenceSource, /KRN-QJS-DIRECT-MEMORY/);
  assert.match(evidenceSource, /KRN-QJS-DIRECT-CRASH/);
  assert.match(evidenceSource, /runDirectBaseline/);
  assert.match(evidenceSource, /approveQuickJSFixture/);
  assert.match(evidenceSource, /createQuickJSBackend/);
  assert.match(evidenceSource, /createKernelEvidenceReport/);
  assert.match(wasmtimeEvidenceSource, /KRN-WASM-DIRECT-CPU/);
  assert.match(wasmtimeEvidenceSource, /KRN-WASM-DIRECT-MEMORY/);
  assert.match(wasmtimeEvidenceSource, /KRN-WASM-DIRECT-CRASH/);
  assert.match(wasmtimeEvidenceSource, /runDirectBaseline/);
  assert.match(wasmtimeEvidenceSource, /createWasmtimeBackend/);
  assert.match(wasmtimeEvidenceSource, /createKernelEvidenceReport/);
  assert.match(paritySource, /createKernelParityReport/);
  assert.match(paritySource, /compareNormalized/);
  assert.match(paritySource, /isDeepStrictEqual/);
  assert.match(paritySource, /createQuickJSBackend/);
  assert.match(paritySource, /createWasmtimeBackend/);
  assert.match(admissionSource, /runMountPreflight/);
  assert.match(admissionSource, /computeManifestDigest/);
  assert.equal(
    existsSync(
      new URL('../../fixtures/kernel/direct/quickjs-baseline-worker.mjs', import.meta.url),
    ),
    true,
  );
});

test('the kernel workflow covers both backends on the retained CI target matrix', () => {
  assert.match(workflow, /ubuntu-24\.04/);
  assert.match(workflow, /windows-latest/);
  assert.match(workflow, /22\.19\.0/);
  assert.match(workflow, /24\.9\.0/);
  assert.match(workflow, /npm ci/);
  assert.match(workflow, /npm run kernel:quickjs/);
  assert.match(workflow, /npm run kernel:wasmtime/);
  assert.match(workflow, /npm run kernel:parity/);
  assert.match(workflow, /rustup toolchain install 1\.100\.1/);
  assert.match(workflow, /actions\/checkout@[0-9a-f]{40}/);
  assert.match(workflow, /actions\/setup-node@[0-9a-f]{40}/);
  assert.doesNotMatch(workflow, /continue-on-error/);
});

test('raw kernel reports stay ignored and no generated report is tracked evidence', () => {
  assert.match(gitignore, /reports\/kernel\/raw\//);
  for (const source of [evidenceSource, wasmtimeEvidenceSource, paritySource]) {
    assert.match(source, /writeFileSync/);
    assert.match(source, /reports\/kernel\/raw/);
  }
});
