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
const evidenceRunnerSource = readFileSync(
  new URL('../../scripts/kernel/evidence-runner.mjs', import.meta.url),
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
  // Backend wrappers own identity, baseline mechanism, and factories; the shared
  // runner owns the direct-baseline matrix, admitted scenario loop, and reports.
  assert.match(evidenceSource, /KRN-QJS-DIRECT/);
  assert.match(evidenceSource, /KRN-QJS-PERSISTENT/);
  assert.match(evidenceSource, /runDirectBaseline/);
  assert.match(evidenceSource, /createQuickJSBackend/);
  assert.match(evidenceSource, /runKernelEvidence/);
  assert.match(wasmtimeEvidenceSource, /KRN-WASM-DIRECT/);
  assert.match(wasmtimeEvidenceSource, /KRN-WASM-PERSISTENT/);
  assert.match(wasmtimeEvidenceSource, /runDirectBaseline/);
  assert.match(wasmtimeEvidenceSource, /createWasmtimeBackend/);
  assert.match(wasmtimeEvidenceSource, /runKernelEvidence/);
  assert.match(evidenceRunnerSource, /direct-cpu-loop/);
  assert.match(evidenceRunnerSource, /direct-memory-bomb/);
  assert.match(evidenceRunnerSource, /direct-crash/);
  assert.match(evidenceRunnerSource, /approveQuickJSFixture/);
  assert.match(evidenceRunnerSource, /createKernelEvidenceReport/);
  assert.match(evidenceRunnerSource, /runPersistentSessionCheck/);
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
  for (const source of [evidenceRunnerSource, paritySource]) {
    assert.match(source, /writeFileSync/);
    assert.match(source, /reports\/kernel\/raw/);
  }
});
