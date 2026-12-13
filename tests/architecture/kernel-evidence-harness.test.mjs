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
const admissionSource = readFileSync(
  new URL('../../scripts/kernel/fixture-admission.mjs', import.meta.url),
  'utf8',
);
const workflow = readFileSync(
  new URL('../../.github/workflows/kernel-runtime.yml', import.meta.url),
  'utf8',
);
const gitignore = readFileSync(new URL('../../.gitignore', import.meta.url), 'utf8');

test('the QuickJS evidence command is an exact package script', () => {
  assert.equal(packageJson.scripts['kernel:quickjs'], 'node scripts/kernel/quickjs-evidence.mjs');
});

test('the QuickJS harness supplies direct baselines and admitted protected runs', () => {
  assert.match(evidenceSource, /KRN-QJS-DIRECT-CPU/);
  assert.match(evidenceSource, /KRN-QJS-DIRECT-MEMORY/);
  assert.match(evidenceSource, /KRN-QJS-DIRECT-CRASH/);
  assert.match(evidenceSource, /runDirectBaseline/);
  assert.match(evidenceSource, /approveQuickJSFixture/);
  assert.match(evidenceSource, /createQuickJSBackend/);
  assert.match(evidenceSource, /createKernelEvidenceReport/);
  assert.match(admissionSource, /runMountPreflight/);
  assert.match(admissionSource, /computeManifestDigest/);
  assert.equal(
    existsSync(
      new URL('../../fixtures/kernel/direct/quickjs-baseline-worker.mjs', import.meta.url),
    ),
    true,
  );
});

test('the QuickJS workflow covers the retained CI target matrix with pinned actions', () => {
  assert.match(workflow, /ubuntu-24\.04/);
  assert.match(workflow, /windows-latest/);
  assert.match(workflow, /22\.19\.0/);
  assert.match(workflow, /24\.9\.0/);
  assert.match(workflow, /npm ci/);
  assert.match(workflow, /npm run kernel:quickjs/);
  assert.match(workflow, /actions\/checkout@[0-9a-f]{40}/);
  assert.match(workflow, /actions\/setup-node@[0-9a-f]{40}/);
  assert.doesNotMatch(workflow, /continue-on-error/);
});

test('raw kernel reports stay ignored and no generated report is tracked evidence', () => {
  assert.match(gitignore, /reports\/kernel\/raw\//);
  const source = readFileSync(
    new URL('../../scripts/kernel/quickjs-evidence.mjs', import.meta.url),
    'utf8',
  );
  assert.match(source, /writeFileSync/);
  assert.match(source, /reports\/kernel\/raw/);
});
