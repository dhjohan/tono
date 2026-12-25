import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

/**
 * @param {string} path
 * @returns {string}
 */
const read = (path) => readFileSync(new URL(`../../${path}`, import.meta.url), 'utf8');
const roadmap = read('docs/membrane-roadmap.md');
const contract = read('docs/bootstrap-verification-contract.md');
const threatModel = read('docs/threat-model.md');
const kernelSpec = read('docs/kernel-runtime-spec.md');
const hostSpec = read('docs/host-adapter-spec.md');
const targets = read('docs/supported-host-targets.md');
const agents = read('AGENTS.md');

test('the roadmap records the Phase E kernel-harness gate without host promotion', () => {
  assert.match(roadmap, /Kernel-harness gate \(2026-12-13\): met/);
  assert.match(roadmap, /10\/10 scenario keys/);
  assert.match(roadmap, /kernel-harness evidence only/i);
  assert.match(roadmap, /host-adapter cleanup for the exercised tool registration: pass/);
  assert.doesNotMatch(roadmap, /No Wasmtime backend exists/);
});

test('the verification contract separates kernel runtime evidence from host evidence', () => {
  assert.match(contract, /Kernel-harness runtime evidence/);
  assert.match(contract, /kernel-harness runtime evidence/);
  assert.match(contract, /MI-CPU-001/);
  assert.match(contract, /MI-MEM-001/);
  assert.match(contract, /MI-CRASH-001/);
  assert.match(contract, /Host-adapter capability enforcement/);
  assert.match(contract, /surface = kernel-harness \| kernel-parity/);
});

test('the threat model qualifies CPU, memory, and crash evidence to the kernel harness', () => {
  assert.match(threatModel, /proven for kernel-harness fixtures/);
  assert.match(threatModel, /proven for kernel-harness cleanup/);
  assert.match(
    threatModel,
    /exercised host-adapter tool registration; broader resource classes `not-run`/,
  );
});

test('kernel evidence docs qualify trap-class labels as best-effort diagnostics', () => {
  assert.match(
    kernelSpec,
    /best-effort diagnostics inferred\s+from guest-controlled exception text/,
  );
  assert.match(kernelSpec, /not authenticated proof that the memory ceiling was\s+reached/);
  assert.match(
    kernelSpec,
    /memory ceiling and terminal trap-disposal behavior do not depend on\s+that label/,
  );
  assert.match(
    threatModel,
    /Trap-class labels are backend diagnostics, not authenticated cause evidence/,
  );
  assert.match(threatModel, /containment is unaffected/);
  assert.match(contract, /not authenticated failure-cause evidence/);
  assert.match(contract, /do not depend on the label/);
  assert.match(
    roadmap,
    /Trap-class labels are\s+best-effort diagnostics rather than authenticated cause evidence/,
  );
  assert.match(hostSpec, /`trapClass` is backend diagnostics, not\s+authenticated cause evidence/);
});

test('supported targets remain unclaimed after the kernel-harness gate', () => {
  assert.match(
    targets,
    /No host or platform is currently declared supported for capability enforcement/,
  );
  assert.match(targets, /kernel-harness evidence, not a host adapter/);
  assert.match(targets, /Tier 1\/2 compatibility/);
});

test('AGENTS records both backend commands and the parity command', () => {
  assert.match(agents, /npm run kernel:quickjs/);
  assert.match(agents, /npm run kernel:wasmtime/);
  assert.match(agents, /npm run kernel:parity/);
  assert.match(agents, /kernel-harness gate only/);
});
