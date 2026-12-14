import assert from 'node:assert/strict';
import test from 'node:test';

import {
  policyPackBackendOptions,
  selectHostEvidenceBackend,
} from '../../scripts/bootstrap/host-adapter-backend.mjs';

test('host evidence defaults to quickjs and rejects unknown backends', () => {
  assert.deepEqual(selectHostEvidenceBackend({}), { kind: 'quickjs', daemonPath: null });
  assert.deepEqual(selectHostEvidenceBackend({ TONO_EVIDENCE_KERNEL_BACKEND: 'quickjs' }), {
    kind: 'quickjs',
    daemonPath: null,
  });
  assert.throws(
    () => selectHostEvidenceBackend({ TONO_EVIDENCE_KERNEL_BACKEND: 'node-vm' }),
    /must be quickjs or wasmtime/,
  );
});

test('backend options bind the wrapper-owned policy pack to the selected kernel', () => {
  assert.deepEqual(policyPackBackendOptions({ kind: 'quickjs', daemonPath: null }), {
    kernelBackend: 'quickjs',
  });
  assert.deepEqual(policyPackBackendOptions({ kind: 'wasmtime', daemonPath: '/tmp/daemon' }), {
    kernelBackend: 'wasmtime',
    kernelDaemon: '/tmp/daemon',
  });
});
