/**
 * Select the kernel backend used by the protected host evidence harnesses.
 *
 * QuickJS is the default. `TONO_EVIDENCE_KERNEL_BACKEND=wasmtime` builds/uses the pinned
 * daemon through the same reviewed build helper as `npm run kernel:wasmtime`.
 */

import { ensureWasmtimeDaemon } from '../kernel/build-wasmtime.mjs';

/**
 * @typedef {{ kind: 'quickjs', daemonPath: null } | { kind: 'wasmtime', daemonPath: string }} HostEvidenceBackend
 */

/**
 * @param {Record<string, string | undefined>} [env]
 * @returns {HostEvidenceBackend}
 */
export function selectHostEvidenceBackend(env = process.env) {
  const value = env.TONO_EVIDENCE_KERNEL_BACKEND ?? 'quickjs';
  if (value === 'quickjs') {
    return { kind: 'quickjs', daemonPath: null };
  }
  if (value === 'wasmtime') {
    return { kind: 'wasmtime', daemonPath: ensureWasmtimeDaemon() };
  }
  throw new Error('TONO_EVIDENCE_KERNEL_BACKEND must be quickjs or wasmtime');
}

/**
 * @param {HostEvidenceBackend} backend
 * @returns {Record<string, unknown>}
 */
export function policyPackBackendOptions(backend) {
  return backend.kind === 'wasmtime'
    ? { kernelBackend: 'wasmtime', kernelDaemon: backend.daemonPath }
    : { kernelBackend: 'quickjs' };
}
