/**
 * Kernel-harness diagnostics and payload bounds.
 *
 * Kernel failures are host-local protocol, lifecycle, resource, or evidence failures.
 * They never introduce a new guest wire code: durable guest denials remain the frozen
 * `SdkWireError` taxonomy at stage `policy`, SDK payload failures remain stage `sdk`,
 * and a trapped instance is reported to the guest with the existing
 * `E_TRAP_DESTROYED` / `E_GUEST_QUARANTINED` codes where a response can still be sent.
 */

import { kernelFail } from '../schema-error.mjs';

/** Maximum guest request or host response payload, in UTF-8 bytes. */
export const MAX_KERNEL_PAYLOAD_BYTES = 65_536;

/** The local diagnostic stage for kernel harness failures. */
export const KERNEL_STAGE = 'kernel';

/** The closed kernel scenario backend names. */
export const KERNEL_BACKENDS = Object.freeze(['quickjs', 'wasmtime']);

const BACKEND_SET = new Set(KERNEL_BACKENDS);

/**
 * @param {unknown} value
 * @param {string} field
 * @param {number} maxLength
 * @returns {string}
 */
export function readKernelString(value, field, maxLength) {
  if (typeof value !== 'string' || value.length === 0 || value.length > maxLength) {
    throw kernelFail(field, `must be a non-empty string of at most ${maxLength} characters`, value);
  }
  if (/[\r\n]/.test(value)) {
    throw kernelFail(field, 'must not contain line breaks', value);
  }
  return value;
}

/**
 * @param {unknown} value
 * @param {string} field
 * @returns {string}
 */
export function readKernelBackend(value, field) {
  readKernelString(value, field, 32);
  if (typeof value !== 'string' || !BACKEND_SET.has(value)) {
    throw kernelFail(field, `must be one of: ${KERNEL_BACKENDS.join(', ')}`, value);
  }
  return value;
}

/**
 * @param {unknown} value
 * @param {string} field
 * @param {number} minimum
 * @param {number} maximum
 * @returns {number}
 */
export function readKernelInteger(value, field, minimum, maximum) {
  if (
    typeof value !== 'number' ||
    !Number.isSafeInteger(value) ||
    value < minimum ||
    value > maximum
  ) {
    throw kernelFail(field, `must be an integer in [${minimum}, ${maximum}]`, value);
  }
  return value;
}

/**
 * @param {unknown} value
 * @param {string} field
 * @returns {string}
 */
export function readKernelDigest(value, field) {
  if (typeof value !== 'string' || !/^[0-9a-f]{64}$/.test(value)) {
    throw kernelFail(field, 'must be a lowercase SHA-256 digest', value);
  }
  return value;
}
