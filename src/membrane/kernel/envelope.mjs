/**
 * Bounded guest/host payload envelope for the Phase E kernel harness.
 *
 * The envelope is deliberately smaller than the frozen `membrane.v1` RPC surface: it
 * names exactly one of the kernel-harness methods implemented by this phase. The
 * payload inside `params` is then validated by the existing SDK or Phase D validator,
 * so this module performs no capability decision and no effect.
 */

import { Buffer } from 'node:buffer';

import { deepFreeze } from '../manifest/canonical-json.mjs';
import { parseStrictJson } from '../json/strict-json.mjs';
import { kernelFail, SchemaError } from '../schema-error.mjs';
import { isPlainObject, readSdkPayloadObject } from '../sdk/json-payload.mjs';
import { MAX_KERNEL_PAYLOAD_BYTES } from './diagnostics.mjs';

/** The kernel-harness frame version. */
export const KERNEL_FRAME_VERSION = 'membrane.kernel.v1';

/** The closed methods implemented by the Phase E harness. */
export const KERNEL_METHODS = Object.freeze(['capability.request', 'tool.register']);

const METHOD_SET = new Set(KERNEL_METHODS);
const ENVELOPE_KEYS = new Set(['frame', 'method', 'params']);

/**
 * @typedef {Object} KernelRequest
 * @property {'membrane.kernel.v1'} frame
 * @property {'capability.request' | 'tool.register'} method
 * @property {Record<string, unknown>} params
 */

/**
 * @param {unknown} value
 * @param {string} field
 * @returns {Record<string, unknown>}
 */
function readEnvelopeObject(value, field) {
  if (!isPlainObject(value)) {
    throw kernelFail(field, 'must be a plain object', value);
  }
  return readSdkPayloadObject(value, field);
}

/**
 * Strictly decode one guest request. Invalid UTF-8 never reaches this function:
 * transports decode bytes as fatal UTF-8 first. Duplicate JSON keys, unknown
 * envelope keys, an unknown frame, an unknown method, or malformed params are
 * local protocol failures at stage `kernel`; nested SDK payload failures remain
 * stage `sdk` from the shared validator.
 *
 * @param {unknown} text
 * @returns {KernelRequest}
 */
export function decodeKernelRequest(text) {
  if (typeof text !== 'string') {
    throw kernelFail('kernel guest request', 'must be a UTF-8 JSON string', text);
  }
  if (Buffer.byteLength(text, 'utf8') > MAX_KERNEL_PAYLOAD_BYTES) {
    throw kernelFail(
      'kernel guest request',
      `must be at most ${MAX_KERNEL_PAYLOAD_BYTES} UTF-8 bytes`,
      `${Buffer.byteLength(text, 'utf8')} bytes`,
    );
  }

  let parsed;
  try {
    parsed = parseStrictJson(text, 'rpc');
  } catch (error) {
    if (error instanceof SchemaError) {
      throw kernelFail('kernel guest request', 'must be strict plain JSON', error.actual);
    }
    throw error;
  }

  const envelope = readEnvelopeObject(parsed, 'kernel guest envelope');
  for (const key of Object.keys(envelope)) {
    if (!ENVELOPE_KEYS.has(key)) {
      throw kernelFail(`kernel guest envelope.${key}`, 'is not a permitted field', key);
    }
  }
  for (const key of ENVELOPE_KEYS) {
    if (!Object.prototype.hasOwnProperty.call(envelope, key)) {
      throw kernelFail(`kernel guest envelope.${key}`, 'is required', undefined);
    }
  }
  if (envelope.frame !== KERNEL_FRAME_VERSION) {
    throw kernelFail(
      'kernel guest envelope.frame',
      `must equal ${KERNEL_FRAME_VERSION}`,
      envelope.frame,
    );
  }
  const method = envelope.method;
  if (typeof method !== 'string' || !METHOD_SET.has(method)) {
    throw kernelFail(
      'kernel guest envelope.method',
      `must be one of: ${KERNEL_METHODS.join(', ')}`,
      method,
    );
  }
  const params = readEnvelopeObject(envelope.params, 'kernel guest envelope.params');
  return /** @type {KernelRequest} */ (
    deepFreeze({
      frame: KERNEL_FRAME_VERSION,
      method: /** @type {KernelRequest['method']} */ (method),
      params,
    })
  );
}

/**
 * Encode a host response and enforce the same byte ceiling as guest ingress. The
 * response is constructed only from local records; this function never serializes
 * guest bytes or secret material.
 *
 * @param {unknown} response
 * @returns {string}
 */
export function encodeKernelResponse(response) {
  const record = readEnvelopeObject(response, 'kernel host response');
  const text = JSON.stringify(record);
  const bytes = Buffer.byteLength(text, 'utf8');
  if (bytes > MAX_KERNEL_PAYLOAD_BYTES) {
    throw kernelFail(
      'kernel host response',
      `must be at most ${MAX_KERNEL_PAYLOAD_BYTES} UTF-8 bytes`,
      `${bytes} bytes`,
    );
  }
  return text;
}

/**
 * Build a sanitized host-side protocol error response. It intentionally carries no
 * guest-controlled text and no host path or environment value.
 *
 * @param {'E_SCHEMA_INVALID' | 'E_CAP_DENIED' | 'E_BACKPRESSURE' | 'E_TRAP_DESTROYED' | 'E_GUEST_QUARANTINED'} code
 * @returns {string}
 */
export function encodeKernelError(code) {
  return encodeKernelResponse({
    error: {
      code,
      message:
        code === 'E_CAP_DENIED'
          ? 'request denied by approved host policy'
          : code === 'E_SCHEMA_INVALID'
            ? 'request rejected by the kernel boundary'
            : code === 'E_BACKPRESSURE'
              ? 'request denied by the kernel in-flight budget'
              : 'guest instance is no longer live',
    },
  });
}
