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
import { RPC_ERROR_CODES } from '../rpc/wire-schema.mjs';
import { kernelFail, SchemaError } from '../schema-error.mjs';
import { isPlainObject, readSdkPayloadObject } from '../sdk/json-payload.mjs';
import { MAX_KERNEL_PAYLOAD_BYTES } from './diagnostics.mjs';

/** The kernel-harness frame version. */
export const KERNEL_FRAME_VERSION = 'membrane.kernel.v1';

/**
 * The closed guest-to-host methods implemented by the kernel harness. `net.fetch`
 * (ADR 0008 decision 1) is a harness detail like every method here, not a
 * `membrane.v1` wire method: the frozen `RPC_METHODS` surface is unchanged.
 */
export const KERNEL_METHODS = Object.freeze([
  'capability.request',
  'tool.register',
  'event.subscribe',
  'ui.commit_frame',
  'net.fetch',
]);

/**
 * The closed host-to-guest methods. Phase F adds the frozen `membrane.v1` method
 * `tool.call` plus the harness-local `event.publish` delivery used by the ADR 0006
 * event bridge; the envelope stays a harness detail rather than a new wire surface.
 * `event.publish` is not a `membrane.v1` wire method: it only carries a frozen event
 * snapshot host-to-guest over the existing invoke channel.
 */
export const KERNEL_HOST_CALL_METHODS = Object.freeze(['tool.call', 'event.publish']);

const METHOD_SET = new Set(KERNEL_METHODS);
const HOST_CALL_METHOD_SET = new Set(KERNEL_HOST_CALL_METHODS);
const ENVELOPE_KEYS = new Set(['frame', 'method', 'params']);
const HOST_RESPONSE_KEYS = new Set(['frame', 'method', 'result', 'error']);
const HOST_ERROR_KEYS = new Set(['code', 'message']);
const ERROR_CODE_SET = new Set(RPC_ERROR_CODES);
const MAX_ERROR_MESSAGE_LENGTH = 256;

/**
 * @typedef {Object} KernelRequest
 * @property {'membrane.kernel.v1'} frame
 * @property {'capability.request' | 'tool.register' | 'event.subscribe' | 'ui.commit_frame' | 'net.fetch'} method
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
 * Encode one host-to-guest call. The envelope uses the same frame version and byte
 * ceiling as guest ingress; the method must be one of the frozen host-call methods.
 *
 * @param {string} method
 * @param {unknown} params
 * @returns {string}
 */
export function encodeHostCall(method, params) {
  if (typeof method !== 'string' || !HOST_CALL_METHOD_SET.has(method)) {
    throw kernelFail(
      'kernel host call.method',
      `must be one of: ${KERNEL_HOST_CALL_METHODS.join(', ')}`,
      method,
    );
  }
  const record = readEnvelopeObject(params, 'kernel host call.params');
  const text = JSON.stringify({
    frame: KERNEL_FRAME_VERSION,
    method,
    params: record,
  });
  const bytes = Buffer.byteLength(text, 'utf8');
  if (bytes > MAX_KERNEL_PAYLOAD_BYTES) {
    throw kernelFail(
      'kernel host call',
      `must be at most ${MAX_KERNEL_PAYLOAD_BYTES} UTF-8 bytes`,
      `${bytes} bytes`,
    );
  }
  return text;
}

/**
 * @typedef {{ ok: true, result: unknown } | { ok: false, code: string, message: string }} KernelHostCallResult
 */

/**
 * Strictly decode one guest response to a host call. A response carries exactly one of
 * `result` or `error`; the error code must belong to the frozen wire taxonomy and its
 * message must be a sanitized single line. Guest-controlled text is never treated as a
 * host path or secret, and the caller still bounds and scrubs it before use.
 *
 * @param {unknown} text
 * @param {string} expectedMethod
 * @returns {KernelHostCallResult}
 */
export function decodeHostCallResponse(text, expectedMethod) {
  if (typeof text !== 'string') {
    throw kernelFail('kernel host call response', 'must be a UTF-8 JSON string', text);
  }
  if (Buffer.byteLength(text, 'utf8') > MAX_KERNEL_PAYLOAD_BYTES) {
    throw kernelFail(
      'kernel host call response',
      `must be at most ${MAX_KERNEL_PAYLOAD_BYTES} UTF-8 bytes`,
      `${Buffer.byteLength(text, 'utf8')} bytes`,
    );
  }
  let parsed;
  try {
    parsed = parseStrictJson(text, 'rpc');
  } catch (error) {
    if (error instanceof SchemaError) {
      throw kernelFail('kernel host call response', 'must be strict plain JSON', error.actual);
    }
    throw error;
  }
  const envelope = readEnvelopeObject(parsed, 'kernel host call response');
  for (const key of Object.keys(envelope)) {
    if (!HOST_RESPONSE_KEYS.has(key)) {
      throw kernelFail(`kernel host call response.${key}`, 'is not a permitted field', key);
    }
  }
  if (envelope.frame !== KERNEL_FRAME_VERSION) {
    throw kernelFail(
      'kernel host call response.frame',
      `must equal ${KERNEL_FRAME_VERSION}`,
      envelope.frame,
    );
  }
  if (envelope.method !== expectedMethod) {
    throw kernelFail(
      'kernel host call response.method',
      `must equal ${expectedMethod}`,
      envelope.method,
    );
  }
  const hasResult = Object.prototype.hasOwnProperty.call(envelope, 'result');
  const hasError = Object.prototype.hasOwnProperty.call(envelope, 'error');
  if (hasResult === hasError) {
    throw kernelFail(
      'kernel host call response',
      'must carry exactly one of result or error',
      `${String(hasResult)}/${String(hasError)}`,
    );
  }
  if (hasResult) {
    return Object.freeze({ ok: true, result: envelope.result });
  }
  const error = readEnvelopeObject(envelope.error, 'kernel host call response.error');
  for (const key of Object.keys(error)) {
    if (!HOST_ERROR_KEYS.has(key)) {
      throw kernelFail(`kernel host call response.error.${key}`, 'is not a permitted field', key);
    }
  }
  const code = error.code;
  if (typeof code !== 'string' || !ERROR_CODE_SET.has(code)) {
    throw kernelFail(
      'kernel host call response.error.code',
      `must be one of: ${RPC_ERROR_CODES.join(', ')}`,
      code,
    );
  }
  const message = error.message;
  if (
    typeof message !== 'string' ||
    message.length < 1 ||
    message.length > MAX_ERROR_MESSAGE_LENGTH ||
    message.includes('\n') ||
    message.includes('\r')
  ) {
    throw kernelFail(
      'kernel host call response.error.message',
      `must be a single-line string of 1-${MAX_ERROR_MESSAGE_LENGTH} characters`,
      message,
    );
  }
  return Object.freeze({ ok: false, code, message });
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
