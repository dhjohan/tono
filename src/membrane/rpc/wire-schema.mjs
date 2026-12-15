import { cloneJsonValue, deepFreeze, isPlainObject } from '../manifest/canonical-json.mjs';
import { SchemaError, schemaFail } from '../schema-error.mjs';
import { sanitizeDiagnosticMessage } from './sanitize-diagnostic.mjs';

/**
 * @typedef {Object} ValidatedFrame
 * @property {string} frame
 * @property {string} type
 * @property {string} id
 * @property {string} [method]
 * @property {unknown} [params]
 * @property {unknown} [result]
 * @property {{ code: string, message: string }} [error]
 * @property {{ type: string, data: unknown }} [event]
 */

export const RPC_FRAME_VERSION = 'membrane.v1';
export const RPC_FRAME_TYPES = Object.freeze(['request', 'response', 'error', 'event']);
export const RPC_ERROR_CODES = Object.freeze([
  'E_SCHEMA_INVALID',
  'E_INTEGRITY_MISMATCH',
  'E_CAP_DENIED',
  'E_RESERVED_TOOL',
  'E_TOOL_OWNERSHIP',
  'E_BACKPRESSURE',
  'E_RATE_LIMITED',
  'E_TRAP_DESTROYED',
  'E_GUEST_QUARANTINED',
  'E_PROTOCOL_INVALID',
]);
export const RPC_METHODS = Object.freeze([
  'manifest.validate',
  'capability.request',
  'tool.register',
  'tool.call',
  'event.subscribe',
  'ui.commit_frame',
  'tier2.consent',
  'tier2.process.start',
]);

const FRAME_TYPE_SET = new Set(RPC_FRAME_TYPES);
const ERROR_CODE_SET = new Set(RPC_ERROR_CODES);
const METHOD_SET = new Set(RPC_METHODS);
const NAME_PATTERN = /^[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*){1,3}$/;
const FRAME_ID_PATTERN = /^r-[0-9a-f]{16}$/;

/** @type {Record<string, { required: Set<string>, optional: Set<string> }>} */
const FRAME_SHAPES = {
  request: {
    required: new Set(['frame', 'type', 'id', 'method']),
    optional: new Set(['params']),
  },
  response: {
    required: new Set(['frame', 'type', 'id', 'result']),
    optional: new Set([]),
  },
  error: {
    required: new Set(['frame', 'type', 'id', 'error']),
    optional: new Set([]),
  },
  event: {
    required: new Set(['frame', 'type', 'id', 'event']),
    optional: new Set([]),
  },
};

/**
 * @param {unknown} value
 * @returns {value is Record<string, unknown>}
 */
function isRecord(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * Read one container at the frame boundary as an owned strict-JSON clone. The
 * clone is completed before any field is read, so accessor properties cannot
 * execute and hidden or symbol-keyed properties cannot bypass closed-field
 * validation. A class instance, `Map`, `Buffer`, or null-prototype object is
 * rejected rather than treated as a frame-shaped record.
 *
 * @param {unknown} value
 * @param {string} field
 * @returns {Record<string, unknown>}
 */
function readBoundaryContainer(value, field) {
  if (!isPlainObject(value)) {
    throw schemaFail('rpc', field, 'must be a plain object', value);
  }
  try {
    return /** @type {Record<string, unknown>} */ (cloneJsonValue(value, 'rpc'));
  } catch (error) {
    if (error instanceof SchemaError) {
      throw schemaFail('rpc', field, 'must contain only strict plain JSON data', error.actual);
    }
    throw error;
  }
}

/**
 * @param {Record<string, unknown>} frame
 * @param {string} type
 */
function checkFrameFieldSet(frame, type) {
  const shape = FRAME_SHAPES[type];
  const allowed = new Set([...shape.required, ...shape.optional]);
  for (const key of Object.keys(frame)) {
    if (!allowed.has(key)) {
      throw schemaFail(
        'rpc',
        `${type} frame field ${key}`,
        `is not permitted on a ${type} frame`,
        key,
      );
    }
  }
  for (const key of shape.required) {
    if (!Object.prototype.hasOwnProperty.call(frame, key)) {
      throw schemaFail(
        'rpc',
        `${type} frame field ${key}`,
        `is required on a ${type} frame`,
        undefined,
      );
    }
  }
}

/**
 * @param {unknown} value
 * @returns {string}
 */
function validateMethodName(value) {
  if (typeof value !== 'string' || !NAME_PATTERN.test(value)) {
    throw schemaFail('rpc', 'request method', 'must be a dotted lowercase method name', value);
  }
  if (!METHOD_SET.has(value)) {
    throw schemaFail('rpc', 'request method', `must be one of: ${RPC_METHODS.join(', ')}`, value);
  }
  return value;
}

/**
 * @param {unknown} value
 * @returns {{ code: string, message: string }}
 */
function validateErrorPayload(value) {
  const payload = readBoundaryContainer(value, 'error payload');
  for (const key of Object.keys(payload)) {
    if (key !== 'code' && key !== 'message') {
      throw schemaFail('rpc', `error payload field ${key}`, 'is not a permitted error field', key);
    }
  }
  if (
    !Object.prototype.hasOwnProperty.call(payload, 'code') ||
    !Object.prototype.hasOwnProperty.call(payload, 'message')
  ) {
    throw schemaFail('rpc', 'error payload', 'must contain code and message', payload);
  }
  if (typeof payload.code !== 'string' || !ERROR_CODE_SET.has(payload.code)) {
    throw schemaFail(
      'rpc',
      'error code',
      `must be one of: ${RPC_ERROR_CODES.join(', ')}`,
      payload.code,
    );
  }
  if (typeof payload.message !== 'string') {
    throw schemaFail('rpc', 'error message', 'must be a string', payload.message);
  }
  const message = sanitizeDiagnosticMessage(payload.message);
  return { code: payload.code, message };
}

/**
 * @param {unknown} value
 * @returns {{ type: string, data: unknown }}
 */
function validateEventPayload(value) {
  const payload = readBoundaryContainer(value, 'event payload');
  for (const key of Object.keys(payload)) {
    if (key !== 'type' && key !== 'data') {
      throw schemaFail('rpc', `event payload field ${key}`, 'is not a permitted event field', key);
    }
  }
  if (
    !Object.prototype.hasOwnProperty.call(payload, 'type') ||
    !Object.prototype.hasOwnProperty.call(payload, 'data')
  ) {
    throw schemaFail('rpc', 'event payload', 'must contain type and data', payload);
  }
  if (typeof payload.type !== 'string' || !NAME_PATTERN.test(payload.type)) {
    throw schemaFail('rpc', 'event type', 'must be a dotted lowercase event name', payload.type);
  }
  return { type: payload.type, data: cloneJsonValue(payload.data, 'rpc') };
}

/**
 * Validate one RPC frame. Every failure is a structured `E_SCHEMA_INVALID` at stage
 * `rpc`; the validator never repairs input. A valid frame is returned as a deeply frozen
 * clone in canonical field order.
 *
 * @param {unknown} value
 * @returns {ValidatedFrame}
 */
export function validateFrame(value) {
  const frame = readBoundaryContainer(value, 'frame');
  if (frame.frame !== RPC_FRAME_VERSION) {
    throw schemaFail('rpc', 'frame version', `must be exactly "${RPC_FRAME_VERSION}"`, frame.frame);
  }
  if (typeof frame.type !== 'string' || !FRAME_TYPE_SET.has(frame.type)) {
    throw schemaFail(
      'rpc',
      'frame type',
      `must be one of: ${RPC_FRAME_TYPES.join(', ')}`,
      frame.type,
    );
  }
  if (typeof frame.id !== 'string' || !FRAME_ID_PATTERN.test(frame.id)) {
    throw schemaFail('rpc', 'frame id', 'must match the r-0..f request identifier shape', frame.id);
  }

  const type = frame.type;
  checkFrameFieldSet(frame, type);

  /** @type {ValidatedFrame} */
  const validated = { frame: RPC_FRAME_VERSION, type, id: frame.id };

  if (type === 'request') {
    validated.method = validateMethodName(frame.method);
    if (Object.prototype.hasOwnProperty.call(frame, 'params')) {
      const params = frame.params;
      if (!isRecord(params) && !Array.isArray(params)) {
        throw schemaFail('rpc', 'request params', 'must be a plain object or array', params);
      }
      validated.params = cloneJsonValue(params, 'rpc');
    }
  } else if (type === 'response') {
    validated.result = cloneJsonValue(frame.result, 'rpc');
  } else if (type === 'error') {
    validated.error = validateErrorPayload(frame.error);
  } else {
    validated.event = validateEventPayload(frame.event);
  }

  return /** @type {ValidatedFrame} */ (deepFreeze(validated));
}
