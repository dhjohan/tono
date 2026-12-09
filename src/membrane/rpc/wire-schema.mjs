import { assertJsonSafe, deepFreeze } from '../manifest/canonical-json.mjs';
import { schemaFail } from '../schema-error.mjs';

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
  'ui.commitFrame',
  'tier2.consent',
  'tier2.process.start',
]);

const FRAME_TYPE_SET = new Set(RPC_FRAME_TYPES);
const ERROR_CODE_SET = new Set(RPC_ERROR_CODES);
const METHOD_SET = new Set(RPC_METHODS);
const NAME_PATTERN = /^[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*){1,3}$/;
const FRAME_ID_PATTERN = /^r-[0-9a-f]{16}$/;
const ERROR_MESSAGE_MAX_LENGTH = 256;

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
    if (!(key in frame)) {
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
  if (!isRecord(value)) {
    throw schemaFail('rpc', 'error payload', 'must be a plain object', value);
  }
  for (const key of Object.keys(value)) {
    if (key !== 'code' && key !== 'message') {
      throw schemaFail('rpc', `error payload field ${key}`, 'is not a permitted error field', key);
    }
  }
  if (!('code' in value) || !('message' in value)) {
    throw schemaFail('rpc', 'error payload', 'must contain code and message', value);
  }
  if (typeof value.code !== 'string' || !ERROR_CODE_SET.has(value.code)) {
    throw schemaFail(
      'rpc',
      'error code',
      `must be one of: ${RPC_ERROR_CODES.join(', ')}`,
      value.code,
    );
  }
  if (typeof value.message !== 'string' || value.message.length === 0) {
    throw schemaFail('rpc', 'error message', 'must be a non-empty string', value.message);
  }
  if (value.message.length > ERROR_MESSAGE_MAX_LENGTH) {
    throw schemaFail(
      'rpc',
      'error message',
      `must be at most ${ERROR_MESSAGE_MAX_LENGTH} characters`,
      value.message,
    );
  }
  if (/[\r\n]/.test(value.message)) {
    throw schemaFail('rpc', 'error message', 'must not contain line breaks', value.message);
  }
  return { code: value.code, message: value.message };
}

/**
 * @param {unknown} value
 * @returns {{ type: string, data: unknown }}
 */
function validateEventPayload(value) {
  if (!isRecord(value)) {
    throw schemaFail('rpc', 'event payload', 'must be a plain object', value);
  }
  for (const key of Object.keys(value)) {
    if (key !== 'type' && key !== 'data') {
      throw schemaFail('rpc', `event payload field ${key}`, 'is not a permitted event field', key);
    }
  }
  if (!('type' in value) || !('data' in value)) {
    throw schemaFail('rpc', 'event payload', 'must contain type and data', value);
  }
  if (typeof value.type !== 'string' || !NAME_PATTERN.test(value.type)) {
    throw schemaFail('rpc', 'event type', 'must be a dotted lowercase event name', value.type);
  }
  assertJsonSafe(value.data, 'rpc');
  return { type: value.type, data: value.data };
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
  if (!isRecord(value)) {
    throw schemaFail('rpc', 'frame', 'must be a plain object', value);
  }

  const frame = value;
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
    if ('params' in frame) {
      const params = frame.params;
      if (!isRecord(params) && !Array.isArray(params)) {
        throw schemaFail('rpc', 'request params', 'must be a plain object or array', params);
      }
      assertJsonSafe(params, 'rpc');
      validated.params = params;
    }
  } else if (type === 'response') {
    assertJsonSafe(frame.result, 'rpc');
    validated.result = frame.result;
  } else if (type === 'error') {
    validated.error = validateErrorPayload(frame.error);
  } else {
    validated.event = validateEventPayload(frame.event);
  }

  return /** @type {ValidatedFrame} */ (deepFreeze(validated));
}
