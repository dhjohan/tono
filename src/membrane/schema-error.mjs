/**
 * @typedef {'E_SCHEMA_INVALID' | 'E_INTEGRITY_MISMATCH' | 'E_AUDIT_BLOCKED' | 'E_TIER_MISMATCH'} SchemaErrorCode
 * @typedef {'manifest' | 'lockfile' | 'rpc' | 'static-audit' | 'sdk' | 'policy' | 'ui' | 'kernel'} SchemaErrorStage
 * @typedef {Object} SchemaErrorJson
 * @property {string} membrane
 * @property {SchemaErrorCode} code
 * @property {SchemaErrorStage} stage
 * @property {string} expected
 * @property {string} actual
 */

export const SCHEMA_ERROR_CODES = Object.freeze([
  'E_SCHEMA_INVALID',
  'E_INTEGRITY_MISMATCH',
  'E_AUDIT_BLOCKED',
  'E_TIER_MISMATCH',
]);
export const SCHEMA_ERROR_STAGES = Object.freeze([
  'manifest',
  'lockfile',
  'rpc',
  'static-audit',
  'sdk',
  'policy',
  'ui',
  'kernel',
]);

const SCHEMA_ERROR_CODE_SET = new Set(SCHEMA_ERROR_CODES);
const SCHEMA_ERROR_STAGE_SET = new Set(SCHEMA_ERROR_STAGES);

/**
 * @param {unknown} value
 * @param {string} field
 * @returns {string}
 */
function readCleanText(value, field) {
  if (typeof value !== 'string' || value.length === 0) {
    throw new TypeError(`${field} must be a non-empty string`);
  }
  if (/[\r\n]/.test(value)) {
    throw new TypeError(`${field} must not contain line breaks`);
  }
  return value;
}

/**
 * Describe a value for the `actual` field of a schema failure without leaking content.
 * The description is a type name, never a value.
 *
 * @param {unknown} value
 * @returns {string}
 */
export function describeJsonValue(value) {
  if (value === null) {
    return 'null';
  }
  if (typeof value === 'string') {
    // Escape rather than truncate control characters so the description is always a
    // single line: the offending value may itself contain the newline being reported.
    const truncated = value.length > 64 ? `${value.slice(0, 61)}...` : value;
    return JSON.stringify(truncated);
  }
  if (typeof value === 'number' || typeof value === 'boolean') {
    return String(value);
  }
  if (typeof value === 'object') {
    if (Array.isArray(value)) {
      return 'array';
    }
    const prototype = Object.getPrototypeOf(value);
    const constructorName =
      prototype && prototype.constructor ? prototype.constructor.name : 'unknown';
    return constructorName === 'Object' ? 'object' : `instance of ${constructorName}`;
  }
  if (typeof value === 'function') {
    return 'function';
  }
  if (typeof value === 'symbol') {
    return 'symbol';
  }
  if (typeof value === 'bigint') {
    return 'bigint';
  }
  return typeof value;
}

/**
 * Structured, frozen schema failure. Every validation rejection in the membrane schema
 * layer produces exactly one of these; no validator repairs input or reports success
 * partially.
 */
export class SchemaError extends Error {
  /**
   * @param {SchemaErrorCode} code
   * @param {SchemaErrorStage} stage
   * @param {string} expected
   * @param {string} actual
   */
  constructor(code, stage, expected, actual) {
    if (!SCHEMA_ERROR_CODE_SET.has(code)) {
      throw new TypeError(`unsupported SchemaError code: ${String(code)}`);
    }
    if (!SCHEMA_ERROR_STAGE_SET.has(stage)) {
      throw new TypeError(`unsupported SchemaError stage: ${String(stage)}`);
    }
    const expectedText = readCleanText(expected, 'expected');
    const actualText = readCleanText(actual, 'actual').slice(0, 200);
    super(`${code} ${stage}: ${expectedText} (actual: ${actualText})`);
    this.name = 'SchemaError';
    this.membrane = 'schema-fail';
    this.code = code;
    this.stage = stage;
    this.expected = expectedText;
    this.actual = actualText;
    Object.freeze(this);
  }

  /**
   * @returns {SchemaErrorJson}
   */
  toJSON() {
    return {
      membrane: this.membrane,
      code: this.code,
      stage: this.stage,
      expected: this.expected,
      actual: this.actual,
    };
  }
}

/**
 * Build a schema failure at a field path.
 *
 * @param {SchemaErrorStage} stage
 * @param {string} field
 * @param {string} expectation
 * @param {unknown} actual
 * @returns {SchemaError}
 */
export function schemaFail(stage, field, expectation, actual) {
  return new SchemaError(
    'E_SCHEMA_INVALID',
    stage,
    `${field} ${expectation}`,
    describeJsonValue(actual),
  );
}

/**
 * Build a kernel-harness structural failure. Kernel failures are local protocol,
 * lifecycle, or evidence diagnostics; they never cross the guest wire and use no new
 * wire code. Guest payload failures continue to use stage `sdk`, and capability
 * decisions continue to use stage `policy`.
 *
 * @param {string} field
 * @param {string} expectation
 * @param {unknown} actual
 * @returns {SchemaError}
 */
export function kernelFail(field, expectation, actual) {
  return schemaFail('kernel', field, expectation, actual);
}

/**
 * Build a static-audit failure: a block-severity finding closed the audit run.
 *
 * @param {string} field
 * @param {string} expectation
 * @param {unknown} actual
 * @returns {SchemaError}
 */
export function auditFail(field, expectation, actual) {
  return new SchemaError(
    'E_AUDIT_BLOCKED',
    'static-audit',
    `${field} ${expectation}`,
    describeJsonValue(actual),
  );
}

/**
 * Build a tier-classification failure: declared tier is weaker than the evidence demands.
 *
 * @param {string} field
 * @param {string} expectation
 * @param {unknown} actual
 * @returns {SchemaError}
 */
export function tierMismatchFail(field, expectation, actual) {
  return new SchemaError(
    'E_TIER_MISMATCH',
    'static-audit',
    `${field} ${expectation}`,
    describeJsonValue(actual),
  );
}

/**
 * Build a static-audit integrity failure: audited bytes disagree with the approved digest.
 *
 * @param {string} field
 * @param {string} expectation
 * @param {unknown} actual
 * @returns {SchemaError}
 */
export function auditIntegrityFail(field, expectation, actual) {
  return new SchemaError(
    'E_INTEGRITY_MISMATCH',
    'static-audit',
    `${field} ${expectation}`,
    describeJsonValue(actual),
  );
}

/**
 * Build an SDK validator failure. The `sdk` stage is a validator stage, not a wire
 * error code: SDK code must never send this shape as an `error` frame. Denials use
 * the frozen wire taxonomy (`E_CAP_DENIED`, `E_RESERVED_TOOL`, ...).
 *
 * @param {string} field
 * @param {string} expectation
 * @param {unknown} actual
 * @returns {SchemaError}
 */
export function sdkFail(field, expectation, actual) {
  return new SchemaError(
    'E_SCHEMA_INVALID',
    'sdk',
    `${field} ${expectation}`,
    describeJsonValue(actual),
  );
}

/**
 * Build a policy-engine validator failure. The `policy` stage is a validator stage,
 * not a wire error code: policy code must never send this shape as an `error` frame.
 * Denials use the frozen wire taxonomy (`E_CAP_DENIED`, ...) via `wireDenial` in
 * `src/membrane/sdk/errors.mjs`.
 *
 * @param {string} field
 * @param {string} expectation
 * @param {unknown} actual
 * @returns {SchemaError}
 */
export function policyFail(field, expectation, actual) {
  return new SchemaError(
    'E_SCHEMA_INVALID',
    'policy',
    `${field} ${expectation}`,
    describeJsonValue(actual),
  );
}

/**
 * Build a UI frame guard validator failure. The `ui` stage is a validator stage,
 * not a wire error code: UI code must never send this shape as an `error` frame.
 * Quota drops use the frozen `E_RATE_LIMITED` wire denial at stage `ui`.
 *
 * @param {string} field
 * @param {string} expectation
 * @param {unknown} actual
 * @returns {SchemaError}
 */
export function uiFail(field, expectation, actual) {
  return new SchemaError(
    'E_SCHEMA_INVALID',
    'ui',
    `${field} ${expectation}`,
    describeJsonValue(actual),
  );
}
