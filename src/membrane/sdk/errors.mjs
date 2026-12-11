/**
 * Shared wire-code denial error for the guest SDK payload layer.
 *
 * A denial is durable policy, distinct from an `sdkFail` validation failure
 * (`E_SCHEMA_INVALID` at stage `sdk`): the two shapes are never convertible into
 * each other (`docs/guest-sdk-core.md` §11). `SchemaError` is reserved for
 * validator diagnostics and structurally rejects wire codes, so denials use this
 * class instead. SDK code never sends this shape as an `error` frame by itself;
 * the host adapter translates it.
 */

import { describeJsonValue } from '../schema-error.mjs';

/**
 * @typedef {'E_CAP_DENIED' | 'E_RESERVED_TOOL' | 'E_TOOL_OWNERSHIP' | 'E_BACKPRESSURE' | 'E_RATE_LIMITED' | 'E_TRAP_DESTROYED' | 'E_GUEST_QUARANTINED'} SdkWireCode
 */

const SDK_WIRE_CODES = new Set([
  'E_CAP_DENIED',
  'E_RESERVED_TOOL',
  'E_TOOL_OWNERSHIP',
  'E_BACKPRESSURE',
  'E_RATE_LIMITED',
  'E_TRAP_DESTROYED',
  'E_GUEST_QUARANTINED',
]);

/** Frozen wire-code denial at stage `sdk`. */
export class SdkWireError extends Error {
  /**
   * @param {SdkWireCode} code
   * @param {string} expected
   * @param {string} actual
   */
  constructor(code, expected, actual) {
    if (!SDK_WIRE_CODES.has(code)) {
      throw new TypeError(`unsupported SDK wire error code: ${String(code)}`);
    }
    super(`${code} sdk: ${expected} (actual: ${actual})`);
    this.name = 'SdkWireError';
    this.membrane = 'wire-fail';
    this.code = code;
    this.stage = 'sdk';
    this.expected = expected;
    this.actual = actual;
    Object.freeze(this);
  }

  /**
   * @returns {{ membrane: string, code: SdkWireCode, stage: string, expected: string, actual: string }}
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
 * Build a wire-code denial at the `sdk` stage. `actual` is described by type,
 * never by value, and both text fields are non-empty and single-line.
 *
 * @param {SdkWireCode} code
 * @param {string} field
 * @param {string} expectation
 * @param {unknown} actual
 * @returns {SdkWireError}
 */
export function wireDenial(code, field, expectation, actual) {
  const expected = `${field} ${expectation}`;
  const actualText = describeJsonValue(actual).slice(0, 200);
  if (expected.length === 0 || /[\r\n]/.test(expected)) {
    throw new TypeError('wire denial expected text must be a non-empty single-line string');
  }
  if (actualText.length === 0 || /[\r\n]/.test(actualText)) {
    throw new TypeError('wire denial actual text must be a non-empty single-line string');
  }
  return new SdkWireError(code, expected, actualText);
}
