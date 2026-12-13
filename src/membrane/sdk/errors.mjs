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

/**
 * The frozen wire-code taxonomy of `docs/guest-sdk-core.md` §11, exported so every
 * consumer reads one list. A hand-mirrored copy (the session transport crossing
 * previously kept its own set) can silently drift: a newly approved code would then be
 * rejected as a non-denial schema failure instead of surfacing as its denial, which is
 * fail-closed but misclassified. `E_SCHEMA_INVALID`, `E_INTEGRITY_MISMATCH`, and
 * `E_PROTOCOL_INVALID` are deliberately absent: they belong to the local validator and
 * RPC protocol taxonomies, not to SDK policy denials.
 *
 * @type {readonly SdkWireCode[]}
 */
export const SDK_WIRE_CODES = Object.freeze([
  'E_CAP_DENIED',
  'E_RESERVED_TOOL',
  'E_TOOL_OWNERSHIP',
  'E_BACKPRESSURE',
  'E_RATE_LIMITED',
  'E_TRAP_DESTROYED',
  'E_GUEST_QUARANTINED',
]);

/** @type {Set<string>} */
const SDK_WIRE_CODE_SET = new Set(SDK_WIRE_CODES);

/** Frozen wire-code denial at a schema layer stage (`sdk`, `policy`, or `ui`). */
export class SdkWireError extends Error {
  /**
   * @param {SdkWireCode} code
   * @param {string} expected
   * @param {string} actual
   * @param {string} [stage] the emitting layer; `sdk` for guest SDK surfaces,
   *   `policy` for host policy surfaces, `ui` for the host UI frame guard
   *   (`docs/host-policy-spec.md` §10, `docs/declarative-ui-spec.md` §6)
   */
  constructor(code, expected, actual, stage = 'sdk') {
    if (!SDK_WIRE_CODE_SET.has(code)) {
      throw new TypeError(`unsupported SDK wire error code: ${String(code)}`);
    }
    if (stage !== 'sdk' && stage !== 'policy' && stage !== 'ui') {
      throw new TypeError(`unsupported SDK wire error stage: ${String(stage)}`);
    }
    super(`${code} ${stage}: ${expected} (actual: ${actual})`);
    this.name = 'SdkWireError';
    this.membrane = 'wire-fail';
    this.code = code;
    this.stage = stage;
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
 * Build a wire-code denial at a schema layer stage. `actual` is described by type,
 * never by value, and both text fields are non-empty and single-line. The stage
 * defaults to `sdk`; host policy surfaces pass `policy`, and the host UI frame
 * guard passes `ui`.
 *
 * @param {SdkWireCode} code
 * @param {string} field
 * @param {string} expectation
 * @param {unknown} actual
 * @param {string} [stage]
 * @returns {SdkWireError}
 */
export function wireDenial(code, field, expectation, actual, stage = 'sdk') {
  const expected = `${field} ${expectation}`;
  const actualText = describeJsonValue(actual).slice(0, 200);
  if (expected.length === 0 || /[\r\n]/.test(expected)) {
    throw new TypeError('wire denial expected text must be a non-empty single-line string');
  }
  if (actualText.length === 0 || /[\r\n]/.test(actualText)) {
    throw new TypeError('wire denial actual text must be a non-empty single-line string');
  }
  return new SdkWireError(code, expected, actualText, stage);
}
