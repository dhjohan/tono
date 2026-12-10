/**
 * Structured machine-readable bootstrap failure primitives.
 *
 * This module is a dependency leaf: it imports nothing from the bootstrap
 * layer. Keeping the error constructors here lets every bootstrap consumer
 * (adapter digests, evidence reports, launch planning) fail closed without
 * forming an import cycle back through the launch planner.
 */

/**
 * @typedef {Object} MembraneDiagnostic
 * @property {string} membrane
 * @property {string} stage
 * @property {string} expected
 * @property {string} actual
 */

/** Structured machine-readable bootstrap failure. */
export class MembraneBootstrapError extends Error {
  /** @param {MembraneDiagnostic} diagnostic */
  constructor(diagnostic) {
    super(`${diagnostic.stage}: expected ${diagnostic.expected}, actual ${diagnostic.actual}`);
    this.name = 'MembraneBootstrapError';
    this.diagnostic = diagnostic;
  }
}

/**
 * @param {string} stage
 * @param {string} expected
 * @param {string} actual
 * @returns {MembraneDiagnostic}
 */
export function createBootstrapFailure(stage, expected, actual) {
  return {
    membrane: 'bootstrap-fail',
    stage,
    expected,
    actual,
  };
}

/**
 * Fail closed with a structured `bootstrap-fail` diagnostic.
 *
 * @param {string} stage
 * @param {string} expected
 * @param {string} actual
 * @returns {never}
 */
export function fail(stage, expected, actual) {
  throw new MembraneBootstrapError(createBootstrapFailure(stage, expected, actual));
}
