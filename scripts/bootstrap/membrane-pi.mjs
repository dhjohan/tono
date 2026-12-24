import {
  MembraneBootstrapError,
  createBootstrapFailure,
  runProtectedLaunch,
} from '../../src/bootstrap/membrane-pi.mjs';

const ALLOWED_FLAGS = new Set([
  '--adapter',
  '--expected-host-version',
  '--expected-protocol-version',
  '--run-id',
  '--run-root',
  '--trace-file',
]);

/**
 * @param {string[]} argv
 * @returns {{
 *   adapterPath?: string,
 *   expectedHostVersion?: string,
 *   expectedProtocolVersion?: string,
 *   runId?: string,
 *   runRoot?: string,
 *   traceFile?: string,
 * }}
 */
function parseArguments(argv) {
  /** @type {Record<string, string>} */
  const values = {};

  for (let index = 0; index < argv.length; index += 1) {
    const argument = argv[index];
    if (!ALLOWED_FLAGS.has(argument)) {
      process.stderr.write(
        `${JSON.stringify(
          createBootstrapFailure('wrapper-arguments', 'known wrapper flag', argument),
        )}\n`,
      );
      process.exit(2);
    }

    const value = argv[index + 1];
    if (value === undefined || value.startsWith('--')) {
      process.stderr.write(
        `${JSON.stringify(
          createBootstrapFailure('wrapper-arguments', `value for ${argument}`, String(value)),
        )}\n`,
      );
      process.exit(2);
    }

    // Last-wins parsing silently drops an earlier trusted value; repeated flags
    // are a wrapper-argument error instead.
    if (Object.prototype.hasOwnProperty.call(values, argument)) {
      process.stderr.write(
        `${JSON.stringify(
          createBootstrapFailure('wrapper-arguments', `single occurrence of ${argument}`, argument),
        )}\n`,
      );
      process.exit(2);
    }

    values[argument] = value;
    index += 1;
  }

  return {
    adapterPath: values['--adapter'],
    expectedHostVersion: values['--expected-host-version'],
    expectedProtocolVersion: values['--expected-protocol-version'],
    runId: values['--run-id'],
    runRoot: values['--run-root'],
    traceFile: values['--trace-file'],
  };
}

/**
 * @param {string} stage
 * @param {string} expected
 * @param {string} actual
 * @returns {never}
 */
function fail(stage, expected, actual) {
  process.stderr.write(`${JSON.stringify(createBootstrapFailure(stage, expected, actual))}\n`);
  process.exit(2);
}

const options = parseArguments(process.argv.slice(2));

const adapterPath = options.adapterPath;
const runId = options.runId;
const traceFile = options.traceFile;

if (!adapterPath) {
  fail('wrapper-arguments', '--adapter <path>', 'missing');
}
if (!runId) {
  fail('wrapper-arguments', '--run-id <run-id>', 'missing');
}
if (!traceFile) {
  fail('wrapper-arguments', '--trace-file <path>', 'missing');
}

const [major, minor] = process.versions.node.split('.').map(Number);
if (major < 22 || (major === 22 && minor < 19)) {
  fail('node-version', 'Node >=22.19.0', process.versions.node);
}

try {
  const { result } = runProtectedLaunch({
    adapterPath,
    runId,
    traceFile,
    expectedHostVersion: options.expectedHostVersion,
    expectedProtocolVersion: options.expectedProtocolVersion,
    runRoot: options.runRoot,
    environment: process.env,
  });

  if (result.error) {
    fail(
      'host-spawn',
      'spawned pi host',
      result.error instanceof Error ? result.error.message : String(result.error),
    );
  }

  process.exitCode = result.status ?? 1;
} catch (error) {
  if (error instanceof MembraneBootstrapError) {
    process.stderr.write(`${JSON.stringify(error.diagnostic)}\n`);
    process.exit(2);
  }
  throw error;
}
