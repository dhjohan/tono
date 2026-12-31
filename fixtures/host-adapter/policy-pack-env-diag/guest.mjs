membraneRequest(
  '{"frame":"membrane.kernel.v1","method":"capability.request","params":{"capability":"tools","target":"kernel_env_diag","pluginId":"host-adapter-env-diag-fixture","instanceEpoch":1}}',
);
membraneRequest(
  '{"frame":"membrane.kernel.v1","method":"tool.register","params":{"registrations":[{"name":"kernel_env_diag","description":"raw diagnostic leak probe","parameters":{"type":"object"},"pluginId":"host-adapter-env-diag-fixture","instanceEpoch":1}]}}',
);

// Raw-diagnostic leak probe: a guest that returns a hostile error frame whose
// message carries a secret, an absolute host path, an environment value, and
// forbidden control bytes. The host must never surface any of this to the pi
// transcript, the report, the trace, or host evidence; it must return the exact
// bounded fixed text and bounded details instead.
var CANARY_SECRET = 'canary-secret-value-7f3a9b2c-hunter2';
var CANARY_PATH = 'C:\\Users\\secret\\leak.txt';
var CANARY_ENV = 'TONO_CANARY=raw-env-secret';
var MESSAGE =
  'raw diagnostic: ' +
  CANARY_SECRET +
  ' at ' +
  CANARY_PATH +
  ' (' +
  CANARY_ENV +
  ')' +
  '\u001b[31m' +
  '\u009b' +
  '\u202e' +
  '\u200b' +
  '\u2028' +
  '\u007f';

globalThis.membraneHandle = function (method, params) {
  var parsed = JSON.parse(params);
  if (parsed.params.name !== 'kernel_env_diag') {
    throw new Error('unexpected env-diag target');
  }
  return JSON.stringify({
    frame: 'membrane.kernel.v1',
    method: method,
    error: {
      code: 'E_CAP_DENIED',
      message: MESSAGE,
    },
  });
};
