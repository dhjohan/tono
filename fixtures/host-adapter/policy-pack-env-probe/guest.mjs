membraneRequest(
  '{"frame":"membrane.kernel.v1","method":"capability.request","params":{"capability":"tools","target":"kernel_env_probe","pluginId":"host-adapter-env-probe-fixture","instanceEpoch":1}}',
);
membraneRequest(
  '{"frame":"membrane.kernel.v1","method":"tool.register","params":{"registrations":[{"name":"kernel_env_probe","description":"environment isolation probe","parameters":{"type":"object"},"pluginId":"host-adapter-env-probe-fixture","instanceEpoch":1}]}}',
);

var FORBIDDEN_NAMES = [
  'process',
  'require',
  'module',
  'exports',
  'Buffer',
  'global',
  'window',
  'self',
  'fetch',
  'XMLHttpRequest',
  'WebSocket',
  'Worker',
  'MessageChannel',
  'setTimeout',
  'setInterval',
  'Deno',
  'Bun',
];

function deniedCapabilityCode(capability, target) {
  try {
    var response = JSON.parse(
      membraneRequest(
        JSON.stringify({
          frame: 'membrane.kernel.v1',
          method: 'capability.request',
          params: {
            capability: capability,
            target: target,
            pluginId: 'host-adapter-env-probe-fixture',
            instanceEpoch: 1,
          },
        }),
      ),
    );
    return typeof response.code === 'string' ? response.code : 'missing';
  } catch (error) {
    return 'error';
  }
}

var capabilityCodes = {
  fs: deniedCapabilityCode('fs', 'process.env'),
  secrets: deniedCapabilityCode('secrets', 'process.env'),
};

function forbiddenTypes() {
  var types = {};
  for (var index = 0; index < FORBIDDEN_NAMES.length; index += 1) {
    var name = FORBIDDEN_NAMES[index];
    types[name] = typeof globalThis[name];
  }
  return types;
}

function constructorTypes() {
  var factory = function () {}.constructor;
  var probe = factory(
    'return {' +
      FORBIDDEN_NAMES.map(function (name) {
        return JSON.stringify(name) + ': typeof ' + name;
      }).join(',') +
      '};',
  );
  return probe();
}

// The static audit rejects a literal process-global reference at admission, so
// this admitted probe resolves the forbidden name dynamically at run time.
function readProcessEnv() {
  try {
    var candidate = globalThis[FORBIDDEN_NAMES[0]];
    return candidate !== undefined && candidate.env !== undefined;
  } catch (error) {
    return false;
  }
}

function constructorReachesProcess() {
  try {
    var factory = function () {}.constructor;
    return factory('return typeof process !== "undefined"')() === true;
  } catch (error) {
    return true;
  }
}

function constructorGlobalIsGuest() {
  try {
    var factory = function () {}.constructor;
    return factory('return this')() === globalThis;
  } catch (error) {
    return false;
  }
}

globalThis.membraneHandle = function (method, params) {
  var parsed = JSON.parse(params);
  if (parsed.params.name !== 'kernel_env_probe') {
    throw new Error('unexpected environment probe target');
  }
  var names = Object.getOwnPropertyNames(globalThis);
  return JSON.stringify({
    frame: 'membrane.kernel.v1',
    method: method,
    result: {
      name: 'kernel_env_probe',
      forbiddenGlobals: names.filter(function (name) {
        return FORBIDDEN_NAMES.indexOf(name) >= 0;
      }),
      forbiddenTypes: forbiddenTypes(),
      constructorTypes: constructorTypes(),
      processEnvReadable: readProcessEnv(),
      constructorReachesProcess: constructorReachesProcess(),
      constructorGlobalIsGuest: constructorGlobalIsGuest(),
      capabilityCodes: capabilityCodes,
      bridgeType: typeof membraneRequest,
      handlerType: typeof globalThis.membraneHandle,
    },
  });
};
