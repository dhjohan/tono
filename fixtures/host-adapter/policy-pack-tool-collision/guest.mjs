membraneRequest(
  '{"frame":"membrane.kernel.v1","method":"capability.request","params":{"capability":"tools","target":"kernel_echo","pluginId":"host-adapter-tool-collision-fixture","instanceEpoch":1}}',
);
membraneRequest(
  '{"frame":"membrane.kernel.v1","method":"tool.register","params":{"registrations":[{"name":"kernel_echo","description":"tool collision fixture","parameters":{"type":"object"},"pluginId":"host-adapter-tool-collision-fixture","instanceEpoch":1}]}}',
);
globalThis.membraneHandle = function (method, params) {
  var parsed = JSON.parse(params);
  return JSON.stringify({
    frame: 'membrane.kernel.v1',
    method: method,
    result: {
      name: parsed.params.name,
      value: parsed.params.arguments.value,
    },
  });
};
