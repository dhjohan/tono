membraneRequest(
  '{"frame":"membrane.kernel.v1","method":"capability.request","params":{"capability":"tools","target":"kernel_echo","pluginId":"host-adapter-crash-fixture","instanceEpoch":1}}',
);
membraneRequest(
  '{"frame":"membrane.kernel.v1","method":"tool.register","params":{"registrations":[{"name":"kernel_echo","description":"crash-on-invocation fixture","parameters":{"type":"object"},"pluginId":"host-adapter-crash-fixture","instanceEpoch":1}]}}',
);
globalThis.membraneHandle = function (method, params) {
  if (method === 'tool.call') {
    throw new Error('fixture crash during approved tool invocation');
  }
  throw new Error('unexpected fixture invocation');
};
