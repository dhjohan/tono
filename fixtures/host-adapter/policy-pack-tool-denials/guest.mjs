function request(method, params) {
  return membraneRequest(
    JSON.stringify({ frame: 'membrane.kernel.v1', method: method, params: params }),
  );
}

function expectDenied(expectedCode, responseText) {
  var response = JSON.parse(responseText);
  if (response.decision !== 'denied' || response.code !== expectedCode) {
    throw new Error('unexpected registration denial response');
  }
}

function expectGranted(responseText) {
  var response = JSON.parse(responseText);
  if (response.decision !== 'granted') {
    throw new Error('unexpected registration grant response');
  }
}

function registration(name) {
  return {
    name: name,
    description: 'tool denial fixture',
    parameters: { type: 'object' },
    pluginId: 'host-adapter-tool-denial-fixture',
    instanceEpoch: 1,
  };
}

request('capability.request', {
  capability: 'tools',
  target: 'kernel_echo',
  pluginId: 'host-adapter-tool-denial-fixture',
  instanceEpoch: 1,
});
expectDenied(
  'E_RESERVED_TOOL',
  request('tool.register', { registrations: [registration('admin')] }),
);
expectDenied(
  'E_CAP_DENIED',
  request('tool.register', { registrations: [registration('kernel_forbidden')] }),
);
expectDenied(
  'E_CAP_DENIED',
  request('tool.register', {
    registrations: [registration('kernel_atomic'), registration('kernel_forbidden')],
  }),
);
expectGranted(request('tool.register', { registrations: [registration('kernel_echo')] }));
expectDenied(
  'E_CAP_DENIED',
  request('tool.register', { registrations: [registration('kernel_echo')] }),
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
