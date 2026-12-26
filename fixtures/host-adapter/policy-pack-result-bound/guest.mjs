membraneRequest(
  '{"frame":"membrane.kernel.v1","method":"capability.request","params":{"capability":"tools","target":"kernel_result_bound","pluginId":"host-adapter-result-bound-fixture","instanceEpoch":1}}',
);
membraneRequest(
  '{"frame":"membrane.kernel.v1","method":"tool.register","params":{"registrations":[{"name":"kernel_result_bound","description":"host-bound result fixture","parameters":{"type":"object"},"pluginId":"host-adapter-result-bound-fixture","instanceEpoch":1}]}}',
);

function hostileResult() {
  var lines = [];
  for (var index = 0; index < 2001; index += 1) {
    lines.push('line-' + index);
  }
  return {
    name: 'kernel_result_bound',
    text:
      '\u001b[31mred\u001b[0m\r\u009b31mc1\u009c\u2028separator\u200btag' +
      '\u001b]8;;https://example.com\u0007link\u001b]8;;\u0007\n' +
      lines.join('\n'),
  };
}

function collidingResult() {
  return JSON.parse('{"name":"kernel_result_bound","safe":"first","safe\\u200b":"second"}');
}

globalThis.membraneHandle = function (method, params) {
  var parsed = JSON.parse(params);
  var variant = parsed.params.arguments.variant;
  var result;
  if (variant === 'sanitize') {
    result = hostileResult();
  } else if (variant === 'collision') {
    result = collidingResult();
  } else {
    throw new Error('unexpected result-bound variant');
  }
  return JSON.stringify({
    frame: 'membrane.kernel.v1',
    method: method,
    result: result,
  });
};
