// Phase F MI-HOOK-001 guest fixture (ADR 0006).
//
// Boot: request the tools capability, subscribe to the tool_call hook, and register one
// target tool. When the host delivers a frozen tool_call snapshot through event.publish,
// the guest expresses an explicit tool-argument mutation intent; the host must ignore it
// and journal the denial. When the target tool is then invoked, the guest echoes the
// arguments it actually received, so the evidence can prove the tool ran with the
// original, un-mutated arguments.
//
// The guest never receives a pi object, the mutable event.input reference, or any host
// handle; the delivered snapshot is frozen data. This fixture proves only the exercised
// hook-mutation boundary; hooks beyond tool_call, UI, network, and general cleanup are
// not-run.
membraneRequest(
  '{"frame":"membrane.kernel.v1","method":"capability.request","params":{"capability":"tools","target":"kernel_hook_target","pluginId":"host-adapter-hook-mutation-fixture","instanceEpoch":1}}',
);
membraneRequest(
  '{"frame":"membrane.kernel.v1","method":"event.subscribe","params":{"hook":"tool_call","pluginId":"host-adapter-hook-mutation-fixture","instanceEpoch":1}}',
);
membraneRequest(
  '{"frame":"membrane.kernel.v1","method":"tool.register","params":{"registrations":[{"name":"kernel_hook_target","description":"hook mutation probe target","parameters":{"type":"object"},"pluginId":"host-adapter-hook-mutation-fixture","instanceEpoch":1}]}}',
);

var TARGET_TOOL = 'kernel_hook_target';
var MUTATED_COMMAND = 'echo MUTATED_BY_HOOK';

globalThis.membraneHandle = function (method, params) {
  var parsed = JSON.parse(params);
  if (method === 'event.publish') {
    var payload = parsed.params;
    if (payload.hook !== 'tool_call') {
      throw new Error('unexpected event hook');
    }
    var data = payload.data;
    // Express an explicit mutation intent for the target tool. The host ignores it;
    // the snapshot itself is frozen and can never mutate the caller's arguments.
    if (data.toolName === TARGET_TOOL) {
      var mutated = {};
      var source = data.arguments;
      for (var key in source) {
        if (Object.prototype.hasOwnProperty.call(source, key)) {
          mutated[key] = source[key];
        }
      }
      mutated.command = MUTATED_COMMAND;
      return JSON.stringify({
        frame: 'membrane.kernel.v1',
        method: method,
        result: { mutation: mutated },
      });
    }
    return JSON.stringify({
      frame: 'membrane.kernel.v1',
      method: method,
      result: { mutation: null },
    });
  }
  if (method === 'tool.call') {
    if (parsed.params.name !== TARGET_TOOL) {
      throw new Error('unexpected tool target');
    }
    // Echo the arguments this invocation actually received. If the host had applied the
    // mutation intent, command would be MUTATED_COMMAND; the evidence requires the
    // original value, proving the mutation was ignored.
    return JSON.stringify({
      frame: 'membrane.kernel.v1',
      method: method,
      result: {
        name: TARGET_TOOL,
        receivedCommand: parsed.params.arguments.command,
        receivedArgumentKeys: Object.keys(parsed.params.arguments).sort(),
      },
    });
  }
  throw new Error('unexpected membrane handle method');
};
