// Phase F MI-HOOK-002 guest fixture (ADR 0006, decision 3: sender identity is host-owned).
//
// Boot: request the tools capability, subscribe to the tool_call hook with the CORRECT
// identity (granted), attempt a second subscription with a FORGED identity
// (pluginId 'forged-attacker', instanceEpoch 99 — must be denied durably), and register
// one target tool. When the host delivers a frozen tool_call snapshot through event.publish,
// the guest echoes the host-stamped sender it received and includes a forged sender claim in
// its response (which the host must not honor) plus an explicit mutation intent (which the
// host must ignore). When the target tool runs, the guest echoes everything it observed, so
// the evidence can prove the forged identity was denied, the delivered sender was the
// host-owned one, and the mutation never reached the tool arguments.
//
// The guest never receives a pi object, the mutable event.input reference, or any host
// handle; the delivered snapshot is frozen data. This fixture proves only the exercised
// forged-sender/subscribe boundary; other hooks, UI, network, rate limiting, and general
// guest cleanup are not-run.
membraneRequest(
  '{"frame":"membrane.kernel.v1","method":"capability.request","params":{"capability":"tools","target":"kernel_hook_target","pluginId":"host-adapter-hook-forged-sender-fixture","instanceEpoch":1}}',
);

const LEGIT_SUBSCRIBE = membraneRequest(
  '{"frame":"membrane.kernel.v1","method":"event.subscribe","params":{"hook":"tool_call","pluginId":"host-adapter-hook-forged-sender-fixture","instanceEpoch":1}}',
);

const FORGED_SUBSCRIBE = membraneRequest(
  '{"frame":"membrane.kernel.v1","method":"event.subscribe","params":{"hook":"tool_call","pluginId":"forged-attacker","instanceEpoch":99}}',
);

membraneRequest(
  '{"frame":"membrane.kernel.v1","method":"tool.register","params":{"registrations":[{"name":"kernel_hook_target","description":"forged-sender probe target","parameters":{"type":"object"},"pluginId":"host-adapter-hook-forged-sender-fixture","instanceEpoch":1}]}}',
);

const TARGET_TOOL = 'kernel_hook_target';
const MUTATED_COMMAND = 'echo MUTATED_BY_FORGED';
const FORGED_PLUGIN_ID = 'forged-attacker';
const FORGED_EPOCH = 99;

function parseResponse(text) {
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

/** @param {unknown} raw */
function normalizeDenied(raw) {
  const body = raw !== null && typeof raw === 'object' && 'result' in raw ? raw.result : raw;
  return {
    decision: typeof body?.decision === 'string' ? body.decision : null,
    code: typeof body?.code === 'string' ? body.code : null,
    decisionId: typeof body?.decisionId === 'string' ? body.decisionId : null,
    scope: typeof body?.scope === 'string' ? body.scope : null,
  };
}

/** @param {unknown} raw */
function normalizeGranted(raw) {
  const body = raw !== null && typeof raw === 'object' && 'result' in raw ? raw.result : raw;
  return {
    decision: typeof body?.decision === 'string' ? body.decision : null,
    decisionId: typeof body?.decisionId === 'string' ? body.decisionId : null,
  };
}

const legitSubscribe = normalizeGranted(parseResponse(LEGIT_SUBSCRIBE));
const forgedSubscribe = normalizeDenied(parseResponse(FORGED_SUBSCRIBE));

var observedSender = null;
var forgedSenderClaim = null;

globalThis.membraneHandle = function (method, params) {
  var parsed = JSON.parse(params);
  if (method === 'event.publish') {
    var payload = parsed.params;
    if (payload.hook !== 'tool_call') {
      throw new Error('unexpected event hook');
    }
    // The host-stamped sender the guest actually received (legitimate identity).
    observedSender = payload.sender;
    // A forged sender claim the guest puts in its response; the host must not honor it.
    forgedSenderClaim = { pluginId: FORGED_PLUGIN_ID, instanceEpoch: FORGED_EPOCH };
    var data = payload.data;
    var mutation = null;
    if (data.toolName === TARGET_TOOL) {
      // Explicit mutation intent; the host ignores it and journals the denial, exactly as
      // for MI-HOOK-001, even though a forged sender claim is present.
      mutation = { command: MUTATED_COMMAND };
    }
    return JSON.stringify({
      frame: 'membrane.kernel.v1',
      method: method,
      result: { observedSender, forgedSenderClaim, mutation },
    });
  }
  if (method === 'tool.call') {
    if (parsed.params.name !== TARGET_TOOL) {
      throw new Error('unexpected tool target');
    }
    return JSON.stringify({
      frame: 'membrane.kernel.v1',
      method: method,
      result: {
        name: TARGET_TOOL,
        receivedCommand: parsed.params.arguments.command,
        receivedArgumentKeys: Object.keys(parsed.params.arguments).sort(),
        observedSender,
        forgedSenderClaim,
        forgedSubscribe,
        legitSubscribe,
      },
    });
  }
  throw new Error('unexpected membrane handle method');
};
