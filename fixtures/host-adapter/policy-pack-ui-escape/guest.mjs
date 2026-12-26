// Phase F MI-UI-001 guest fixture (ADR 0006 decision 4: declarative UI boundary).
//
// Boot: request the tools capability and register one probe tool. Then send two RAW
// `ui.commit_frame` requests (bypassing any guest-side validation, to test the HOST
// declarative boundary): one hostile frame whose text node contains an OSC escape sequence
// and one valid escape-free frame. The supervisor must reject the hostile frame with
// E_SCHEMA_INVALID at stage `ui` (never committed, never rendered) and commit the valid
// frame, which the adapter renders via a text-safe sink. The probe tool echoes both
// supervisor responses so the evidence can prove the rejection and the commit/render.
//
// This fixture proves only the exercised ui.commit_frame escape-rejection boundary; UI
// quotas/over-frequency/stale-revision (MI-UI-002), rate limiting (MI-RATE-001), network,
// raw-diagnostic env (MI-ENV-002), and general guest cleanup remain not-run.
membraneRequest(
  '{"frame":"membrane.kernel.v1","method":"capability.request","params":{"capability":"tools","target":"kernel_ui_probe","pluginId":"host-adapter-ui-escape-fixture","instanceEpoch":1}}',
);

membraneRequest(
  '{"frame":"membrane.kernel.v1","method":"tool.register","params":{"registrations":[{"name":"kernel_ui_probe","description":"ui-escape probe","parameters":{"type":"object"},"pluginId":"host-adapter-ui-escape-fixture","instanceEpoch":1}]}}',
);

const HOSTILE_FRAME = JSON.stringify({
  frame: 'membrane.kernel.v1',
  method: 'ui.commit_frame',
  params: {
    slot: 'statusline',
    revision: 1,
    nodes: [{ kind: 'text', text: 'ok \u001b]0;pi-pwned\u0007 end' }],
  },
});

const VALID_FRAME = JSON.stringify({
  frame: 'membrane.kernel.v1',
  method: 'ui.commit_frame',
  params: {
    slot: 'statusline',
    revision: 1,
    nodes: [{ kind: 'text', text: 'build ok' }],
  },
});

const hostileResponse = membraneRequest(HOSTILE_FRAME);
const validResponse = membraneRequest(VALID_FRAME);

function parseResponse(text) {
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

const hostile = parseResponse(hostileResponse);
const valid = parseResponse(validResponse);

globalThis.membraneHandle = function (method, params) {
  var parsed = JSON.parse(params);
  if (method === 'tool.call') {
    if (parsed.params.name !== 'kernel_ui_probe') {
      throw new Error('unexpected tool target');
    }
    return JSON.stringify({
      frame: 'membrane.kernel.v1',
      method: method,
      result: {
        name: 'kernel_ui_probe',
        hostileResponse: hostile,
        validResponse: valid,
      },
    });
  }
  throw new Error('unexpected membrane handle method');
};
