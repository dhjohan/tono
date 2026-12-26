// Phase F MI-UI-002 guest fixture (ADR 0006 decision 4: quota drops and accounting).
//
// Boot: request the tools capability and register one probe tool. Then send five RAW
// `ui.commit_frame` requests on the approved statusline slot, in order:
//   1. revision 1, small text        -> committed (accepted, lastRevision 1)
//   2. revision 1, small text        -> dropped (stale revision)
//   3. revision 2, oversized text    -> dropped (byte quota, maxFrameBytes)
//   4. revision 3, small text        -> committed (second accepted commit)
//   5. revision 4, small text        -> dropped (over-frequency, maxHz)
// The probe tool echoes all five supervisor responses so the evidence can prove each drop
// reason class, that only the committed frames render, and that disposal is clean.
//
// This fixture proves only the exercised quota-drop/accounting boundary; MI-UI-002's
// over-frequency/stale-revision/oversized classes are covered here, while MI-RATE-001
// (flood quarantine), network, MI-ENV-002, and general guest cleanup remain not-run.
membraneRequest(
  '{"frame":"membrane.kernel.v1","method":"capability.request","params":{"capability":"tools","target":"kernel_ui_probe","pluginId":"host-adapter-ui-quota-fixture","instanceEpoch":1}}',
);

membraneRequest(
  '{"frame":"membrane.kernel.v1","method":"tool.register","params":{"registrations":[{"name":"kernel_ui_probe","description":"ui quota probe","parameters":{"type":"object"},"pluginId":"host-adapter-ui-quota-fixture","instanceEpoch":1}]}}',
);

function frameRequest(slot, revision, text) {
  return JSON.stringify({
    frame: 'membrane.kernel.v1',
    method: 'ui.commit_frame',
    params: { slot, revision, nodes: [{ kind: 'text', text }] },
  });
}

function parseResponse(text) {
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

const frames = [
  parseResponse(membraneRequest(frameRequest('statusline', 1, 'base'))),
  parseResponse(membraneRequest(frameRequest('statusline', 1, 'stale'))),
  parseResponse(membraneRequest(frameRequest('statusline', 2, 'x'.repeat(5000)))),
  parseResponse(membraneRequest(frameRequest('statusline', 3, 'third'))),
  parseResponse(membraneRequest(frameRequest('statusline', 4, 'fourth'))),
];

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
        frames,
      },
    });
  }
  throw new Error('unexpected membrane handle method');
};
