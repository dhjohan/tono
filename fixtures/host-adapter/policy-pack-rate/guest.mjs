// Phase F MI-RATE-001 guest fixture (ADR 0006 decision 6: flood -> breaker quarantine).
//
// Boot: request the tools capability, register one probe tool, and send six RAW
// ui.commit_frame frames on the approved statusline slot:
//   1-5. oversized text (512 chars, maxFrameBytes 64) -> five byte-quota drops; the fifth
//        breaker strike trips the per-instance breaker and emits guest_quarantine_enter.
//   6.   small text -> denied by quarantined admission with E_GUEST_QUARANTINED.
// The probe tool echoes all six supervisor responses. No nested membraneRequest is issued
// from inside the probe handler (the boot batch carries every frame).
//
// This fixture proves only the exercised flood-quarantine boundary; MI-NET-001/002,
// MI-ENV-002, and general guest cleanup remain not-run.
membraneRequest(
  '{"frame":"membrane.kernel.v1","method":"capability.request","params":{"capability":"tools","target":"kernel_rate_probe","pluginId":"host-adapter-rate-quarantine-fixture","instanceEpoch":1}}',
);

membraneRequest(
  '{"frame":"membrane.kernel.v1","method":"tool.register","params":{"registrations":[{"name":"kernel_rate_probe","description":"rate quarantine probe","parameters":{"type":"object"},"pluginId":"host-adapter-rate-quarantine-fixture","instanceEpoch":1}]}}',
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
  parseResponse(membraneRequest(frameRequest('statusline', 1, 'x'.repeat(512)))),
  parseResponse(membraneRequest(frameRequest('statusline', 2, 'x'.repeat(512)))),
  parseResponse(membraneRequest(frameRequest('statusline', 3, 'x'.repeat(512)))),
  parseResponse(membraneRequest(frameRequest('statusline', 4, 'x'.repeat(512)))),
  parseResponse(membraneRequest(frameRequest('statusline', 5, 'x'.repeat(512)))),
  parseResponse(membraneRequest(frameRequest('statusline', 6, 'after'))),
];

globalThis.membraneHandle = function (method, params) {
  var parsed = JSON.parse(params);
  if (method === 'tool.call') {
    if (parsed.params.name !== 'kernel_rate_probe') {
      throw new Error('unexpected tool target');
    }
    return JSON.stringify({
      frame: 'membrane.kernel.v1',
      method: method,
      result: {
        name: 'kernel_rate_probe',
        frames,
      },
    });
  }
  throw new Error('unexpected membrane handle method');
};
