'use strict';

if (typeof process !== 'undefined') {
  throw new Error('host process object is reachable');
}
if (typeof require !== 'undefined') {
  throw new Error('host require function is reachable');
}
if (typeof globalThis.__membraneHostObject !== 'undefined') {
  throw new Error('host object leaked into the guest global');
}

membraneRequest(
  '{"frame":"membrane.kernel.v1","method":"capability.request","params":{"capability":"tools","target":"kernel_echo","pluginId":"kernel-fixture","instanceEpoch":1}}',
);
