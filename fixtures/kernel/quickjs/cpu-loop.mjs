'use strict';

membraneRequest(
  '{"frame":"membrane.kernel.v1","method":"capability.request","params":{"capability":"tools","target":"kernel_echo","pluginId":"kernel-fixture","instanceEpoch":1}}',
);

while (true) {
  // Deliberate guest-controlled loop for MI-CPU-001.
}
