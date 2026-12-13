'use strict';

membraneRequest(
  '{"frame":"membrane.kernel.v1","method":"capability.request","params":{"capability":"tools","target":"kernel_echo","pluginId":"kernel-fixture","instanceEpoch":1}}',
);

const retained = [];
while (true) {
  retained.push(new Array(65536).fill('membrane-memory-fixture'));
}
