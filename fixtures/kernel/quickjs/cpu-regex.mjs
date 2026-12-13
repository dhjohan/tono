'use strict';

membraneRequest(
  '{"frame":"membrane.kernel.v1","method":"capability.request","params":{"capability":"tools","target":"kernel_echo","pluginId":"kernel-fixture","instanceEpoch":1}}',
);

const input = `${'a'.repeat(64)}!`;
const pattern = /(a+)+$/;
while (true) {
  pattern.test(input);
}
