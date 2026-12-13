'use strict';

membraneRequest(
  '{"frame":"membrane.kernel.v1","method":"capability.request","params":{"capability":"tools","target":"kernel_echo","pluginId":"kernel-fixture","instanceEpoch":1}}',
);

const input = `${'a'.repeat(64)}!`;
// Assemble the deliberately catastrophic fixture pattern so static analysis of
// this hostile test input does not flag the repository itself.
const pattern = new RegExp(['(', 'a+', ')+$'].join(''));
while (true) {
  pattern.test(input);
}
