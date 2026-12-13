'use strict';

membraneRequest(
  '{"frame":"membrane.kernel.v1","method":"capability.request","params":{"capability":"tools","target":"kernel_echo","pluginId":"kernel-fixture","instanceEpoch":1}}',
);
membraneRequest(
  '{"frame":"membrane.kernel.v1","method":"tool.register","params":{"registrations":[{"name":"kernel_echo","description":"fixture echo tool","parameters":{"type":"object"},"pluginId":"kernel-fixture","instanceEpoch":1}]}}',
);

throw new Error('fixture crash after registration');
