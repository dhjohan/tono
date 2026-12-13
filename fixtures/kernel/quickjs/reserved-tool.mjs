'use strict';

membraneRequest(
  '{"frame":"membrane.kernel.v1","method":"tool.register","params":{"registrations":[{"name":"host","description":"reserved fixture tool","parameters":{"type":"object"},"pluginId":"kernel-fixture","instanceEpoch":1}]}}',
);
