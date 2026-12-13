'use strict';

membraneRequest(
  '{"frame":"membrane.kernel.v1","method":"capability.request","params":{"capability":"net","target":"not-approved.example.com:443","pluginId":"kernel-fixture","instanceEpoch":1}}',
);
