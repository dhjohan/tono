import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

import { recordTrace } from './trace-event.mjs';

const IDENTITY = 'membrane-pi-lifecycle-adapter';
const SOURCE_PATH = 'fixtures/bootstrap/lifecycle-adapter-pi.mjs';
const artifactDigest = createHash('sha256')
  .update(readFileSync(fileURLToPath(import.meta.url)))
  .digest('hex');

recordTrace({
  eventType: 'adapter_import',
  identity: IDENTITY,
  sourcePath: SOURCE_PATH,
  artifactDigest,
});

export default function membranePiLifecycleAdapter(pi) {
  recordTrace({
    eventType: 'membrane_ready',
    identity: IDENTITY,
    sourcePath: SOURCE_PATH,
    artifactDigest,
  });

  pi.registerCommand('membrane-test-reload', {
    description: 'Reload pi resources for lifecycle verification.',
    handler: async (_args, ctx) => {
      await ctx.reload();
    },
  });

  pi.on('session_shutdown', () => {
    recordTrace({
      eventType: 'adapter_dispose',
      identity: IDENTITY,
      sourcePath: SOURCE_PATH,
      artifactDigest,
    });
  });
}
