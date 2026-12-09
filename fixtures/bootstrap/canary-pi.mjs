import { recordTrace } from './trace-event.mjs';

const IDENTITY = 'fixtures/bootstrap/canary-pi.mjs';
const SOURCE_PATH = 'fixtures/bootstrap/canary-pi.mjs';

recordTrace({
  eventType: 'canary_import',
  identity: IDENTITY,
  sourcePath: SOURCE_PATH,
});

export default function canaryPi() {
  recordTrace({
    eventType: 'canary_factory',
    identity: IDENTITY,
    sourcePath: SOURCE_PATH,
  });
}
