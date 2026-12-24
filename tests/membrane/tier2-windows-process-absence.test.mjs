import assert from 'node:assert/strict';
import test from 'node:test';

import {
  parseProcessQueryOutput,
  parseSleepProbeIdentities,
  verifyProcessesGone,
} from '../../scripts/tier2/windows-process-absence.mjs';

/**
 * @param {{ ok: boolean, states: Map<number, 'absent' | 'present' | 'recycled'> }} outcome
 */
function fixedQuery(outcome) {
  return () => outcome;
}

/**
 * @param {Array<{ ok: boolean, states: Map<number, 'absent' | 'present' | 'recycled'> }>} sequence
 */
function sequencedQuery(sequence) {
  let index = 0;
  return () => {
    const outcome = sequence[Math.min(index, sequence.length - 1)];
    index += 1;
    return outcome;
  };
}

/**
 * @param {number} pid
 * @param {'absent' | 'present' | 'recycled'} state
 */
const gone = (pid, state) => ({ ok: true, states: new Map([[pid, state]]) });

test('probe identities parse with and without creation times', () => {
  const windows = parseSleepProbeIdentities(
    'CHILD:6996 DEPTH:2 CREATED:134112345678901234\n' +
      'HELPER-STARTED\n' +
      'GRANDCHILD:8708 CREATED:134112345678901235\n',
  );
  assert.deepEqual(windows, [
    { role: 'CHILD', pid: 6996, created: '134112345678901234' },
    { role: 'GRANDCHILD', pid: 8708, created: '134112345678901235' },
  ]);

  const linux = parseSleepProbeIdentities('CHILD:123 DEPTH:2\nHELPER-STARTED\nGRANDCHILD:456\n');
  assert.deepEqual(linux, [
    { role: 'CHILD', pid: 123, created: null },
    { role: 'GRANDCHILD', pid: 456, created: null },
  ]);
});

test('query output parsing accepts complete JSONL and fails closed otherwise', () => {
  const entries = [
    { pid: 6996, created: '134112345678901234' },
    { pid: 8708, created: '134112345678901235' },
  ];
  assert.deepEqual(
    parseProcessQueryOutput(
      '\n{"pid":6996,"state":"absent"}\n\n{"pid":8708,"state":"recycled"}\n',
      entries,
    ),
    {
      ok: true,
      states: new Map([
        [6996, 'absent'],
        [8708, 'recycled'],
      ]),
    },
  );
  // A missing per-PID line fails the whole query closed.
  assert.equal(parseProcessQueryOutput('{"pid":6996,"state":"absent"}\n', entries).ok, false);
  // Unknown states and malformed lines fail closed.
  assert.equal(parseProcessQueryOutput('{"pid":6996,"state":"alive"}\n', [entries[0]]).ok, false);
  assert.equal(parseProcessQueryOutput('not json\n', entries).ok, false);
  assert.equal(parseProcessQueryOutput('{"pid":"6996","state":"absent"}\n', entries).ok, false);
});

test('absence check resolves immediately when every process is gone', async () => {
  let calls = 0;
  const result = await verifyProcessesGone(
    [
      { pid: 6996, created: '134112345678901234' },
      { pid: 8708, created: '134112345678901235' },
    ],
    {
      execute: (batch) => {
        calls += 1;
        assert.equal(batch.length, 2);
        return {
          ok: true,
          states: new Map([
            [6996, 'absent'],
            [8708, 'absent'],
          ]),
        };
      },
    },
  );
  assert.equal(result.gone, true);
  assert.equal(result.error, null);
  assert.equal(calls, 1);
});

test('absence check retries transient query failures before the deadline', async () => {
  const result = await verifyProcessesGone([{ pid: 6996, created: '134112345678901234' }], {
    deadlineMs: 5000,
    pollMs: 100,
    execute: sequencedQuery([{ ok: false, states: new Map() }, gone(6996, 'absent')]),
    sleep: async () => {},
  });
  assert.equal(result.gone, true);
  assert.deepEqual(result.entries, [{ pid: 6996, created: '134112345678901234', state: 'absent' }]);
});

test('absence check treats a recycled PID as gone but a survivor as failure', async () => {
  const recycled = await verifyProcessesGone([{ pid: 6996, created: '134112345678901234' }], {
    execute: fixedQuery(gone(6996, 'recycled')),
    sleep: async () => {},
  });
  assert.equal(recycled.gone, true);
  assert.deepEqual(recycled.entries, [
    { pid: 6996, created: '134112345678901234', state: 'recycled' },
  ]);

  const survivor = await verifyProcessesGone([{ pid: 6996, created: '134112345678901234' }], {
    deadlineMs: 300,
    pollMs: 100,
    execute: fixedQuery(gone(6996, 'present')),
    sleep: async () => {},
  });
  assert.equal(survivor.gone, false);
  assert.equal(survivor.error, null);
  assert.deepEqual(survivor.entries, [
    { pid: 6996, created: '134112345678901234', state: 'present' },
  ]);
});

test('absence check rejects identities it cannot verify', async () => {
  const empty = await verifyProcessesGone([]);
  assert.equal(empty.gone, false);
  assert.equal(empty.error, 'no expected identities');

  const badCreated = await verifyProcessesGone([{ pid: 6996, created: 'not-a-filetime' }]);
  assert.equal(badCreated.gone, false);
  assert.equal(badCreated.error, 'invalid expected identity');
});

test('absence check stays bounded and fails closed on persistent query errors', async () => {
  const clock = { now: 0 };
  let calls = 0;
  const result = await verifyProcessesGone([{ pid: 6996, created: '134112345678901234' }], {
    deadlineMs: 500,
    pollMs: 100,
    execute: () => {
      calls += 1;
      return { ok: false, states: new Map() };
    },
    now: () => clock.now,
    sleep: async (ms) => {
      clock.now += ms;
    },
  });
  assert.equal(result.gone, false);
  assert.equal(result.error, 'process query failed');
  assert.equal(result.waitedMs, 500);
  assert.deepEqual(result.entries, [
    { pid: 6996, created: '134112345678901234', state: 'unknown' },
  ]);
  // t=0,100,...,500: one query per tick, deadline inclusive, never unbounded.
  assert.equal(calls, 6);
});

test('a duplicate PID line or duplicate expected identity fails closed', () => {
  const entries = [
    { pid: 6996, created: '134112345678901234' },
    { pid: 8708, created: '134112345678901235' },
  ];
  const duplicatedLine =
    '{"pid":6996,"state":"absent"}\n{"pid":6996,"state":"present"}\n{"pid":8708,"state":"absent"}\n';
  assert.equal(parseProcessQueryOutput(duplicatedLine, entries).ok, false);
  const duplicatedExpected = [entries[0], { ...entries[0] }];
  assert.equal(
    parseProcessQueryOutput('{"pid":6996,"state":"absent"}\n', duplicatedExpected).ok,
    false,
  );
});
