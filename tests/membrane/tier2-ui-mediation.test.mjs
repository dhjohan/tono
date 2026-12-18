import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

import { approveTier2 } from '../../src/membrane/cli/approval.mjs';
import { createDecisionJournal } from '../../src/membrane/policy/decision-journal.mjs';
import {
  WINDOWS_APPCONTAINER_PROFILE,
  createTier2PolicyPack,
} from '../../src/membrane/host/tier2-policy-pack.mjs';
import { createTier2UiMediator } from '../../src/membrane/host/tier2-ui-mediation.mjs';
import { SdkWireError } from '../../src/membrane/sdk/errors.mjs';
import { SchemaError } from '../../src/membrane/schema-error.mjs';

const NATIVE_ENTRY = readFileSync(
  fileURLToPath(new URL('../../fixtures/membrane/audit/native-addon.mjs', import.meta.url)),
);

/**
 * Admitted Tier 2 pack approving the statusline slot with tight quotas.
 */
function admittedPack() {
  const entryBytes = new Uint8Array(NATIVE_ENTRY);
  const manifestText = JSON.stringify({
    schema: 'membrane.v1',
    pluginId: 'tier2-ui-fixture',
    version: '0.1.0',
    tier: 2,
    entry: 'native-addon.mjs',
    entrySha256: createHash('sha256').update(entryBytes).digest('hex'),
    hostContracts: { piExtensionApi: '^1.1.0' },
    capabilities: {
      tools: { register: ['native_echo'], allowOverrideBuiltins: false },
      ui: { slots: ['statusline'], maxFrameBytes: 256, maxHz: 2 },
      limits: {
        memoryBytes: 8388608,
        initTimeoutMs: 10000,
        callTimeoutMs: 10000,
        fuelPerCall: 50000000,
        maxInflightHostCalls: 4,
      },
    },
  });
  const approved = approveTier2({
    manifestText,
    entryBytes,
    artifacts: [
      { path: 'native-addon.mjs', bytes: entryBytes },
      { path: 'build/Release/fast-addon.node', bytes: new Uint8Array([1]) },
    ],
    approvalId: 'ui-mediation-approval-1',
    existingLockfileText: null,
    platform: 'win32',
  });
  return createTier2PolicyPack({
    manifestText,
    lockfileText: approved.lockfileText,
    entryBytes,
    artifacts: [
      { path: 'native-addon.mjs', bytes: entryBytes },
      { path: 'build/Release/fast-addon.node', bytes: new Uint8Array([1]) },
    ],
    expectedTier2PolicyDigest: approved.summary.tier2PolicyDigest,
    sandboxProfile: WINDOWS_APPCONTAINER_PROFILE,
  });
}

/**
 * @param {number} revision
 * @param {string} [slot]
 * @param {string} [text]
 */
function frame(revision, slot = 'statusline', text = 'build ok') {
  return { slot, revision, nodes: [{ kind: 'text', text, style: ['bold'] }] };
}

test('mediation commits approved frames and returns only the validated frame', () => {
  const journal = createDecisionJournal();
  const mediator = createTier2UiMediator({
    pack: admittedPack(),
    instanceEpoch: 1,
    now: () => 1000,
    journal,
  });
  const result = mediator.mediateUiFrame(frame(1));
  assert.equal(result.outcome, 'committed');
  assert.deepEqual(result.frame, {
    slot: 'statusline',
    revision: 1,
    nodes: [{ kind: 'text', text: 'build ok', style: ['bold'] }],
  });
  assert.equal(result.trace?.event, 'ui_frame_commit');
  assert.equal(Object.isFrozen(result.frame), true);
  assert.deepEqual(
    journal.snapshot().map((record) => record.decisionId),
    [result.decision.decisionId],
  );
});

test('unapproved slots deny durably and structurally invalid frames fail at stage ui', () => {
  const journal = createDecisionJournal();
  const mediator = createTier2UiMediator({
    pack: admittedPack(),
    instanceEpoch: 1,
    now: () => 1000,
    journal,
  });
  assert.throws(
    () => mediator.mediateUiFrame(frame(1, 'widget')),
    (error) => {
      assert.ok(error instanceof SdkWireError);
      assert.equal(error.code, 'E_CAP_DENIED');
      assert.equal(error.stage, 'policy');
      return true;
    },
  );
  assert.throws(
    () => mediator.mediateUiFrame({ slot: 'statusline', revision: 1, nodes: [{ kind: 'evil' }] }),
    (error) => {
      assert.ok(error instanceof SchemaError);
      assert.equal(error.code, 'E_SCHEMA_INVALID');
      assert.equal(error.stage, 'ui');
      return true;
    },
  );
  assert.deepEqual(
    journal.snapshot().map((record) => record.decision),
    ['denied'],
  );
});

test('quota drops never return a renderable frame', () => {
  let nowMs = 1000;
  const mediator = createTier2UiMediator({
    pack: admittedPack(),
    instanceEpoch: 1,
    now: () => nowMs,
  });

  // Oversized frame drops by bytes.
  const oversized = mediator.mediateUiFrame(frame(1, 'statusline', 'x'.repeat(400)));
  assert.equal(oversized.outcome, 'dropped');
  assert.equal(oversized.frame, null);
  assert.equal(oversized.trace?.reasonClass, 'maxFrameBytes');
  assert.equal(oversized.trace?.code, 'E_RATE_LIMITED');

  // Commit revision 1, then replay drops by revision.
  assert.equal(mediator.mediateUiFrame(frame(1)).outcome, 'committed');
  const replay = mediator.mediateUiFrame(frame(1));
  assert.equal(replay.outcome, 'dropped');
  assert.equal(replay.frame, null);
  assert.equal(replay.trace?.reasonClass, 'revision');

  // Rate window: maxHz=2 commits inside the window, the third drops.
  assert.equal(mediator.mediateUiFrame(frame(2)).outcome, 'committed');
  const limited = mediator.mediateUiFrame(frame(3));
  assert.equal(limited.outcome, 'dropped');
  assert.equal(limited.trace?.reasonClass, 'maxHz');

  // Advancing the injected clock past the window admits again.
  nowMs += 1001;
  assert.equal(mediator.mediateUiFrame(frame(3)).outcome, 'committed');

  const snapshot = mediator.snapshot();
  assert.equal(snapshot.slots[0].dropCounts.maxFrameBytes, 1);
  assert.equal(snapshot.slots[0].dropCounts.revision, 1);
  assert.equal(snapshot.slots[0].dropCounts.maxHz, 1);
});

test('the default observation clock is monotonic performance time, not wall time', (t) => {
  t.mock.method(performance, 'now', () => 123.75);
  t.mock.method(Date, 'now', () => {
    throw new Error('wall clock must not be consulted');
  });
  const mediator = createTier2UiMediator({ pack: admittedPack(), instanceEpoch: 1 });
  assert.equal(mediator.mediateUiFrame(frame(1)).outcome, 'committed');
  assert.deepEqual(mediator.snapshot().slots[0].acceptedCommitTimestamps, [123]);
});

test('a pack without ui approval cannot construct the mediator', () => {
  const pack = admittedPack();
  const capabilities = /** @type {Record<string, unknown>} */ ({ ...pack.capabilities });
  delete capabilities.ui;
  assert.throws(
    () =>
      createTier2UiMediator({
        pack: { pluginId: pack.pluginId, capabilities },
        instanceEpoch: 1,
      }),
    (error) => error instanceof SchemaError && error.stage === 'policy',
  );
});

test('a failed journal append fails closed before any quota-state effect', () => {
  const mediator = createTier2UiMediator({
    pack: admittedPack(),
    instanceEpoch: 1,
    now: () => 1000,
    journal: {
      append: (/** @type {unknown} */ record) => record,
      appendUi: () => {
        throw new Error('journal unavailable');
      },
    },
  });

  // The oversized frame's drop decision cannot be journaled, so the mediator
  // fails closed and the drop counter is never incremented.
  assert.throws(
    () => mediator.mediateUiFrame(frame(1, 'statusline', 'x'.repeat(400))),
    /journal unavailable/,
  );
  assert.equal(mediator.snapshot().slots[0].dropCounts.maxFrameBytes, 0);

  // A commit whose journal append fails likewise leaves revision and rate
  // state untouched.
  assert.throws(() => mediator.mediateUiFrame(frame(1)), /journal unavailable/);
  assert.deepEqual(mediator.snapshot().slots[0].acceptedCommitTimestamps, []);
  assert.equal(mediator.snapshot().slots[0].lastCommittedRevision, 0);

  // A denial whose journal append fails also fails closed.
  const denialMediator = createTier2UiMediator({
    pack: admittedPack(),
    instanceEpoch: 1,
    now: () => 1000,
    journal: {
      append: () => {
        throw new Error('journal unavailable');
      },
      appendUi: (/** @type {unknown} */ record) => record,
    },
  });
  assert.throws(() => denialMediator.mediateUiFrame(frame(1, 'widget')), /journal unavailable/);
});
