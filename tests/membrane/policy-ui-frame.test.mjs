/**
 * Host UI frame guard coverage (`docs/host-policy-spec.md` §7, `INV-POL-006`,
 * `MI-POL-007`).
 *
 * Structural failures are `SchemaError` `E_SCHEMA_INVALID` at stage `ui`, while
 * an unapproved slot is a policy denial and an over-limit frame is a UI drop
 * with the frozen `E_RATE_LIMITED` code at stage `ui`. Drops never return a
 * renderable frame and never retain raw frame text. Schema-layer evidence only:
 * no real renderer, host TUI, or runtime enforcement is claimed.
 */

import assert from 'node:assert/strict';
import { Buffer } from 'node:buffer';
import test from 'node:test';

import { createDecisionJournal } from '../../src/membrane/policy/decision-journal.mjs';
import { createPolicyDecisionRecord } from '../../src/membrane/policy/decision.mjs';
import {
  createUiFrameGuard,
  UI_RATE_WINDOW_MS,
} from '../../src/membrane/policy/ui-frame-guard.mjs';
import { validateUiFrameDecision } from '../../src/membrane/policy/ui-decision.mjs';
import { policyFail, SchemaError, uiFail } from '../../src/membrane/schema-error.mjs';
import { SdkWireError, wireDenial } from '../../src/membrane/sdk/errors.mjs';
import { validateUiFrame } from '../../src/membrane/sdk/ui-frame.mjs';

const PLUGIN_ID = 'working-activity';
const INSTANCE_EPOCH = 1;

/**
 * @param {number} [maxFrameBytes]
 * @param {number} [maxHz]
 * @param {string[]} [slots]
 */
function guard(maxFrameBytes = 16384, maxHz = 4, slots = ['statusline', 'widget']) {
  return createUiFrameGuard({
    pluginId: PLUGIN_ID,
    instanceEpoch: INSTANCE_EPOCH,
    slots,
    maxFrameBytes,
    maxHz,
  });
}

/**
 * @param {number} revision
 * @param {string} [slot]
 * @param {string} [text]
 * @returns {Record<string, unknown>}
 */
function frame(revision, slot = 'statusline', text = 'build ok') {
  return {
    slot,
    revision,
    nodes: [{ kind: 'text', text, style: ['bold'] }],
  };
}

/**
 * @param {unknown} value
 * @returns {number}
 */
function utf8Bytes(value) {
  return Buffer.byteLength(JSON.stringify(value), 'utf8');
}

/**
 * @param {() => unknown} fn
 * @returns {unknown}
 */
function captureThrow(fn) {
  try {
    fn();
  } catch (error) {
    return error;
  }
  throw new Error('expected the call to throw');
}

/**
 * @param {unknown} error
 */
function assertUiSchemaError(error) {
  assert.ok(error instanceof SchemaError, `expected a SchemaError, got ${String(error)}`);
  assert.equal(error.code, 'E_SCHEMA_INVALID');
  assert.equal(error.stage, 'ui');
  assert.equal(error.membrane, 'schema-fail');
}

/**
 * @param {unknown} error
 */
function assertPolicySchemaError(error) {
  assert.ok(error instanceof SchemaError, `expected a SchemaError, got ${String(error)}`);
  assert.equal(error.code, 'E_SCHEMA_INVALID');
  assert.equal(error.stage, 'policy');
  assert.equal(error.membrane, 'schema-fail');
}

/**
 * @param {unknown} error
 * @param {string} code
 * @param {string} stage
 */
function assertWireErrorShape(error, code, stage) {
  assert.ok(error instanceof SdkWireError, `expected an SdkWireError, got ${String(error)}`);
  assert.equal(error.code, code);
  assert.equal(error.stage, stage);
  assert.equal(error.membrane, 'wire-fail');
}

test('MI-POL-007: byte, revision, and rate violations drop synchronously and never render', () => {
  const payload = frame(1);
  const exactBytes = utf8Bytes(payload);
  const journal = createDecisionJournal();
  let renders = 0;

  const exact = guard(exactBytes, 4);
  const committed = exact.evaluateCommit(payload, { nowMs: 0 });
  assert.equal(committed.decision.decision, 'committed');
  assert.ok(committed.frame !== null);
  assert.equal(committed.frame.revision, 1);
  assert.equal(committed.denial, null);
  assert.ok(committed.trace !== null);
  assert.equal(committed.trace.event, 'ui_frame_commit');
  assert.equal(committed.trace.frameBytes, exactBytes);
  assert.equal(committed.trace.code, null);
  // Journal the decision first, then apply the pending quota-state effect.
  journal.appendUi(committed.decision);
  committed.apply();
  renders += 1;
  assert.equal(renders, 1);

  const overBytes = guard(exactBytes - 1, 4);
  const tooLarge = overBytes.evaluateCommit(payload, { nowMs: 0 });
  assert.equal(tooLarge.decision.decision, 'dropped');
  assert.equal(tooLarge.decision.reason, 'ui.maxFrameBytes');
  assert.equal(tooLarge.frame, null);
  assert.ok(tooLarge.trace !== null);
  assert.equal(tooLarge.trace.event, 'ui_frame_drop');
  assert.equal(tooLarge.trace.code, 'E_RATE_LIMITED');
  assert.equal(tooLarge.trace.stage, 'ui');
  assert.equal(tooLarge.trace.reasonClass, 'maxFrameBytes');
  // The byte quota is measured against the raw input before any clone, so the
  // drop evidence carries the exact serialized byte count.
  assert.equal(tooLarge.trace.frameBytes, exactBytes);
  assert.equal(
    JSON.stringify(tooLarge).includes('build ok'),
    false,
    'no raw frame text in the drop',
  );
  journal.appendUi(tooLarge.decision);
  tooLarge.apply();
  assert.equal(renders, 1, 'a dropped frame must never reach a renderer');
  assert.equal(overBytes.snapshot().slots[0].dropCounts.maxFrameBytes, 1);
  assert.deepEqual(overBytes.snapshot().slots[0].acceptedCommitTimestamps, []);

  // Revision equality and regression drop without advancing committed revision.
  const revisions = guard(16384, 4);
  const revisionCommit = revisions.evaluateCommit(frame(2), { nowMs: 0 });
  revisionCommit.apply();
  for (const [index, revision] of [2, 1].entries()) {
    const stale = revisions.evaluateCommit(frame(revision), { nowMs: index + 1 });
    assert.equal(stale.decision.decision, 'dropped');
    assert.equal(stale.decision.reason, 'ui.revision');
    assert.equal(stale.frame, null);
    assert.equal(stale.trace?.reasonClass, 'revision');
    stale.apply();
  }
  assert.equal(revisions.snapshot().slots[0].lastCommittedRevision, 2);
  assert.equal(revisions.snapshot().slots[0].dropCounts.revision, 2);

  // A forward revision after drops still commits.
  const recovered = revisions.evaluateCommit(frame(3), { nowMs: 3 });
  assert.equal(recovered.decision.decision, 'committed');
  recovered.apply();

  // maxHz counts accepted commits only; a rate drop consumes no commit slot.
  const rates = guard(16384, 1);
  const rateCommit = rates.evaluateCommit(frame(1), { nowMs: 0 });
  assert.equal(rateCommit.decision.decision, 'committed');
  rateCommit.apply();
  const rateDrop = rates.evaluateCommit(frame(2), { nowMs: UI_RATE_WINDOW_MS - 1 });
  assert.equal(rateDrop.decision.decision, 'dropped');
  assert.equal(rateDrop.decision.reason, 'ui.maxHz');
  assert.equal(rateDrop.trace?.reasonClass, 'maxHz');
  rateDrop.apply();
  assert.deepEqual(rates.snapshot().slots[0].acceptedCommitTimestamps, [0]);
  assert.equal(rates.snapshot().slots[0].dropCounts.maxHz, 1);

  // The rolling window is half-open: an accepted commit exactly 1000ms old expires.
  const afterWindow = rates.evaluateCommit(frame(3), { nowMs: UI_RATE_WINDOW_MS });
  assert.equal(afterWindow.decision.decision, 'committed');
  afterWindow.apply();

  // Slots and instances are independent.
  const isolated = guard(16384, 1);
  const isolatedStatusline = isolated.evaluateCommit(frame(1, 'statusline'), { nowMs: 0 });
  assert.equal(isolatedStatusline.decision.decision, 'committed');
  isolatedStatusline.apply();
  const isolatedWidget = isolated.evaluateCommit(frame(1, 'widget'), { nowMs: 0 });
  assert.equal(isolatedWidget.decision.decision, 'committed');
  isolatedWidget.apply();
  const isolatedReplay = isolated.evaluateCommit(frame(2, 'statusline'), { nowMs: 1 });
  assert.equal(isolatedReplay.decision.decision, 'dropped');
  isolatedReplay.apply();
  const otherInstance = createUiFrameGuard({
    pluginId: PLUGIN_ID,
    instanceEpoch: 2,
    slots: ['statusline'],
    maxFrameBytes: 16384,
    maxHz: 1,
  });
  const otherCommit = otherInstance.evaluateCommit(frame(1, 'statusline'), { nowMs: 0 });
  assert.equal(otherCommit.decision.decision, 'committed');
  otherCommit.apply();

  // The byte quota is preflighted against the raw input before any clone: an
  // over-limit frame with an approved slot drops even when its node grammar is
  // malformed, because the frame is over budget regardless of other defects.
  const malformedOversized = guard(1, 4);
  const oversizedDrop = malformedOversized.evaluateCommit(
    { slot: 'statusline', revision: 1, nodes: [{ kind: 'unknown', text: 'x' }] },
    { nowMs: 0 },
  );
  assert.equal(oversizedDrop.decision.decision, 'dropped');
  assert.equal(oversizedDrop.decision.reason, 'ui.maxFrameBytes');
  assert.equal(oversizedDrop.trace?.reasonClass, 'maxFrameBytes');
  oversizedDrop.apply();
  assert.equal(malformedOversized.snapshot().slots[0].dropCounts.maxFrameBytes, 1);

  // Within-budget structural failures are still stage-ui schema errors and
  // never become quota drops.
  const malformedWithinBudget = guard(16384, 4);
  const structural = captureThrow(() =>
    malformedWithinBudget.evaluateCommit(
      { slot: 'statusline', revision: 1, nodes: [{ kind: 'unknown', text: 'x' }] },
      { nowMs: 0 },
    ),
  );
  assertUiSchemaError(structural);
  assert.equal(malformedWithinBudget.snapshot().slots[0].dropCounts.maxFrameBytes, 0);
});

test('the guard returns journalable, frozen decisions and never mutates caller frames', () => {
  const journal = createDecisionJournal();
  const payload = frame(1);
  const before = JSON.stringify(payload);
  const uiGuard = guard();

  const committed = uiGuard.evaluateCommit(payload, { nowMs: 0 });
  assert.equal(JSON.stringify(payload), before);
  assert.equal(Object.isFrozen(payload), false);
  assert.equal(Object.isFrozen(committed), true);
  assert.equal(Object.isFrozen(committed.decision), true);
  assert.equal(Object.isFrozen(committed.frame), true);
  assert.equal(Object.isFrozen(committed.trace), true);
  assert.deepEqual(validateUiFrameDecision(committed.decision), committed.decision);
  journal.appendUi(committed.decision);
  committed.apply();

  const dropped = uiGuard.evaluateCommit(frame(1), { nowMs: 1 });
  assert.equal(dropped.decision.decision, 'dropped');
  assert.equal(Object.isFrozen(dropped.decision), true);
  assert.equal(dropped.frame, null);
  journal.appendUi(dropped.decision);
  dropped.apply();

  assert.equal(journal.snapshot().length, 2);
  assert.deepEqual(
    journal.snapshot().map((record) => record.decisionId),
    [committed.decision.decisionId, dropped.decision.decisionId],
  );
  assert.equal(Object.isFrozen(uiGuard.snapshot()), true);
});

test('unapproved slots deny at policy without quota state, while assertCommit preserves the wire shape', () => {
  const uiGuard = guard(16384, 4, ['statusline']);

  const denied = uiGuard.evaluateCommit(frame(1, 'panel'), { nowMs: 0 });
  assert.equal(denied.decision.decision, 'denied');
  assert.equal(denied.decision.scope, 'ui.slots panel');
  assert.equal(denied.frame, null);
  assert.equal(denied.trace, null);
  assert.ok(denied.denial !== null);
  assert.equal(denied.denial.code, 'E_CAP_DENIED');

  const wire = captureThrow(() => uiGuard.assertCommit(frame(1, 'panel'), { nowMs: 0 }));
  assertWireErrorShape(wire, 'E_CAP_DENIED', 'policy');

  for (const slot of uiGuard.snapshot().slots) {
    assert.equal(slot.lastCommittedRevision, 0);
    assert.deepEqual(slot.acceptedCommitTimestamps, []);
  }

  // The observation watermark advances even for a denied slot evaluation.
  uiGuard.evaluateCommit(frame(1, 'panel'), { nowMs: 100 });
  assertPolicySchemaError(
    captureThrow(() => uiGuard.evaluateCommit(frame(1, 'statusline'), { nowMs: 99 })),
  );

  const allowed = uiGuard.evaluateCommit(frame(1, 'statusline'), { nowMs: 100 });
  assert.equal(allowed.decision.decision, 'committed');
});

test('host structural failures are stage-ui, retry-safe, and contain no raw frame text', () => {
  const uiGuard = guard();
  const secretLikeText = 'token\n\u001b[31mraw-sentinel';
  const forbidden = {
    slot: 'statusline',
    revision: 1,
    nodes: [{ kind: 'text', text: secretLikeText }],
  };

  const error = captureThrow(() => uiGuard.evaluateCommit(forbidden, { nowMs: 0 }));
  assertUiSchemaError(error);
  assert.ok(error instanceof SchemaError);
  const serializedError = JSON.stringify(error.toJSON());
  assert.equal(serializedError.includes('raw-sentinel'), false);
  assert.equal(serializedError.includes('token'), false);

  // Unknown node kinds and keys are also ui-stage validator failures.
  for (const badFrame of [
    { slot: 'statusline', revision: 1, nodes: [{ kind: 'unknown' }] },
    { slot: 'statusline', revision: 1, nodes: [{ kind: 'text', text: 'ok', extra: true }] },
    { slot: 'not-installed', revision: 1, nodes: [{ kind: 'text', text: 'ok' }] },
    { slot: 'statusline', revision: 0, nodes: [{ kind: 'text', text: 'ok' }] },
  ]) {
    assertUiSchemaError(captureThrow(() => uiGuard.evaluateCommit(badFrame, { nowMs: 0 })));
  }

  // Structural failures never become quota drops.
  assert.deepEqual(uiGuard.snapshot().slots[0].dropCounts, {
    maxFrameBytes: 0,
    revision: 0,
    maxHz: 0,
  });

  // The host SDK validator keeps its own stage and shape.
  const sdkError = captureThrow(() => validateUiFrame(forbidden));
  assert.ok(sdkError instanceof SchemaError);
  assert.equal(sdkError.stage, 'sdk');

  // The narrow ui stage additions are explicit, not silent widening.
  assert.equal(uiFail('field', 'is invalid', 'value').stage, 'ui');
  assert.equal(policyFail('field', 'is invalid', 'value').stage, 'policy');
  assertWireErrorShape(
    wireDenial('E_RATE_LIMITED', 'ui.maxHz', 'rate reached', '5', 'ui'),
    'E_RATE_LIMITED',
    'ui',
  );
  const badStage = captureThrow(() => wireDenial('E_RATE_LIMITED', 'ui', 'rate', 'x', 'rpc'));
  assert.ok(badStage instanceof TypeError);
});

test('guard configuration and observations fail closed at policy stage', () => {
  for (const options of [
    {
      pluginId: PLUGIN_ID,
      instanceEpoch: INSTANCE_EPOCH,
      slots: ['statusline'],
      maxFrameBytes: 0,
      maxHz: 1,
    },
    {
      pluginId: PLUGIN_ID,
      instanceEpoch: INSTANCE_EPOCH,
      slots: ['statusline'],
      maxFrameBytes: 1,
      maxHz: 11,
    },
    {
      pluginId: PLUGIN_ID,
      instanceEpoch: INSTANCE_EPOCH,
      slots: ['invented'],
      maxFrameBytes: 1,
      maxHz: 1,
    },
    {
      pluginId: PLUGIN_ID,
      instanceEpoch: INSTANCE_EPOCH,
      slots: ['statusline', 'statusline'],
      maxFrameBytes: 1,
      maxHz: 1,
    },
    {
      pluginId: PLUGIN_ID,
      instanceEpoch: INSTANCE_EPOCH,
      slots: ['statusline'],
      maxFrameBytes: 1,
      maxHz: 1,
      extra: true,
    },
  ]) {
    assertPolicySchemaError(captureThrow(() => createUiFrameGuard(options)));
  }

  const uiGuard = guard();
  const first = uiGuard.evaluateCommit(frame(1), { nowMs: 10 });
  assert.equal(first.decision.decision, 'committed');
  first.apply();
  for (const observation of [
    { nowMs: 9 },
    { nowMs: -1 },
    { nowMs: 1.5 },
    { nowMs: 0, extra: true },
  ]) {
    assertPolicySchemaError(captureThrow(() => uiGuard.evaluateCommit(frame(2), observation)));
  }
  assert.equal(uiGuard.snapshot().slots[0].lastCommittedRevision, 1);
});

test('text and recursive label values reject escapes, bidi, and invisible formatting', () => {
  const forbidden = [
    '\u001b',
    '\u0090',
    '\u009d',
    '\u2028',
    '\u202e',
    '\u2067',
    '\u200b',
    '\u00ad',
    // Unicode default-ignorable direction/format controls, including the
    // Arabic Letter Mark the review flagged and the invisible tag/musical/
    // filler controls used for text spoofing.
    '\u061c',
    '\u{e0001}',
    '\u{e0041}',
    '\u3164',
    '\u{1d173}',
    '\u2060',
  ];
  for (const character of forbidden) {
    const uiGuard = guard();
    const textError = captureThrow(() =>
      uiGuard.evaluateCommit(frame(1, 'statusline', `safe${character}hidden`), { nowMs: 0 }),
    );
    assertUiSchemaError(textError);
    assert.equal(JSON.stringify(textError).includes('hidden'), false);

    const label = {
      slot: 'statusline',
      revision: 1,
      nodes: [
        {
          kind: 'label',
          labelKey: 'build.status',
          values: { nested: [{ text: `safe${character}hidden` }] },
        },
      ],
    };
    const labelError = captureThrow(() => uiGuard.evaluateCommit(label, { nowMs: 0 }));
    assertUiSchemaError(labelError);
    assert.equal(JSON.stringify(labelError).includes('hidden'), false);

    const keyError = captureThrow(() =>
      uiGuard.evaluateCommit(
        {
          slot: 'statusline',
          revision: 1,
          nodes: [
            {
              kind: 'label',
              labelKey: 'build.status',
              values: { [`safe${character}hidden`]: 'value' },
            },
          ],
        },
        { nowMs: 0 },
      ),
    );
    assertUiSchemaError(keyError);
  }

  const accepted = guard().evaluateCommit(
    {
      slot: 'statusline',
      revision: 1,
      nodes: [
        {
          kind: 'label',
          labelKey: 'build.status',
          values: { plain: ['text', 2, true, null] },
        },
      ],
    },
    { nowMs: 0 },
  );
  assert.equal(accepted.decision.decision, 'committed');
});

test('raw UI input budgets fail before cloning or invoking nested accessors', () => {
  const uiGuard = guard();
  let accessorCalls = 0;
  const nodes = Array.from({ length: 257 }, () => ({ kind: 'text', text: 'x' }));
  Object.defineProperty(nodes[256], 'text', {
    enumerable: true,
    get() {
      accessorCalls += 1;
      throw new Error('accessor must not run');
    },
  });
  const oversized = captureThrow(() =>
    uiGuard.evaluateCommit({ slot: 'statusline', revision: 1, nodes }, { nowMs: 0 }),
  );
  assertUiSchemaError(oversized);
  assert.equal(accessorCalls, 0);

  /** @type {Record<string, number>} */
  const values = {};
  for (let index = 0; index < 2049; index += 1) {
    values[`k${index}`] = index;
  }
  const excessive = captureThrow(() =>
    uiGuard.evaluateCommit(
      {
        slot: 'statusline',
        revision: 1,
        nodes: [{ kind: 'label', labelKey: 'build.status', values }],
      },
      { nowMs: 0 },
    ),
  );
  assertUiSchemaError(excessive);
});

test('UI decision records have their own shape and share the journal decision-ID namespace', () => {
  const journal = createDecisionJournal();
  const policyDecision = createPolicyDecisionRecord('granted', 'net.egress api.example.com:443');
  journal.append(policyDecision);

  const uiGuard = guard();
  const committed = uiGuard.evaluateCommit(frame(1), { nowMs: 0 });
  assert.deepEqual(validateUiFrameDecision(committed.decision), committed.decision);
  journal.appendUi(committed.decision);
  committed.apply();

  const duplicate = captureThrow(() =>
    journal.appendUi({ decision: 'committed', decisionId: policyDecision.decisionId }),
  );
  assertPolicySchemaError(duplicate);

  for (const invalid of [
    { decision: 'granted', decisionId: committed.decision.decisionId },
    { decision: 'committed', decisionId: 'dec-xyz' },
    { decision: 'committed', decisionId: 'dec-0123456789abcdef', reason: 'line\nbreak' },
    { decision: 'committed', decisionId: 'dec-0123456789abcdef', extra: true },
  ]) {
    assertPolicySchemaError(captureThrow(() => journal.appendUi(invalid)));
  }

  const dropped = uiGuard.evaluateCommit(frame(1), { nowMs: 1 });
  journal.appendUi(dropped.decision);
  dropped.apply();
  assert.equal(journal.snapshot().length, 3);
  assert.equal(
    new Set(journal.snapshot().map((record) => record.decisionId)).size,
    journal.snapshot().length,
  );
});

test('evaluation defers quota state until apply, and apply is one-shot', () => {
  const uiGuard = guard(16384, 4);
  const payload = frame(1);

  // Evaluation alone computes the decision without mutating quota state, so a
  // journaling caller can append the decision before any effect.
  const committed = uiGuard.evaluateCommit(payload, { nowMs: 0 });
  assert.equal(committed.decision.decision, 'committed');
  assert.deepEqual(uiGuard.snapshot().slots[0].acceptedCommitTimestamps, []);
  assert.equal(uiGuard.snapshot().slots[0].lastCommittedRevision, 0);

  // The pending transition applies exactly once.
  committed.apply();
  assert.deepEqual(uiGuard.snapshot().slots[0].acceptedCommitTimestamps, [0]);
  assert.equal(uiGuard.snapshot().slots[0].lastCommittedRevision, 1);
  assert.throws(() => committed.apply(), /applied more than once/);

  // A drop's pending transition is also deferred and one-shot.
  const dropped = uiGuard.evaluateCommit(frame(1), { nowMs: 1 });
  assert.equal(dropped.decision.decision, 'dropped');
  assert.equal(uiGuard.snapshot().slots[0].dropCounts.revision, 0);
  dropped.apply();
  assert.equal(uiGuard.snapshot().slots[0].dropCounts.revision, 1);
  assert.throws(() => dropped.apply(), /applied more than once/);

  // A denial's transition is a no-op that still enforces the one-shot contract.
  const denialGuard = guard(16384, 4, ['statusline']);
  const denied = denialGuard.evaluateCommit(frame(1, 'widget'), { nowMs: 0 });
  assert.equal(denied.decision.decision, 'denied');
  denied.apply();
  assert.throws(() => denied.apply(), /applied more than once/);
});
