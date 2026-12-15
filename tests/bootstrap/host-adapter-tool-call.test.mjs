import assert from 'node:assert/strict';
import test from 'node:test';

import {
  evaluateToolCallEvidence,
  findToolResultText,
} from '../../scripts/bootstrap/host-adapter-tool-call-evidence.mjs';

test('tool-call evidence requires the guest result and the following assistant turn', () => {
  assert.deepEqual(
    evaluateToolCallEvidence({
      toolResultText: '{"name":"kernel_echo","value":"hello"}',
      assistantText: 'membrane tool completed',
      errorMessage: null,
    }),
    { status: 'pass', failures: [] },
  );

  for (const broken of [
    { toolResultText: null, assistantText: 'membrane tool completed', errorMessage: null },
    {
      toolResultText: 'Tool kernel_echo not found',
      assistantText: 'membrane tool completed',
      errorMessage: null,
    },
    {
      toolResultText: 'kernel_echo failed while processing hello',
      assistantText: 'membrane tool completed',
      errorMessage: null,
    },
    {
      toolResultText: '{"name":"kernel_echo","value":"hello"}',
      assistantText: 'membrane tool completed',
      errorMessage: null,
      toolResultIsError: true,
      toolName: 'kernel_echo',
    },
    {
      toolResultText: '{"name":"kernel_echo","value":"hello"}',
      assistantText: 'membrane tool completed',
      errorMessage: null,
      toolResultIsError: false,
      toolName: 'other_tool',
    },
    {
      toolResultText: '{"name":"kernel_echo","value":"hello"}',
      assistantText: '',
      errorMessage: null,
    },
    {
      toolResultText: '{"name":"kernel_echo","value":"hello"}',
      assistantText: 'membrane tool completed',
      errorMessage: 'boom',
    },
  ]) {
    assert.equal(evaluateToolCallEvidence(broken).status, 'fail');
  }
});

test('findToolResultText reads the public get_messages envelope only', () => {
  const envelope = {
    messages: [
      { role: 'user', content: [{ type: 'text', text: 'call' }] },
      { role: 'assistant', content: [{ type: 'text', text: 'calling' }] },
      {
        role: 'toolResult',
        content: [{ type: 'text', text: '{"name":"kernel_echo","value":"hello"}' }],
      },
    ],
  };
  assert.equal(findToolResultText(envelope), '{"name":"kernel_echo","value":"hello"}');
  assert.equal(findToolResultText({ messages: [] }), null);
  assert.equal(findToolResultText('not-a-transcript'), null);
});
