import assert from 'node:assert/strict';
import test from 'node:test';

test('the built-in Node test runner executes ECMAScript modules', () => {
  const currentFile = new URL(import.meta.url);

  assert.equal(currentFile.protocol, 'file:');
  assert.match(currentFile.pathname, /tests\/toolchain\.test\.mjs$/);
});
