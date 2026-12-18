/**
 * Shared reserved-HTTP-header leaf guard.
 *
 * The authority/framing/hop-by-hop header grammar is consumed by the host
 * egress mediator, its pinned transport, and the host policy Phantom Secret
 * Proxy. It must stay a dependency leaf with no IO and no stage knowledge, and
 * its membership must stay exactly the transport-owned request headers.
 */

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

import {
  findReservedRequestHeader,
  isReservedRequestHeader,
  RESERVED_REQUEST_HEADERS,
} from '../../src/membrane/reserved-http-headers.mjs';

/**
 * @param {string} relativePath
 * @returns {string}
 */
function read(relativePath) {
  return readFileSync(fileURLToPath(new URL(relativePath, import.meta.url)), 'utf8');
}

/**
 * @param {string} source
 * @returns {string}
 */
function stripComments(source) {
  return source.replace(/\/\*[\s\S]*?\*\//g, ' ').replace(/(^|[^:])\/\/[^\n]*/g, '$1');
}

test('the reserved-headers module is a dependency leaf with no IO or stage knowledge', () => {
  const source = stripComments(read('../../src/membrane/reserved-http-headers.mjs'));
  for (const forbidden of [
    'import ',
    'require(',
    'eval(',
    'new Function',
    'fetch(',
    'process.',
    'node:',
    'Date.now',
    'setTimeout(',
  ]) {
    assert.equal(source.includes(forbidden), false, `must not contain ${forbidden}`);
  }
});

test('the reserved request-header set is closed, lower case, and case-insensitive', () => {
  assert.deepEqual([...RESERVED_REQUEST_HEADERS].sort(), [
    'connection',
    'content-length',
    'expect',
    'host',
    'keep-alive',
    'proxy-connection',
    'te',
    'trailer',
    'transfer-encoding',
    'upgrade',
  ]);
  for (const name of RESERVED_REQUEST_HEADERS) {
    assert.equal(name, name.toLowerCase());
    assert.equal(isReservedRequestHeader(name), true);
    assert.equal(isReservedRequestHeader(name.toUpperCase()), true);
    assert.equal(isReservedRequestHeader(` x-${name} `), false);
  }
  assert.equal(isReservedRequestHeader('authorization'), false);
  assert.equal(isReservedRequestHeader('accept'), false);
  assert.equal(isReservedRequestHeader('x-api-key'), false);
});

test('findReservedRequestHeader reports the original guest-supplied name', () => {
  assert.equal(findReservedRequestHeader({ Host: 'example.com' }), 'Host');
  assert.equal(findReservedRequestHeader({ 'content-length': '5' }), 'content-length');
  assert.equal(findReservedRequestHeader({ ACCEPT: 'application/json' }), null);
  assert.equal(findReservedRequestHeader({}), null);
});
