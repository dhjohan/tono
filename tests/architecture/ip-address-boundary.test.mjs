/**
 * Pure IP-classification boundary tests for the egress firewall.
 *
 * Every advertised deny-range boundary is executable evidence: first and last
 * addresses of each range are denied. Public addresses outside the table remain
 * admissible, while malformed, zone-bearing, and transitional forms fail closed.
 * No DNS, socket, or runtime egress evidence is claimed.
 */

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

import { classifyIpAddress, IP_ADDRESS_DENY_RANGES } from '../../src/membrane/ip-address.mjs';

/**
 * @param {string} relativePath
 * @returns {string}
 */
function read(relativePath) {
  return readFileSync(fileURLToPath(new URL(relativePath, import.meta.url)), 'utf8');
}

test('the IP classifier has no socket, DNS, process, timer, or network capability', () => {
  const source = read('../../src/membrane/ip-address.mjs');
  for (const forbidden of [
    'node:net',
    'node:dns',
    'node:http',
    'node:tls',
    'createConnection(',
    'createServer(',
    'fetch(',
    'process.',
    'Date.now',
    'setTimeout(',
  ]) {
    assert.equal(source.includes(forbidden), false, `must not contain ${forbidden}`);
  }
});

test('every first and last address in the reviewed deny table is rejected', () => {
  assert.equal(Object.isFrozen(IP_ADDRESS_DENY_RANGES), true);
  assert.ok(IP_ADDRESS_DENY_RANGES.length > 20);
  for (const range of IP_ADDRESS_DENY_RANGES) {
    for (const address of [range.first, range.last]) {
      const classification = classifyIpAddress(address);
      assert.equal(classification.isIp, true, `${address} must be a well-formed IP literal`);
      assert.equal(
        classification.safe,
        false,
        `${address} must be denied (${range.network}/${range.prefix})`,
      );
      assert.equal(classification.family, range.family);
      assert.equal(typeof classification.reason, 'string');
    }
  }
});

test('public addresses outside the deny table remain admissible', () => {
  for (const address of [
    '1.1.1.1',
    '8.8.8.8',
    '100.128.0.1',
    '172.32.0.1',
    '192.0.1.1',
    '198.20.0.1',
    '2001:200::1',
    '2001:4860:4860::8888',
    '2606:4700:4700::1111',
  ]) {
    const classification = classifyIpAddress(address);
    assert.equal(classification.isIp, true, address);
    assert.equal(classification.safe, true, address);
    assert.equal(classification.reason, null);
  }
});

test('private, loopback, link-local, reserved, and transitional forms are denied', () => {
  for (const address of [
    '0.0.0.0',
    '10.0.0.1',
    '100.64.0.1',
    '127.0.0.1',
    '169.254.169.254',
    '172.16.0.1',
    '192.168.1.1',
    '198.18.0.1',
    '192.0.0.9',
    '192.0.0.10',
    '198.51.100.1',
    '203.0.113.1',
    '224.0.0.1',
    '255.255.255.255',
    '::',
    '::1',
    '::ffff:127.0.0.1',
    '::ffff:8.8.8.8',
    '64:ff9b::808:808',
    '64:ff9b:1::1',
    '100::1',
    '2001::1',
    '2001:db8::1',
    '2001:db8::ffff:192.0.2.1',
    '2002::1',
    '3fff::1',
    'fc00::1',
    'fe80::1',
    'fec0::1',
    'ff02::1',
  ]) {
    const classification = classifyIpAddress(address);
    assert.equal(classification.isIp, true, address);
    assert.equal(classification.safe, false, address);
    assert.equal(typeof classification.reason, 'string');
  }
});

test('malformed, shorthand, zone-bearing, and noncanonical address inputs are not IP inputs', () => {
  for (const address of [
    '',
    'example.com',
    '127.1',
    '127.0.0.1.1',
    '0177.0.0.1',
    '0x7f.0.0.1',
    '::gg',
    'fe80::1%eth0',
    '[::1]',
    '1.2.3.4.5',
    ' 1.1.1.1',
    '1.1.1.1 ',
    null,
    42,
    {},
  ]) {
    const classification = classifyIpAddress(address);
    assert.equal(classification.isIp, false, String(address));
    assert.equal(classification.safe, false, String(address));
    assert.equal(classification.reason, 'malformed');
  }
});
