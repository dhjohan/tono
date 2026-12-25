/**
 * DNS and egress parity across the guest SDK surfaces.
 *
 * The same accepted/rejected host corpus must behave identically for
 * `capability.request` targets, fetch URLs, session-approved egress entries, and
 * the shared SDK DNS validators. A valid egress target is preserved byte for
 * byte: no host, port, or source string is rewritten.
 */

import assert from 'node:assert/strict';
import test from 'node:test';

import { validateDnsHost } from '../../src/membrane/manifest/manifest-schema.mjs';
import { validateCapabilityRequest } from '../../src/membrane/sdk/capability-request.mjs';
import {
  validateSdkDnsHost,
  validateSdkEgressTarget,
} from '../../src/membrane/sdk/sdk-dns-host.mjs';
import { validateFetchRequest } from '../../src/membrane/sdk/fetch-proxy.mjs';
import { createGuestSession } from '../../src/membrane/sdk/session.mjs';
import { SchemaError } from '../../src/membrane/schema-error.mjs';

/** @typedef {import('../../src/membrane/sdk/session.mjs').GuestSessionOptions} GuestSessionOptions */

const ACCEPTED_ENTRIES = Object.freeze(['api.example.com:443', 'a.b.example.com:80']);

const REJECTED_ENTRIES = Object.freeze([
  '1.2.3.4:443',
  '10.0.0.1:443',
  '127.0.0.1:443',
  '0x7f.0.0.1:443',
  '0177.0.0.1:443',
  '127.1:443',
  '2130706433:443',
  '169.254.169.254:443',
  '999.999.999.999:443',
  '256.1.1.1:443',
  '1.2.3.4.5.6:443',
  '[::1]:443',
  '2001:db8::1:443',
  'api.example.com:0443',
  'api.example.com:00',
  'api.example.com:0',
  'api.example.com:65536',
  'api.example.com',
  'api.example.com:',
]);

/**
 * @param {() => unknown} fn
 * @param {string} label
 */
function assertSdkSchemaError(fn, label) {
  /** @type {unknown} */
  let caught;
  try {
    fn();
  } catch (error) {
    caught = error;
  }

  assert.ok(
    caught instanceof SchemaError,
    `${label}: expected a SchemaError, got ${String(caught)}`,
  );
  assert.equal(caught.code, 'E_SCHEMA_INVALID');
  assert.equal(caught.stage, 'sdk');
  assert.equal(typeof caught.expected, 'string');
  assert.ok(caught.expected.length > 0);
  assert.equal(typeof caught.actual, 'string');
  assert.ok(caught.actual.length > 0);
}

/**
 * Build session options carrying the supplied approved egress entries.
 *
 * @param {unknown} entries
 * @returns {GuestSessionOptions}
 */
function sessionOptions(entries) {
  return /** @type {GuestSessionOptions} */ (
    /** @type {unknown} */ ({
      pluginId: 'demo',
      instanceEpoch: 1,
      transport: { send: () => Promise.resolve({}) },
      allowedTools: [],
      egressEntries: /** @type {string[]} */ (/** @type {unknown} */ (entries)),
      fsScopes: { read: [], write: [] },
    })
  );
}

test('the shared sdk dns and egress helpers preserve accepted source text', () => {
  for (const entry of ACCEPTED_ENTRIES) {
    const separator = entry.lastIndexOf(':');
    const host = entry.slice(0, separator);

    assert.equal(validateSdkDnsHost(host, 'host'), host);
    assert.equal(validateSdkEgressTarget(entry, 'entry'), entry);
  }
});

test('capability.request, fetch URLs, and sessions reject every IP-like egress entry', () => {
  for (const entry of REJECTED_ENTRIES) {
    const capability = {
      capability: 'net',
      target: entry,
      pluginId: 'demo',
      instanceEpoch: 1,
    };
    const fetchRequest = {
      url: `https://${entry}`,
      method: 'GET',
      timeoutMs: 1000,
    };

    assertSdkSchemaError(() => validateCapabilityRequest(capability), `capability ${entry}`);
    // A fetch URL may omit its port and default to 443; an approved egress entry may not.
    if (entry !== 'api.example.com') {
      assertSdkSchemaError(() => validateFetchRequest(fetchRequest), `fetch ${entry}`);
    }
    assertSdkSchemaError(() => createGuestSession(sessionOptions([entry])), `session ${entry}`);
    assertSdkSchemaError(() => validateSdkEgressTarget(entry, 'entry'), `direct ${entry}`);
  }
});

test('capability.request, fetch URLs, and sessions accept the approved dns corpus', () => {
  for (const entry of ACCEPTED_ENTRIES) {
    const capability = validateCapabilityRequest({
      capability: 'net',
      target: entry,
      pluginId: 'demo',
      instanceEpoch: 1,
    });
    assert.equal(capability.target, entry);

    const fetchRequest = validateFetchRequest({
      url: `https://${entry}`,
      method: 'GET',
      timeoutMs: 1000,
    });
    assert.equal(fetchRequest.url, `https://${entry}`);

    const session = createGuestSession(sessionOptions([entry]));
    assert.equal(Object.isFrozen(session), true);
    assert.equal(Object.prototype.hasOwnProperty.call(session, 'transport'), false);
  }
});

test('fetch URLs may omit a port but not spell one noncanonically', () => {
  const bareHost = validateFetchRequest({
    url: 'https://api.example.com/status',
    method: 'GET',
    timeoutMs: 1000,
  });
  assert.equal(bareHost.url, 'https://api.example.com/status');

  assertSdkSchemaError(
    () =>
      validateFetchRequest({
        url: 'https://api.example.com:043/status',
        method: 'GET',
        timeoutMs: 1000,
      }),
    'noncanonical fetch port',
  );
});

test('malformed session egress options do not become dns-valid targets', () => {
  for (const entries of [
    undefined,
    'api.example.com:443',
    [1.2, 'api.example.com:443'],
    ['api.example.com:443', 'api.example.com:443'],
    [{ host: 'api.example.com', port: 443 }],
  ]) {
    assertSdkSchemaError(
      () => createGuestSession(sessionOptions(entries)),
      'malformed session options',
    );
  }
});

test('sdk egress validation rejects a trailing dot and a bare host', () => {
  assertSdkSchemaError(() => validateSdkDnsHost('api.example.com.', 'host'), 'trailing dot');
  assertSdkSchemaError(() => validateSdkDnsHost('example', 'host'), 'bare host');
});

/**
 * One shared host corpus for the manifest and guest SDK DNS grammars. Both layers must
 * reach the same verdict on every entry: a manifest entry the SDK would accept (or the
 * reverse) is an egress grammar split between two rules.
 */
const DNS_HOST_CORPUS = Object.freeze([
  'api.example.com',
  'a.b.example.com',
  'a1-b2.example.com',
  '1.2.3.4',
  '0x7f.0.0.1',
  '0177.0.0.1',
  '127.1',
  '999.999.999.999',
  '256.1.1.1',
  '2001:db8::1',
  '[::1]',
  'example',
  'api.example.com.',
  'a..b.example.com',
  '-api.example.com',
  'api.-example.com',
  'API.example.com',
  'api.example.com ',
  'api_example.com',
]);

/**
 * @param {() => unknown} fn
 * @returns {unknown}
 */
function capture(fn) {
  try {
    fn();
    return undefined;
  } catch (error) {
    return error;
  }
}

test('the manifest and guest sdk dns grammars agree on the shared host corpus', () => {
  for (const host of DNS_HOST_CORPUS) {
    const manifestError = capture(() => validateDnsHost(host, 'net.egress host', true, 'manifest'));
    const sdkError = capture(() => validateSdkDnsHost(host, 'host'));

    assert.equal(
      manifestError === undefined,
      sdkError === undefined,
      `manifest and sdk disagree about '${host}': manifest=${String(manifestError)} sdk=${String(sdkError)}`,
    );
    if (manifestError === undefined) {
      continue;
    }
    assert.ok(manifestError instanceof SchemaError, `manifest error for '${host}'`);
    assert.equal(manifestError.stage, 'manifest');
    assert.equal(manifestError.code, 'E_SCHEMA_INVALID');
    assert.ok(sdkError instanceof SchemaError, `sdk error for '${host}'`);
    assert.equal(sdkError.stage, 'sdk');
    assert.equal(sdkError.code, 'E_SCHEMA_INVALID');
  }
});

test('a DNS host of exactly 253 characters is accepted; 254 is rejected', () => {
  /** @param {number} length */
  const label = (length) => 'a'.repeat(length);
  // 63 + 1 + 63 + 1 + 63 + 1 + 61 = 253 characters, all labels <= 63 and non-numeric.
  const atLimit = [label(63), label(63), label(63), label(61)].join('.');
  assert.equal(atLimit.length, 253);
  assert.equal(validateDnsHost(atLimit, 'host', true, 'manifest'), atLimit);
  assert.equal(validateSdkDnsHost(atLimit, 'host'), atLimit);

  const overLimit = [label(63), label(63), label(63), label(62)].join('.');
  assert.equal(overLimit.length, 254);
  assert.throws(() => validateDnsHost(overLimit, 'host', true, 'manifest'), SchemaError);
  assert.throws(() => validateSdkDnsHost(overLimit, 'host'), SchemaError);
});
