import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

import { validateManifest } from '../../src/membrane/manifest/manifest-schema.mjs';
import { SchemaError } from '../../src/membrane/schema-error.mjs';

const VALID_DIGEST = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';

/**
 * @returns {Record<string, unknown>}
 */
function fixture() {
  return {
    schema: 'membrane.v1',
    pluginId: 'egress-boundary',
    version: '0.1.0',
    tier: 0,
    entry: 'dist/bundle.mjs',
    entrySha256: VALID_DIGEST,
    hostContracts: { piExtensionApi: '^1.1.0' },
    capabilities: {
      net: { egress: ['api.example.com:443'], allowPrivateIps: false },
      secrets: {
        proxyHeaders: [
          { host: 'api.example.com', header: 'Authorization', secretRef: 'EXAMPLE_TOKEN' },
        ],
      },
    },
  };
}

/**
 * @param {string[]} egress
 * @returns {Record<string, unknown>}
 */
function withEgress(egress) {
  const manifest = fixture();
  const capabilities = /** @type {Record<string, unknown>} */ (manifest.capabilities);
  capabilities.net = { egress };
  return manifest;
}

/**
 * @param {string} host
 * @returns {Record<string, unknown>}
 */
function withProxyHeaderHost(host) {
  const manifest = fixture();
  const capabilities = /** @type {Record<string, unknown>} */ (manifest.capabilities);
  capabilities.secrets = {
    proxyHeaders: [{ host, header: 'Authorization', secretRef: 'EXAMPLE_TOKEN' }],
  };
  return manifest;
}

/**
 * @param {Record<string, unknown>} manifest
 * @param {string} group
 * @returns {Record<string, unknown>}
 */
function capabilityGroup(manifest, group) {
  const capabilities = /** @type {Record<string, unknown>} */ (manifest.capabilities);
  return /** @type {Record<string, unknown>} */ (capabilities[group]);
}

/**
 * Assert that `fn` fails closed with a structured `SchemaError` carrying the expected
 * code and stage. A bare "throws" assertion is not sufficient evidence (INV-TEST-001).
 *
 * @param {() => unknown} fn
 * @param {string} code
 * @param {string} stage
 */
function assertSchemaFail(fn, code, stage) {
  assert.throws(fn, (error) => {
    assert.ok(error instanceof SchemaError, `expected a SchemaError, got ${String(error)}`);
    assert.equal(error.code, code);
    assert.equal(error.stage, stage);
    assert.equal(typeof error.expected, 'string');
    assert.ok(error.expected.length > 0);
    assert.equal(typeof error.actual, 'string');
    assert.ok(error.actual.length > 0);
    return true;
  });
}

test('accepts a normal FQDN egress host and preserves the source text exactly', () => {
  const manifest = validateManifest(withEgress(['api.example.com:443']));
  const net = capabilityGroup(manifest, 'net');
  const egress = /** @type {string[]} */ (net.egress);

  assert.deepEqual(egress, ['api.example.com:443']);
  assert.equal(egress[0], 'api.example.com:443');
});

test('accepts a normal FQDN proxy header host and preserves it exactly', () => {
  const manifest = validateManifest(withProxyHeaderHost('api.example.com'));
  const secrets = capabilityGroup(manifest, 'secrets');
  const proxyHeaders = /** @type {{ host: string }[]} */ (secrets.proxyHeaders);

  assert.equal(proxyHeaders[0].host, 'api.example.com');
});

test('rejects IPv4 literals, private addresses, and malformed numeric egress hosts', () => {
  for (const entry of [
    '1.2.3.4:443',
    '10.0.0.1:443',
    '127.0.0.1:443',
    '169.254.169.254:443',
    '999.999.999.999:443',
    '1.2.3.4.5.6:443',
    '256.1.1.1:443',
  ]) {
    assertSchemaFail(() => validateManifest(withEgress([entry])), 'E_SCHEMA_INVALID', 'manifest');
  }
});

test('rejects IPv6 egress literals with and without brackets', () => {
  for (const entry of ['[::1]:443', '[2001:db8::1]:443', '2001:db8::1:443']) {
    assertSchemaFail(() => validateManifest(withEgress([entry])), 'E_SCHEMA_INVALID', 'manifest');
  }
});

test('rejects noncanonical and out-of-range egress ports', () => {
  for (const entry of [
    'api.example.com:0443',
    'api.example.com:00',
    'api.example.com:0',
    'api.example.com:65536',
  ]) {
    assertSchemaFail(() => validateManifest(withEgress([entry])), 'E_SCHEMA_INVALID', 'manifest');
  }
});

test('rejects duplicate egress entries', () => {
  assertSchemaFail(
    () => validateManifest(withEgress(['api.example.com:443', 'api.example.com:443'])),
    'E_SCHEMA_INVALID',
    'manifest',
  );
});

test('rejects IPv4 literals and malformed numeric hosts as proxy header hosts', () => {
  for (const host of [
    '1.2.3.4',
    '10.0.0.1',
    '127.0.0.1',
    '169.254.169.254',
    '999.999.999.999',
    '1.2.3.4.5.6',
    '256.1.1.1',
  ]) {
    assertSchemaFail(
      () => validateManifest(withProxyHeaderHost(host)),
      'E_SCHEMA_INVALID',
      'manifest',
    );
  }
});

test('rejects IPv6 literals as proxy header hosts', () => {
  for (const host of ['::1', '2001:db8::1', '[::1]', '[2001:db8::1]']) {
    assertSchemaFail(
      () => validateManifest(withProxyHeaderHost(host)),
      'E_SCHEMA_INVALID',
      'manifest',
    );
  }
});

test('the manifest reads the shared dns leaf instead of importing node:net', () => {
  // The manifest used to import `isIP` from `node:net` and redeclare the host grammar,
  // so the manifest and guest SDK egress rules were two copies that could drift. DNS
  // classification and the host pattern now live only in `src/membrane/dns-host.mjs`.
  const source = readFileSync(
    fileURLToPath(new URL('../../src/membrane/manifest/manifest-schema.mjs', import.meta.url)),
    'utf8',
  );

  assert.equal(source.includes('node:net'), false, 'manifest must not import node:net');
  assert.equal(
    /const DNS_HOST_PATTERN\s*=/.test(source),
    false,
    'manifest must not redeclare the DNS host pattern',
  );
  assert.match(source, /from '\.\.\/dns-host\.mjs'/);
});
