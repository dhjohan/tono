import assert from 'node:assert/strict';
import { Buffer } from 'node:buffer';
import { createHash, createPrivateKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer as createHttpsServer } from 'node:https';
import { TextDecoder } from 'node:util';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

import { approveTier2 } from '../../src/membrane/cli/approval.mjs';
import { createDecisionJournal } from '../../src/membrane/policy/decision-journal.mjs';
import {
  createTier2EgressMediator,
  sendPinnedHttpRequest,
} from '../../src/membrane/host/tier2-mediation.mjs';
import {
  WINDOWS_APPCONTAINER_PROFILE,
  createTier2PolicyPack,
} from '../../src/membrane/host/tier2-policy-pack.mjs';
import { SchemaError } from '../../src/membrane/schema-error.mjs';
import { SdkWireError } from '../../src/membrane/sdk/errors.mjs';

const NATIVE_ENTRY = readFileSync(
  fileURLToPath(new URL('../../fixtures/membrane/audit/native-addon.mjs', import.meta.url)),
);
const PUBLIC_IP = '93.184.215.14'; // example.com's public address (fixture value only)

// Publicly committed, local-only test TLS material for api.example.com. The
// private key is PKCS#8 DER in base64 solely to make its dummy nature explicit;
// it is not a credential for any real host or public service.
const LOCAL_TLS_DER = [
  'MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgN5ZWRzgu4bW/',
  'cJ3gGgmKq9hyR4LsVYbpeVF/pnf4uhGhRANCAART74Ytw0W2FqovLMAOqsze',
  'AJ8eq4Jq321yBnxH5P0ebdEJjBnlqbCiunSzHVNw82kCAD/LIvHU6wEwZK1g',
  'mckt',
].join('');
const LOCAL_TLS_KEY = createPrivateKey({
  key: Buffer.from(LOCAL_TLS_DER, 'base64'),
  format: 'der',
  type: 'pkcs8',
}).export({ format: 'pem', type: 'pkcs8' });
const LOCAL_TLS_CERTIFICATE = `-----BEGIN CERTIFICATE-----
MIIBvjCCAWSgAwIBAgIUK7wBqKq4vKElFqQmbgeyDLS+gQwwCgYIKoZIzj0EAwIw
GjEYMBYGA1UEAwwPYXBpLmV4YW1wbGUuY29tMCAXDTI2MTIxNjA3Mjk0NloYDzIx
MjYxMTIyMDcyOTQ2WjAaMRgwFgYDVQQDDA9hcGkuZXhhbXBsZS5jb20wWTATBgcq
hkjOPQIBBggqhkjOPQMBBwNCAART74Ytw0W2FqovLMAOqszeAJ8eq4Jq321yBnxH
5P0ebdEJjBnlqbCiunSzHVNw82kCAD/LIvHU6wEwZK1gmckto4GFMIGCMB0GA1Ud
DgQWBBSVnWdYxasJ5P28Cl2RN1b55m8z4jAfBgNVHSMEGDAWgBSVnWdYxasJ5P28
Cl2RN1b55m8z4jAPBgNVHRMBAf8EBTADAQH/MBoGA1UdEQQTMBGCD2FwaS5leGFt
cGxlLmNvbTATBgNVHSUEDDAKBggrBgEFBQcDATAKBggqhkjOPQQDAgNIADBFAiEA
+Teh/u4mumzzN2EqxB3sJskDavD+JumsB6ZiCXCvAK4CIFBZxBXFmvJGDQQ8uBxe
6rrvh2s+izF8jBEqk1mJ9Zbz
-----END CERTIFICATE-----`;

/**
 * Build an admitted Tier 2 pack whose manifest approves one egress target and
 * one phantom secret header.
 *
 * @param {{ egress?: string[], proxyHeaders?: Array<{host: string, header: string, secretRef: string}> }} [caps]
 */
function admittedPack(caps = {}) {
  const entryBytes = new Uint8Array(NATIVE_ENTRY);
  const manifestText = JSON.stringify({
    schema: 'membrane.v1',
    pluginId: 'tier2-mediation-fixture',
    version: '0.1.0',
    tier: 2,
    entry: 'native-addon.mjs',
    entrySha256: createHash('sha256').update(entryBytes).digest('hex'),
    hostContracts: { piExtensionApi: '^1.1.0' },
    capabilities: {
      tools: { register: ['native_echo'], allowOverrideBuiltins: false },
      net: { egress: caps.egress ?? ['api.example.com:443'], allowPrivateIps: false },
      secrets: {
        proxyHeaders: caps.proxyHeaders ?? [
          { host: 'api.example.com', header: 'Authorization', secretRef: 'EXAMPLE_TOKEN' },
        ],
      },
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
    approvalId: 'mediation-approval-1',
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
 * @param {(request: import('node:http').IncomingMessage, response: import('node:http').ServerResponse) => void} handler
 */
async function startLocalTlsServer(handler) {
  /** @type {Set<import('node:net').Socket>} */
  const sockets = new Set();
  const server = createHttpsServer({ key: LOCAL_TLS_KEY, cert: LOCAL_TLS_CERTIFICATE }, handler);
  server.on('connection', (socket) => {
    sockets.add(socket);
    socket.once('close', () => sockets.delete(socket));
  });
  await /** @type {Promise<void>} */ (
    new Promise((resolve, reject) => {
      const onError = (/** @type {Error} */ error) => reject(error);
      server.once('error', onError);
      server.listen(0, '127.0.0.1', () => {
        server.off('error', onError);
        resolve();
      });
    })
  );
  const address = server.address();
  assert.ok(typeof address === 'object' && address !== null);
  return { server, sockets, port: address.port };
}

/**
 * @param {{ server: import('node:https').Server, sockets: Set<import('node:net').Socket> }} fixture
 */
async function stopLocalTlsServer(fixture) {
  for (const socket of fixture.sockets) {
    socket.destroy();
  }
  await /** @type {Promise<void>} */ (
    new Promise((resolve, reject) => {
      fixture.server.close((error) => {
        if (error) {
          reject(error);
        } else {
          resolve();
        }
      });
    })
  );
}

/**
 * @param {unknown} error
 * @param {string[]} sentinels
 */
function assertErrorOmits(error, sentinels) {
  const errorText = `${String(error)}\n${
    error instanceof Error ? (error.stack ?? '') : ''
  }\n${JSON.stringify(error)}`;
  for (const sentinel of sentinels) {
    assert.equal(errorText.includes(sentinel), false, `error leaked ${sentinel}`);
  }
}

test('mediation authorizes, pins, substitutes the secret once, and returns no secret material', async () => {
  const pack = admittedPack();
  /** @type {Array<{ pinnedAddress: string, port: number, host: string, headers: Record<string, string> }>} */
  const transportCalls = [];
  /** @type {string[]} */
  const operations = [];
  let resolvedHosts = 0;
  const mediator = createTier2EgressMediator({
    pack,
    instanceEpoch: 3,
    journal: {
      append: (record) => {
        operations.push(`journal:${/** @type {{ decisionId: string }} */ (record).decisionId}`);
      },
    },
    resolveSecret: (ref) => {
      operations.push('resolve-secret');
      assert.equal(ref, 'EXAMPLE_TOKEN');
      return 'Bearer test-secret-value';
    },
    resolveHost: async (host) => {
      operations.push('resolve-host');
      resolvedHosts += 1;
      assert.equal(host, 'api.example.com');
      return [PUBLIC_IP];
    },
    transport: async (request) => {
      operations.push('transport');
      transportCalls.push(request);
      return {
        statusCode: 200,
        headers: { 'content-type': 'text/plain' },
        body: new Uint8Array(Buffer.from('hello')),
      };
    },
  });

  const result = await mediator.mediateEgress({
    target: 'api.example.com:443',
    path: '/v1/ping',
    headers: { 'x-trace': 'abc' },
  });

  assert.equal(transportCalls.length, 1);
  assert.equal(resolvedHosts, 1);
  const sent = transportCalls[0];
  assert.equal(sent.pinnedAddress, PUBLIC_IP);
  assert.equal(sent.port, 443);
  assert.equal(sent.host, 'api.example.com');
  assert.equal(sent.headers.Authorization, 'Bearer test-secret-value');
  assert.equal(sent.headers['x-trace'], 'abc');

  assert.equal(result.statusCode, 200);
  assert.equal(new TextDecoder().decode(result.body), 'hello');
  assert.equal(result.pinnedAddress, PUBLIC_IP);
  assert.equal(result.decisionIds.length, 3);
  assert.equal(result.guestVisibleHeaders.Authorization, '$SECRET:EXAMPLE_TOKEN');
  assert.equal(result.guestVisibleHeaders['x-trace'], 'abc');
  assert.deepEqual(operations, [
    `journal:${result.decisionIds[0]}`,
    'resolve-host',
    `journal:${result.decisionIds[1]}`,
    `journal:${result.decisionIds[2]}`,
    'resolve-secret',
    'transport',
  ]);
  // No secret material anywhere in the host-visible result.
  assert.equal(JSON.stringify(result).includes('test-secret-value'), false);
});

test('unapproved targets and IP literals deny before resolution or transport', async () => {
  const pack = admittedPack();
  let resolverCalls = 0;
  let transportCalls = 0;
  let secretCalls = 0;
  const mediator = createTier2EgressMediator({
    pack,
    instanceEpoch: 1,
    resolveSecret: () => {
      secretCalls += 1;
      return 'Bearer x';
    },
    resolveHost: async () => {
      resolverCalls += 1;
      return [PUBLIC_IP];
    },
    transport: async () => {
      transportCalls += 1;
      return { statusCode: 200, headers: {}, body: new Uint8Array(0) };
    },
  });

  for (const target of ['other.example.com:443', 'api.example.com:80', '93.184.215.14:443']) {
    await assert.rejects(
      () => mediator.mediateEgress({ target }),
      (error) => {
        assert.ok(error instanceof SdkWireError);
        assert.equal(error.code, 'E_CAP_DENIED');
        assert.equal(error.stage, 'policy');
        return true;
      },
    );
  }
  assert.equal(resolverCalls, 0);
  assert.equal(transportCalls, 0);
  assert.equal(secretCalls, 0);
});

test('DNS rebinding answers deny the whole connection before transport', async () => {
  const pack = admittedPack();
  let transportCalls = 0;
  const rebinding = createTier2EgressMediator({
    pack,
    instanceEpoch: 1,
    resolveSecret: () => 'Bearer x',
    resolveHost: async () => ['10.0.0.1'],
    transport: async () => {
      transportCalls += 1;
      return { statusCode: 200, headers: {}, body: new Uint8Array(0) };
    },
  });
  await assert.rejects(
    () => rebinding.mediateEgress({ target: 'api.example.com:443' }),
    (error) => error instanceof SdkWireError && error.code === 'E_CAP_DENIED',
  );

  // One unsafe candidate among safe ones still denies everything.
  const mixed = createTier2EgressMediator({
    pack,
    instanceEpoch: 1,
    resolveSecret: () => 'Bearer x',
    resolveHost: async () => [PUBLIC_IP, '169.254.169.254'],
    transport: async () => {
      transportCalls += 1;
      return { statusCode: 200, headers: {}, body: new Uint8Array(0) };
    },
  });
  await assert.rejects(
    () => mixed.mediateEgress({ target: 'api.example.com:443' }),
    (error) => error instanceof SdkWireError && error.code === 'E_CAP_DENIED',
  );
  assert.equal(transportCalls, 0);
});

test('guest-supplied protected headers and placeholders deny before transport', async () => {
  const pack = admittedPack();
  /** @type {string[]} */
  const secretRefs = [];
  let transportCalls = 0;
  const mediator = createTier2EgressMediator({
    pack,
    instanceEpoch: 1,
    resolveSecret: (ref) => {
      secretRefs.push(ref);
      return 'Bearer x';
    },
    resolveHost: async () => [PUBLIC_IP],
    transport: async () => {
      transportCalls += 1;
      return { statusCode: 200, headers: {}, body: new Uint8Array(0) };
    },
  });

  await assert.rejects(
    () =>
      mediator.mediateEgress({
        target: 'api.example.com:443',
        headers: { Authorization: 'Bearer guest-forged' },
      }),
    (error) => error instanceof SdkWireError && error.code === 'E_CAP_DENIED',
  );
  await assert.rejects(
    () =>
      mediator.mediateEgress({
        target: 'api.example.com:443',
        headers: { 'x-custom': '$SECRET:EXAMPLE_TOKEN' },
      }),
    (error) => error instanceof SdkWireError && error.code === 'E_CAP_DENIED',
  );
  assert.equal(transportCalls, 0);
  assert.deepEqual(secretRefs, []);
});

test('guest authority, framing, and hop-by-hop headers deny case-insensitively', async () => {
  const mediator = createTier2EgressMediator({
    pack: admittedPack(),
    instanceEpoch: 1,
    resolveSecret: () => {
      assert.fail('a reserved guest header must deny before secret resolution');
    },
    resolveHost: async () => [PUBLIC_IP],
    transport: async () => {
      assert.fail('a reserved guest header must deny before transport');
    },
  });
  const names = [
    'Host',
    'HOST',
    'Content-Length',
    'content-length',
    'Transfer-Encoding',
    'Connection',
    'Upgrade',
    'Keep-Alive',
    'Proxy-Connection',
    'TE',
    'Trailer',
    'Expect',
  ];
  for (const name of names) {
    await assert.rejects(
      () =>
        mediator.mediateEgress({
          target: 'api.example.com:443',
          headers: { [name]: 'guest-controlled' },
        }),
      (error) => {
        assert.ok(error instanceof SdkWireError);
        assert.equal(error.code, 'E_CAP_DENIED');
        assert.equal(error.actual, JSON.stringify(name));
        return true;
      },
    );
  }
});

test('a manifest cannot inject a wrapper-owned authority or framing header', async () => {
  const mediator = createTier2EgressMediator({
    pack: admittedPack({
      proxyHeaders: [{ host: 'api.example.com', header: 'Host', secretRef: 'EXAMPLE_TOKEN' }],
    }),
    instanceEpoch: 1,
    resolveSecret: () => {
      assert.fail('a reserved injected header must deny before secret resolution');
    },
    resolveHost: async () => [PUBLIC_IP],
    transport: async () => {
      assert.fail('a reserved injected header must deny before transport');
    },
  });
  await assert.rejects(
    () => mediator.mediateEgress({ target: 'api.example.com:443' }),
    (error) => error instanceof SdkWireError && error.code === 'E_CAP_DENIED',
  );
});

test('the granted egress path journals target, resolution, and secret decisions in order', async () => {
  const journal = createDecisionJournal();
  const mediator = createTier2EgressMediator({
    pack: admittedPack(),
    instanceEpoch: 1,
    resolveSecret: () => 'Bearer x',
    resolveHost: async () => [PUBLIC_IP],
    transport: async () => ({ statusCode: 200, headers: {}, body: new Uint8Array(0) }),
    journal,
  });
  const result = await mediator.mediateEgress({ target: 'api.example.com:443' });
  assert.deepEqual(
    journal.snapshot().map((record) => [record.decision, 'scope' in record ? record.scope : null]),
    [
      ['granted', 'net.egress api.example.com:443'],
      ['granted', 'net.egress api.example.com:443'],
      ['granted', 'secrets.proxyHeaders api.example.com'],
    ],
  );
  assert.deepEqual(
    result.decisionIds,
    journal.snapshot().map((record) => record.decisionId),
  );
});

test('an unapproved target denial is journaled before any DNS or transport effect', async () => {
  const journal = createDecisionJournal();
  let dnsCalls = 0;
  let transportCalls = 0;
  const mediator = createTier2EgressMediator({
    pack: admittedPack(),
    instanceEpoch: 1,
    resolveSecret: () => 'Bearer x',
    resolveHost: async () => {
      dnsCalls += 1;
      return [PUBLIC_IP];
    },
    transport: async () => {
      transportCalls += 1;
      return { statusCode: 200, headers: {}, body: new Uint8Array(0) };
    },
    journal,
  });
  await assert.rejects(
    () => mediator.mediateEgress({ target: 'evil.example.com:443' }),
    (error) => error instanceof SdkWireError && error.code === 'E_CAP_DENIED',
  );
  const records = journal.snapshot();
  assert.equal(records.length, 1);
  assert.equal(records[0].decision, 'denied');
  assert.equal('scope' in records[0] ? records[0].scope : null, 'net.egress evil.example.com:443');
  assert.equal(dnsCalls, 0);
  assert.equal(transportCalls, 0);
});

test('a rebinding resolution denial is journaled before the connection effect', async () => {
  const journal = createDecisionJournal();
  let transportCalls = 0;
  const mediator = createTier2EgressMediator({
    pack: admittedPack(),
    instanceEpoch: 1,
    resolveSecret: () => 'Bearer x',
    resolveHost: async () => [PUBLIC_IP, '127.0.0.1'],
    transport: async () => {
      transportCalls += 1;
      return { statusCode: 200, headers: {}, body: new Uint8Array(0) };
    },
    journal,
  });
  await assert.rejects(
    () => mediator.mediateEgress({ target: 'api.example.com:443' }),
    (error) => error instanceof SdkWireError && error.code === 'E_CAP_DENIED',
  );
  const records = journal.snapshot();
  assert.deepEqual(
    records.map((record) => record.decision),
    ['granted', 'denied'],
  );
  assert.equal('scope' in records[1] ? records[1].scope : null, 'net.egress api.example.com:443');
  assert.equal(transportCalls, 0);
});

test('a reserved guest header denial is journaled before secret resolution or transport', async () => {
  const journal = createDecisionJournal();
  let secretCalls = 0;
  let transportCalls = 0;
  const mediator = createTier2EgressMediator({
    pack: admittedPack(),
    instanceEpoch: 1,
    resolveSecret: () => {
      secretCalls += 1;
      return 'Bearer x';
    },
    resolveHost: async () => [PUBLIC_IP],
    transport: async () => {
      transportCalls += 1;
      return { statusCode: 200, headers: {}, body: new Uint8Array(0) };
    },
    journal,
  });
  await assert.rejects(
    () =>
      mediator.mediateEgress({
        target: 'api.example.com:443',
        headers: { Connection: 'keep-alive' },
      }),
    (error) => error instanceof SdkWireError && error.code === 'E_CAP_DENIED',
  );
  const records = journal.snapshot();
  assert.deepEqual(
    records.map((record) => record.decision),
    ['granted', 'granted', 'denied'],
  );
  assert.equal(
    'scope' in records[2] ? records[2].scope : null,
    'secrets.proxyHeaders api.example.com',
  );
  assert.equal(secretCalls, 0);
  assert.equal(transportCalls, 0);
});

test('a protected guest header denial is journaled before secret resolution or transport', async () => {
  const journal = createDecisionJournal();
  let secretCalls = 0;
  let transportCalls = 0;
  const mediator = createTier2EgressMediator({
    pack: admittedPack(),
    instanceEpoch: 1,
    resolveSecret: () => {
      secretCalls += 1;
      return 'Bearer x';
    },
    resolveHost: async () => [PUBLIC_IP],
    transport: async () => {
      transportCalls += 1;
      return { statusCode: 200, headers: {}, body: new Uint8Array(0) };
    },
    journal,
  });
  await assert.rejects(
    () =>
      mediator.mediateEgress({
        target: 'api.example.com:443',
        headers: { Authorization: 'guest-forged' },
      }),
    (error) => error instanceof SdkWireError && error.code === 'E_CAP_DENIED',
  );
  assert.deepEqual(
    journal.snapshot().map((record) => record.decision),
    ['granted', 'granted', 'denied'],
  );
  assert.equal(secretCalls, 0);
  assert.equal(transportCalls, 0);
});

test('a malformed resolved secret refuses without leaking the value', async () => {
  const pack = admittedPack();
  let transportCalls = 0;
  const mediator = createTier2EgressMediator({
    pack,
    instanceEpoch: 1,
    resolveSecret: () => 'bad\r\ninjected-secret',
    resolveHost: async () => [PUBLIC_IP],
    transport: async () => {
      transportCalls += 1;
      return { statusCode: 200, headers: {}, body: new Uint8Array(0) };
    },
  });
  await assert.rejects(
    () => mediator.mediateEgress({ target: 'api.example.com:443' }),
    (error) => {
      assert.ok(error instanceof SchemaError);
      assert.equal(error.actual, '"EXAMPLE_TOKEN"');
      assert.equal(JSON.stringify(error.toJSON()).includes('injected-secret'), false);
      return true;
    },
  );
  assert.equal(transportCalls, 0);
});

test('secret resolver exceptions are sanitized without a cause or backend details', async () => {
  const backendSentinel = 'private-backend-host.invalid:9173';
  const secretSentinel = 'resolver-threw-super-secret-value';
  let transportCalls = 0;
  const mediator = createTier2EgressMediator({
    pack: admittedPack(),
    instanceEpoch: 1,
    resolveSecret: () => {
      throw new Error(`backend=${backendSentinel} resolved=${secretSentinel}`);
    },
    resolveHost: async () => [PUBLIC_IP],
    transport: async () => {
      transportCalls += 1;
      return { statusCode: 200, headers: {}, body: new Uint8Array(0) };
    },
  });
  await assert.rejects(
    () => mediator.mediateEgress({ target: 'api.example.com:443' }),
    (error) => {
      assert.ok(error instanceof SchemaError);
      assert.equal(error.actual, '"EXAMPLE_TOKEN"');
      assert.equal(error.cause, undefined);
      assertErrorOmits(error, [backendSentinel, secretSentinel]);
      return true;
    },
  );
  assert.equal(transportCalls, 0);
});

test('request bodies are capped at the SDK-compatible UTF-8 byte limit before any IO', async () => {
  let ioCalls = 0;
  const mediator = createTier2EgressMediator({
    pack: admittedPack(),
    instanceEpoch: 1,
    resolveSecret: () => {
      ioCalls += 1;
      return 'Bearer x';
    },
    resolveHost: async () => {
      ioCalls += 1;
      return [PUBLIC_IP];
    },
    transport: async () => {
      ioCalls += 1;
      return { statusCode: 200, headers: {}, body: new Uint8Array(0) };
    },
  });
  for (const body of ['x'.repeat(65537), 'é'.repeat(32769)]) {
    await assert.rejects(
      () => mediator.mediateEgress({ target: 'api.example.com:443', method: 'POST', body }),
      (error) => {
        assert.ok(error instanceof SchemaError);
        assert.match(error.expected, /65536 UTF-8 bytes/);
        return true;
      },
    );
  }
  assert.equal(ioCalls, 0);
});

test('the total deadline covers a DNS resolution that never completes', async () => {
  let transportCalls = 0;
  const mediator = createTier2EgressMediator({
    pack: admittedPack(),
    instanceEpoch: 1,
    timeoutMs: 25,
    resolveSecret: () => 'Bearer x',
    resolveHost: () => new Promise(() => {}),
    transport: async () => {
      transportCalls += 1;
      return { statusCode: 200, headers: {}, body: new Uint8Array(0) };
    },
  });
  await assert.rejects(
    () => mediator.mediateEgress({ target: 'api.example.com:443' }),
    (error) => {
      assert.ok(error instanceof SchemaError);
      assert.match(error.expected, /total deadline/);
      assert.equal(error.actual, '"deadline exceeded"');
      return true;
    },
  );
  assert.equal(transportCalls, 0);
});

test('a pack without net approval denies every target', async () => {
  const pack = admittedPack({ egress: [], proxyHeaders: [] });
  let transportCalls = 0;
  const mediator = createTier2EgressMediator({
    pack,
    instanceEpoch: 1,
    resolveSecret: () => 'Bearer x',
    resolveHost: async () => [PUBLIC_IP],
    transport: async () => {
      transportCalls += 1;
      return { statusCode: 200, headers: {}, body: new Uint8Array(0) };
    },
  });
  await assert.rejects(
    () => mediator.mediateEgress({ target: 'api.example.com:443' }),
    (error) => error instanceof SdkWireError && error.code === 'E_CAP_DENIED',
  );
  assert.equal(transportCalls, 0);
});

test('pinned HTTPS verifies the approved hostname, preserves SNI, and owns framing', async () => {
  /** @type {string[]} */
  const serverNames = [];
  const fixture = await startLocalTlsServer((req, res) => {
    const auth = req.headers.authorization;
    res.writeHead(200, { 'content-type': 'text/plain' });
    res.end(
      `auth=${auth ?? 'none'} host=${req.headers.host} length=${req.headers['content-length']}`,
    );
  });
  fixture.server.on('secureConnection', (socket) => {
    assert.ok(typeof socket.servername === 'string');
    serverNames.push(socket.servername);
  });
  try {
    const response = await sendPinnedHttpRequest(
      {
        pinnedAddress: '127.0.0.1',
        port: fixture.port,
        host: 'api.example.com',
        method: 'POST',
        path: '/ping',
        headers: { Authorization: 'Bearer pinned-test' },
        body: 'π',
      },
      { ca: LOCAL_TLS_CERTIFICATE },
    );
    assert.equal(response.statusCode, 200);
    const text = new TextDecoder().decode(response.body);
    assert.ok(text.includes('auth=Bearer pinned-test'), text);
    assert.ok(text.includes(`host=api.example.com:${fixture.port}`), text);
    assert.ok(text.includes('length=2'), text);
    assert.deepEqual(serverNames, ['api.example.com']);

    await assert.rejects(
      () =>
        sendPinnedHttpRequest(
          {
            pinnedAddress: '127.0.0.1',
            port: fixture.port,
            host: 'other.example.com',
            method: 'GET',
            path: '/wrong-host',
            headers: {},
            body: null,
          },
          { ca: LOCAL_TLS_CERTIFICATE },
        ),
      (error) => {
        assert.ok(error instanceof Error);
        assert.equal(
          /** @type {NodeJS.ErrnoException} */ (error).code,
          'ERR_TLS_CERT_ALTNAME_INVALID',
        );
        return true;
      },
    );

    await assert.rejects(
      () =>
        sendPinnedHttpRequest({
          pinnedAddress: '127.0.0.1',
          port: fixture.port,
          host: 'api.example.com',
          method: 'GET',
          path: '/untrusted',
          headers: {},
          body: null,
        }),
      (error) => {
        assert.ok(error instanceof Error);
        const code = /** @type {NodeJS.ErrnoException} */ (error).code;
        assert.ok(code === 'DEPTH_ZERO_SELF_SIGNED_CERT' || code === 'SELF_SIGNED_CERT_IN_CHAIN');
        return true;
      },
    );
  } finally {
    await stopLocalTlsServer(fixture);
  }
});

test('a real reflecting local TLS origin cannot return injected secrets in headers or binary bodies', async () => {
  const secret = 'Bearer reflected-local-secret-7f42';
  const fixture = await startLocalTlsServer((req, res) => {
    const authorization = String(req.headers.authorization ?? '');
    if (req.url === '/reflect-header') {
      res.writeHead(200, { 'x-reflected-authorization': authorization });
      res.end('header response');
      return;
    }
    if (req.url === '/reflect-body') {
      const reflected = Buffer.from(authorization, 'latin1');
      res.writeHead(200, { 'content-type': 'application/octet-stream' });
      res.write(Buffer.from([0xff, 0x00, 0xfe]));
      res.write(reflected.subarray(0, 7));
      res.end(reflected.subarray(7));
      return;
    }
    res.writeHead(200, { 'content-type': 'text/plain' });
    res.end('clean local response');
  });
  const mediator = createTier2EgressMediator({
    pack: admittedPack(),
    instanceEpoch: 1,
    timeoutMs: 1000,
    resolveSecret: () => secret,
    resolveHost: async () => [PUBLIC_IP],
    transport: (request) =>
      sendPinnedHttpRequest(
        { ...request, pinnedAddress: '127.0.0.1', port: fixture.port },
        { ca: LOCAL_TLS_CERTIFICATE },
      ),
  });
  try {
    const clean = await mediator.mediateEgress({
      target: 'api.example.com:443',
      path: '/clean',
    });
    assert.equal(new TextDecoder().decode(clean.body), 'clean local response');

    for (const path of ['/reflect-header', '/reflect-body']) {
      await assert.rejects(
        () => mediator.mediateEgress({ target: 'api.example.com:443', path }),
        (error) => {
          assert.ok(error instanceof SchemaError);
          assert.equal(error.actual, '"protected response"');
          assertErrorOmits(error, [secret, 'reflected-local-secret-7f42']);
          return true;
        },
      );
    }
  } finally {
    await stopLocalTlsServer(fixture);
  }
});

test(
  'the total response deadline destroys a stalled TLS socket and fails closed',
  { timeout: 3000 },
  async () => {
    const fixture = await startLocalTlsServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'text/plain' });
      res.write('partial response that never completes');
    });
    const socketClosed = new Promise((resolve) => {
      fixture.server.once('connection', (socket) => socket.once('close', resolve));
    });
    const mediator = createTier2EgressMediator({
      pack: admittedPack(),
      instanceEpoch: 1,
      timeoutMs: 200,
      resolveSecret: () => 'Bearer timeout-test',
      resolveHost: async () => [PUBLIC_IP],
      transport: (request) =>
        sendPinnedHttpRequest(
          { ...request, pinnedAddress: '127.0.0.1', port: fixture.port },
          { ca: LOCAL_TLS_CERTIFICATE, timeoutMs: 1000 },
        ),
    });
    try {
      await assert.rejects(
        () => mediator.mediateEgress({ target: 'api.example.com:443', path: '/stalled' }),
        (error) => {
          assert.ok(error instanceof SchemaError);
          assert.equal(error.actual, '"deadline exceeded"');
          return true;
        },
      );
      await socketClosed;
      assert.equal(fixture.sockets.size, 0);
    } finally {
      await stopLocalTlsServer(fixture);
    }
  },
);

test('a body on HEAD is rejected before any transport effect', async () => {
  const pack = admittedPack();
  let transportCalls = 0;
  const mediator = createTier2EgressMediator({
    pack,
    instanceEpoch: 1,
    resolveSecret: () => 'Bearer secret',
    resolveHost: async () => [PUBLIC_IP],
    transport: async () => {
      transportCalls += 1;
      return { statusCode: 200, headers: {}, body: new Uint8Array(0) };
    },
  });
  await assert.rejects(
    () => mediator.mediateEgress({ target: 'api.example.com:443', method: 'HEAD', body: 'nope' }),
    /must be absent for GET and HEAD/,
  );
  assert.equal(transportCalls, 0);
});

test('a path containing control characters is rejected', async () => {
  const pack = admittedPack();
  const mediator = createTier2EgressMediator({
    pack,
    instanceEpoch: 1,
    resolveSecret: () => 'Bearer secret',
    resolveHost: async () => [PUBLIC_IP],
    transport: async () => {
      throw new Error('transport must not be reached for a rejected path');
    },
  });
  for (const path of ['/a\nb', '/a\rb', '/a\u0000b', '/a\u001fb', '/a\u007fb', '/a\u0095b']) {
    await assert.rejects(
      () => mediator.mediateEgress({ target: 'api.example.com:443', path }),
      /single-line absolute path/,
      JSON.stringify(path),
    );
  }
});

test('a path with a raw space is rejected before any transport effect', async () => {
  const pack = admittedPack();
  let transportCalls = 0;
  const mediator = createTier2EgressMediator({
    pack,
    instanceEpoch: 1,
    resolveSecret: () => 'Bearer secret',
    resolveHost: async () => [PUBLIC_IP],
    transport: async () => {
      transportCalls += 1;
      return { statusCode: 200, headers: {}, body: new Uint8Array(0) };
    },
  });
  // A raw space is the request-line field delimiter: an unencoded space is a
  // request-smuggling vector and must be rejected before the transport is reached.
  for (const path of ['/a b', '/ leading', '/trailing ', '/a  b']) {
    await assert.rejects(
      () => mediator.mediateEgress({ target: 'api.example.com:443', path }),
      /single-line absolute path/,
      JSON.stringify(path),
    );
  }
  assert.equal(transportCalls, 0, 'a rejected path must never reach the transport');
});

test('a secret reflected in a mixed-case response header name is rejected', async () => {
  const secret = 'SeCrEtMixedCaseValue123';
  const mediator = createTier2EgressMediator({
    pack: admittedPack(),
    instanceEpoch: 1,
    resolveSecret: () => secret,
    resolveHost: async () => [PUBLIC_IP],
    transport: async () => ({
      statusCode: 200,
      headers: { 'x-secretmixedcasevalue123': 'ok' },
      body: new Uint8Array(0),
    }),
  });
  await assert.rejects(
    () => mediator.mediateEgress({ target: 'api.example.com:443', path: '/' }),
    (error) => {
      assert.ok(error instanceof SchemaError, 'expected a SchemaError');
      assert.equal(error.actual, '"protected response"');
      assertErrorOmits(error, [secret]);
      return true;
    },
  );
});

test('a secret reflected with different case in a response header value is rejected', async () => {
  const secret = 'SeCrEtMixedCaseValue123';
  const mediator = createTier2EgressMediator({
    pack: admittedPack(),
    instanceEpoch: 1,
    resolveSecret: () => secret,
    resolveHost: async () => [PUBLIC_IP],
    transport: async () => ({
      statusCode: 200,
      headers: { 'x-echo': `prefix ${secret.toLowerCase()} suffix` },
      body: new Uint8Array(0),
    }),
  });
  await assert.rejects(
    () => mediator.mediateEgress({ target: 'api.example.com:443', path: '/' }),
    (error) => {
      assert.ok(error instanceof SchemaError, 'expected a SchemaError');
      assert.equal(error.actual, '"protected response"');
      assertErrorOmits(error, [secret]);
      return true;
    },
  );
});

test('an empty resolution denies the request before transport', async () => {
  const journal = createDecisionJournal();
  let transportCalls = 0;
  const mediator = createTier2EgressMediator({
    pack: admittedPack(),
    instanceEpoch: 1,
    resolveSecret: () => 'Bearer x',
    resolveHost: async () => [],
    transport: async () => {
      transportCalls += 1;
      return { statusCode: 200, headers: {}, body: new Uint8Array(0) };
    },
    journal,
  });
  await assert.rejects(
    () => mediator.mediateEgress({ target: 'api.example.com:443' }),
    (error) => error instanceof SdkWireError && error.code === 'E_CAP_DENIED',
  );
  assert.equal(transportCalls, 0);
  assert.deepEqual(
    journal.snapshot().map((record) => record.decision),
    ['granted', 'denied'],
  );
});
