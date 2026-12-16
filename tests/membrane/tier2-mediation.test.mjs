import assert from 'node:assert/strict';
import { Buffer } from 'node:buffer';
import { createHash } from 'node:crypto';
import { createServer } from 'node:http';
import { readFileSync } from 'node:fs';
import { TextDecoder } from 'node:util';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

import { approveTier2 } from '../../src/membrane/cli/approval.mjs';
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
    approvalId: 'mediation-approval-1',
    existingLockfileText: null,
    platform: 'win32',
  });
  return createTier2PolicyPack({
    manifestText,
    lockfileText: approved.lockfileText,
    entryBytes,
    expectedTier2PolicyDigest: approved.summary.tier2PolicyDigest,
    sandboxProfile: WINDOWS_APPCONTAINER_PROFILE,
  });
}

test('mediation authorizes, pins, substitutes the secret once, and returns no secret material', async () => {
  const pack = admittedPack();
  /** @type {Array<{ pinnedAddress: string, port: number, host: string, headers: Record<string, string> }>} */
  const transportCalls = [];
  let resolvedHosts = 0;
  const mediator = createTier2EgressMediator({
    pack,
    instanceEpoch: 3,
    resolveSecret: (ref) => {
      assert.equal(ref, 'EXAMPLE_TOKEN');
      return 'Bearer test-secret-value';
    },
    resolveHost: async (host) => {
      resolvedHosts += 1;
      assert.equal(host, 'api.example.com');
      return [PUBLIC_IP];
    },
    transport: async (request) => {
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

test('the default pinned transport performs a real HTTP round trip to the pinned address', async () => {
  const server = createServer((req, res) => {
    const auth = req.headers.authorization;
    res.writeHead(200, { 'content-type': 'text/plain' });
    res.end(`auth=${auth ?? 'none'} host=${req.headers.host}`);
  });
  await /** @type {Promise<void>} */ (
    new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve()))
  );
  try {
    const address = server.address();
    assert.ok(typeof address === 'object' && address !== null);
    const response = await sendPinnedHttpRequest({
      pinnedAddress: '127.0.0.1',
      port: address.port,
      host: 'api.example.com',
      method: 'GET',
      path: '/ping',
      headers: { Authorization: 'Bearer pinned-test' },
      body: null,
    });
    assert.equal(response.statusCode, 200);
    const text = new TextDecoder().decode(response.body);
    assert.ok(text.includes('auth=Bearer pinned-test'), text);
    assert.ok(text.includes('host=api.example.com'), text);
  } finally {
    server.close();
  }
});
