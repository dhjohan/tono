import assert from 'node:assert/strict';
import test from 'node:test';
import { TextEncoder } from 'node:util';

import { createKernelSupervisor } from '../../src/membrane/kernel/supervisor.mjs';
import {
  KERNEL_LIMITS,
  createFakeBackend,
  requestText,
  supervisorOptions,
} from './kernel-test-helpers.mjs';

/**
 * ADR 0008 decision 5 supervisor tests for the guest-initiated net.fetch
 * boundary, run against the fake backend with faux resolution and transport
 * doubles. These are harness-layer tests, not real-pi or real-network evidence;
 * MI-NET-001/MI-NET-002 remain `not-run` until the fixture-scoped evidence
 * slice lands on the retained matrix. The guest never opens a socket: every
 * egress decision is journaled before its effect, every denial is durable, and
 * foreign content (response bytes, resolver errors, secret material) never
 * crosses back to the guest.
 */

const NET_CAPABILITIES = Object.freeze({
  tools: Object.freeze({
    register: Object.freeze(['kernel_echo']),
    allowOverrideBuiltins: false,
  }),
  net: Object.freeze({
    egress: Object.freeze(['api.example.com:443', 'cdn.example.com:443']),
  }),
  limits: Object.freeze({ ...KERNEL_LIMITS }),
});

const NET_WITH_SECRETS = Object.freeze({
  ...NET_CAPABILITIES,
  secrets: Object.freeze({
    proxyHeaders: Object.freeze([
      Object.freeze({ host: 'api.example.com', header: 'authorization', secretRef: 'API_TOKEN' }),
    ]),
  }),
});

const NO_NET_CAPABILITIES = Object.freeze({
  tools: Object.freeze({
    register: Object.freeze(['kernel_echo']),
    allowOverrideBuiltins: false,
  }),
  limits: Object.freeze({ ...KERNEL_LIMITS }),
});

const PRIVATE_IP_CAPABILITIES = Object.freeze({
  ...NET_CAPABILITIES,
  net: Object.freeze({
    egress: Object.freeze(['api.example.com:443']),
    allowPrivateIps: true,
  }),
});

const GET_REQUEST = Object.freeze({
  url: 'https://api.example.com/resource',
  method: 'GET',
  timeoutMs: 5000,
});

const CAPABILITY_REQUEST = requestText({
  frame: 'membrane.kernel.v1',
  method: 'capability.request',
  params: {
    capability: 'tools',
    target: 'kernel_echo',
    pluginId: 'kernel-fixture',
    instanceEpoch: 1,
  },
});

const SECRET_VALUE = 'secret-value-123';

/**
 * @typedef {Object} NetResponseBody
 * @property {string} [decision]
 * @property {string} [code]
 * @property {string} [scope]
 * @property {string} [decisionId]
 * @property {number} [status]
 * @property {Record<string, string>} [headers]
 * @property {string} [body]
 * @property {{ code?: string, message?: string }} [error]
 */

/**
 * @param {string} raw
 * @returns {NetResponseBody}
 */
function parseBody(raw) {
  return /** @type {NetResponseBody} */ (JSON.parse(raw));
}

/**
 * @param {Record<string, unknown>} params
 * @returns {string}
 */
function netFetchRequest(params) {
  return requestText({ frame: 'membrane.kernel.v1', method: 'net.fetch', params });
}

/**
 * Faux DNS resolver recording its calls. Default: one safe well-formed address.
 *
 * @param {string[]} [addresses]
 */
function fauxResolver(addresses = ['93.184.216.34']) {
  /** @type {string[]} */
  const calls = [];
  /** @param {string} host */
  const resolver = async (host) => {
    calls.push(host);
    return [...addresses];
  };
  return Object.assign(resolver, { calls });
}

/**
 * Faux pinned transport recording its calls. Replays the canned response
 * sequence, repeating the last entry when the sequence is exhausted.
 *
 * @param {Array<{ statusCode: number, headers: Record<string, string>, body: Uint8Array } | Error>} responses
 */
function fauxTransport(responses) {
  /** @type {Array<import('../../src/membrane/kernel/supervisor.mjs').NetTransportRequest>} */
  const calls = [];
  let index = 0;
  /** @param {import('../../src/membrane/kernel/supervisor.mjs').NetTransportRequest} request */
  const transport = async (request) => {
    calls.push(request);
    const next = responses[Math.min(index, responses.length - 1)];
    index += 1;
    if (next instanceof Error) {
      throw next;
    }
    return next;
  };
  return Object.assign(transport, { calls });
}

/**
 * @param {{ statusCode?: number, headers?: Record<string, string>, body?: string | Uint8Array }} [overrides]
 */
function transportResponse(overrides = {}) {
  const body = overrides.body ?? 'ok';
  return {
    statusCode: overrides.statusCode ?? 200,
    headers: overrides.headers ?? { 'content-type': 'text/plain' },
    body: typeof body === 'string' ? new TextEncoder().encode(body) : body,
  };
}

/** Faux host secret resolver: resolves `API_TOKEN` to `SECRET_VALUE`, throws for anything else. */
function fauxResolveSecret() {
  /** @type {string[]} */
  const refs = [];
  /** @param {string} ref */
  const resolveSecret = (ref) => {
    refs.push(ref);
    if (ref !== 'API_TOKEN') {
      throw new Error('unknown secret reference');
    }
    return SECRET_VALUE;
  };
  return Object.assign(resolveSecret, { refs });
}

/**
 * @param {{ requests: string[], capabilities?: Record<string, unknown> }} input
 */
function createNetSupervisor(input) {
  const backend = createFakeBackend({ requests: input.requests });
  const resolver = fauxResolver();
  const transport = fauxTransport([transportResponse()]);
  const resolveSecret = fauxResolveSecret();
  const supervisor = createKernelSupervisor(
    supervisorOptions({
      backend,
      manifestCapabilities: input.capabilities ?? NET_CAPABILITIES,
      keepAliveOnComplete: true,
      netResolver: resolver,
      netTransport: transport,
      resolveSecret,
    }),
  );
  return { supervisor, backend, resolver, transport, resolveSecret };
}

test('net.fetch completes the mediated chain and journals every decision before its effect', async () => {
  const { supervisor, backend, resolver, transport } = createNetSupervisor({
    requests: [netFetchRequest({ ...GET_REQUEST })],
  });
  await supervisor.start();
  await supervisor.run();
  const snapshot = supervisor.snapshot();

  assert.equal(resolver.calls.length, 1);
  assert.equal(resolver.calls[0], 'api.example.com');
  assert.equal(transport.calls.length, 1);
  const sent = transport.calls[0];
  assert.equal(sent.pinnedAddress, '93.184.216.34');
  assert.equal(sent.port, 443);
  assert.equal(sent.host, 'api.example.com');
  assert.equal(sent.method, 'GET');
  assert.equal(sent.path, '/resource');
  assert.equal(sent.body, null);

  const body = parseBody(backend.getResponses()[0]);
  assert.equal(body.status, 200);
  assert.equal(body.body, 'ok');
  assert.deepEqual(body.headers, { 'content-type': 'text/plain' });
  assert.match(body.decisionId ?? '', /^dec-[0-9a-f]{16}$/);

  const granted = snapshot.decisions?.filter((decision) => decision.decision === 'granted');
  assert.ok(
    granted?.some((decision) => decision.scope === 'net.egress api.example.com:443'),
    'expected a granted net.egress journal entry',
  );
  assert.equal(granted?.length, 3, 'expected the target, resolution, and proxy decisions');
  assert.equal(
    granted?.some((decision) => decision.decisionId === body.decisionId),
    true,
    'the response decisionId must correlate with the journaled target grant',
  );
  const grantedTraces = snapshot.traces?.filter((trace) => trace.event === 'capability_granted');
  assert.equal(grantedTraces?.length, 3);
  await supervisor.dispose();
});

test('net.fetch injects an approved secret into the one send and never leaks it to the guest', async () => {
  const backend = createFakeBackend({
    requests: [netFetchRequest({ ...GET_REQUEST })],
  });
  const netResolver = fauxResolver();
  /** @type {Array<import('../../src/membrane/kernel/supervisor.mjs').NetTransportRequest>} */
  const sent = [];
  /** @param {import('../../src/membrane/kernel/supervisor.mjs').NetTransportRequest} request */
  const recorder = async (request) => {
    sent.push(request);
    assert.equal(request.headers['authorization'], SECRET_VALUE);
    return transportResponse({ body: 'done' });
  };
  const resolveSecret = fauxResolveSecret();
  const supervisor = createKernelSupervisor(
    supervisorOptions({
      backend,
      manifestCapabilities: NET_WITH_SECRETS,
      keepAliveOnComplete: true,
      netResolver,
      netTransport: recorder,
      resolveSecret,
    }),
  );
  await supervisor.start();
  await supervisor.run();
  const snapshot = supervisor.snapshot();

  assert.equal(sent.length, 1);
  assert.deepEqual(resolveSecret.refs, ['API_TOKEN']);
  const responses = backend.getResponses();
  assert.equal(responses.length, 1);
  assert.equal(
    responses[0].includes(SECRET_VALUE),
    false,
    'the guest frame must never carry the secret',
  );
  assert.equal(JSON.stringify(snapshot.traces ?? []).includes(SECRET_VALUE), false);
  assert.equal(JSON.stringify(snapshot.decisions ?? []).includes(SECRET_VALUE), false);
  assert.ok(
    snapshot.decisions?.some(
      (decision) =>
        decision.scope === 'secrets.proxyHeaders api.example.com' &&
        decision.decision === 'granted',
    ),
    'expected a granted secrets.proxyHeaders journal entry',
  );
  await supervisor.dispose();
});

test('net.fetch denies a response reflecting the injected secret and withholds it from the guest', async () => {
  const backend = createFakeBackend({
    requests: [netFetchRequest({ ...GET_REQUEST })],
  });
  const netResolver = fauxResolver();
  /** @param {import('../../src/membrane/kernel/supervisor.mjs').NetTransportRequest} request */
  const reflector = async (request) => ({
    statusCode: 200,
    headers: { 'content-type': 'text/plain' },
    body: new TextEncoder().encode(`echo ${request.headers['authorization']}`),
  });
  const resolveSecret = fauxResolveSecret();
  const supervisor = createKernelSupervisor(
    supervisorOptions({
      backend,
      manifestCapabilities: NET_WITH_SECRETS,
      keepAliveOnComplete: true,
      netResolver,
      netTransport: reflector,
      resolveSecret,
    }),
  );
  await supervisor.start();
  await supervisor.run();
  const snapshot = supervisor.snapshot();

  const responses = backend.getResponses();
  assert.equal(responses.length, 1);
  const body = parseBody(responses[0]);
  assert.equal(body.decision, 'denied');
  assert.equal(body.code, 'E_CAP_DENIED');
  assert.equal(body.scope, 'secrets.proxyHeaders api.example.com');
  assert.equal(
    responses[0].includes(SECRET_VALUE),
    false,
    'the reflected secret must never reach the guest frame',
  );
  assert.equal(JSON.stringify(snapshot.traces ?? []).includes(SECRET_VALUE), false);
  await supervisor.dispose();
});

test('net.fetch with no approved net group denies before any resolution or connection', async () => {
  const netResolver = fauxResolver();
  const netTransport = fauxTransport([transportResponse()]);
  const backend = createFakeBackend({
    requests: [netFetchRequest({ ...GET_REQUEST })],
  });
  const supervisor = createKernelSupervisor(
    supervisorOptions({
      backend,
      manifestCapabilities: NO_NET_CAPABILITIES,
      keepAliveOnComplete: true,
      netResolver,
      netTransport,
    }),
  );
  await supervisor.start();
  await supervisor.run();

  const body = parseBody(backend.getResponses()[0]);
  assert.equal(body.decision, 'denied');
  assert.equal(body.code, 'E_CAP_DENIED');
  assert.equal(body.scope, 'net.fetch');
  assert.equal(netResolver.calls.length, 0);
  assert.equal(netTransport.calls.length, 0);
  await supervisor.dispose();
});

test('net.fetch denies a method outside the mediated allowlist before any resolution or connection', async () => {
  for (const method of ['PUT', 'PATCH', 'DELETE']) {
    const { supervisor, backend, resolver, transport } = createNetSupervisor({
      requests: [netFetchRequest({ ...GET_REQUEST, method })],
    });
    await supervisor.start();
    await supervisor.run();

    const body = parseBody(backend.getResponses()[0]);
    assert.equal(body.decision, 'denied');
    assert.equal(body.code, 'E_CAP_DENIED');
    assert.equal(body.scope, 'net.fetch');
    assert.equal(resolver.calls.length, 0, `${method} must not resolve`);
    assert.equal(transport.calls.length, 0, `${method} must not send`);
    await supervisor.dispose();
  }
});

test('net.fetch denies a body on GET before any resolution or connection', async () => {
  const { supervisor, backend, resolver, transport } = createNetSupervisor({
    requests: [netFetchRequest({ ...GET_REQUEST, body: 'payload' })],
  });
  await supervisor.start();
  await supervisor.run();

  const body = parseBody(backend.getResponses()[0]);
  assert.equal(body.decision, 'denied');
  assert.equal(body.code, 'E_CAP_DENIED');
  assert.equal(body.scope, 'net.fetch');
  assert.equal(resolver.calls.length, 0);
  assert.equal(transport.calls.length, 0);
  await supervisor.dispose();
});

test('net.fetch denies a target outside the approved egress allowlist before any resolution', async () => {
  const { supervisor, backend, resolver, transport } = createNetSupervisor({
    requests: [netFetchRequest({ ...GET_REQUEST, url: 'https://other.example.com/' })],
  });
  await supervisor.start();
  await supervisor.run();
  const snapshot = supervisor.snapshot();

  const body = parseBody(backend.getResponses()[0]);
  assert.equal(body.decision, 'denied');
  assert.equal(body.code, 'E_CAP_DENIED');
  assert.equal(body.scope, 'net.egress other.example.com:443');
  assert.equal(resolver.calls.length, 0);
  assert.equal(transport.calls.length, 0);
  assert.ok(
    snapshot.decisions?.some(
      (decision) =>
        decision.decision === 'denied' && decision.scope === 'net.egress other.example.com:443',
    ),
    'expected a durable net.egress denial in the journal',
  );
  await supervisor.dispose();
});

test('net.fetch denies an unsafe resolution before any connection', async () => {
  const cases = [
    ['loopback', ['127.0.0.1']],
    ['link-local metadata', ['169.254.169.254']],
    ['private', ['10.0.0.5']],
    ['documentation range', ['192.0.2.1']],
    ['one safe candidate among unsafe', ['93.184.216.34', '192.168.1.5']],
  ];
  for (const [label, addresses] of cases) {
    const netResolver = fauxResolver(/** @type {string[]} */ (addresses));
    const netTransport = fauxTransport([transportResponse()]);
    const backend = createFakeBackend({
      requests: [netFetchRequest({ ...GET_REQUEST })],
    });
    const supervisor = createKernelSupervisor(
      supervisorOptions({
        backend,
        manifestCapabilities: NET_CAPABILITIES,
        keepAliveOnComplete: true,
        netResolver,
        netTransport,
      }),
    );
    await supervisor.start();
    await supervisor.run();
    const snapshot = supervisor.snapshot();

    const body = parseBody(backend.getResponses()[0]);
    assert.equal(body.decision, 'denied', String(label));
    assert.equal(body.code, 'E_CAP_DENIED', String(label));
    assert.equal(body.scope, 'net.egress api.example.com:443', String(label));
    assert.equal(netTransport.calls.length, 0, `${String(label)} must never connect`);
    assert.ok(
      snapshot.decisions?.some(
        (decision) =>
          decision.decision === 'denied' && decision.scope === 'net.egress api.example.com:443',
      ),
      `${String(label)} must journal a durable denial`,
    );
    await supervisor.dispose();
  }
});

test('net.fetch denies an empty resolution before any connection', async () => {
  const netResolver = fauxResolver([]);
  const netTransport = fauxTransport([transportResponse()]);
  const backend = createFakeBackend({
    requests: [netFetchRequest({ ...GET_REQUEST })],
  });
  const supervisor = createKernelSupervisor(
    supervisorOptions({
      backend,
      manifestCapabilities: NET_CAPABILITIES,
      keepAliveOnComplete: true,
      netResolver,
      netTransport,
    }),
  );
  await supervisor.start();
  await supervisor.run();

  const body = parseBody(backend.getResponses()[0]);
  assert.equal(body.decision, 'denied');
  assert.equal(body.code, 'E_CAP_DENIED');
  assert.equal(body.scope, 'net.egress api.example.com:443');
  assert.equal(netTransport.calls.length, 0);
  await supervisor.dispose();
});

test('net.fetch denies structurally unusable resolution data with a bounded denial, not a trap', async () => {
  const netResolver = /** @type {(host: string) => Promise<string[]>} */ (
    /** @type {unknown} */ (async () => 'not-an-address-set')
  );
  const netTransport = fauxTransport([transportResponse()]);
  const backend = createFakeBackend({
    requests: [netFetchRequest({ ...GET_REQUEST }), CAPABILITY_REQUEST],
  });
  const supervisor = createKernelSupervisor(
    supervisorOptions({
      backend,
      manifestCapabilities: NET_CAPABILITIES,
      keepAliveOnComplete: true,
      netResolver,
      netTransport,
    }),
  );
  await supervisor.start();
  await supervisor.run();

  const responses = backend.getResponses().map(parseBody);
  assert.equal(responses[0].decision, 'denied');
  assert.equal(responses[0].code, 'E_CAP_DENIED');
  assert.equal(netTransport.calls.length, 0);
  assert.equal(
    responses[1].decision,
    'granted',
    'the instance must not request-fail on a host-collaborator fault',
  );
  await supervisor.dispose();
});

test('net.fetch resolves every candidate independently; an unsafe answer denies each attempt', async () => {
  const netResolver = fauxResolver(['93.184.216.34', '198.51.100.7']);
  const netTransport = fauxTransport([transportResponse()]);
  const backend = createFakeBackend({
    requests: [netFetchRequest({ ...GET_REQUEST }), netFetchRequest({ ...GET_REQUEST })],
  });
  const supervisor = createKernelSupervisor(
    supervisorOptions({
      backend,
      manifestCapabilities: NET_CAPABILITIES,
      keepAliveOnComplete: true,
      netResolver,
      netTransport,
    }),
  );
  await supervisor.start();
  await supervisor.run();

  // 198.51.100.7 is a documentation range: a candidate set containing it denies.
  // A denied resolution is never reused, and each retry is re-authorized from
  // scratch — so neither attempt connects.
  const responses = backend.getResponses().map(parseBody);
  assert.equal(responses[0].decision, 'denied');
  assert.equal(responses[1].decision, 'denied');
  assert.equal(netTransport.calls.length, 0);
  await supervisor.dispose();
});

test('net.fetch denies a redirect to an unapproved hop without a second send', async () => {
  const backend = createFakeBackend({
    requests: [netFetchRequest({ ...GET_REQUEST })],
  });
  const netTransport = fauxTransport([
    transportResponse({
      statusCode: 302,
      headers: { location: 'https://other.example.com/elsewhere' },
      body: '',
    }),
  ]);
  const supervisor = createKernelSupervisor(
    supervisorOptions({
      backend,
      manifestCapabilities: NET_CAPABILITIES,
      keepAliveOnComplete: true,
      netResolver: fauxResolver(),
      netTransport,
    }),
  );
  await supervisor.start();
  await supervisor.run();

  const body = parseBody(backend.getResponses()[0]);
  assert.equal(body.decision, 'denied');
  assert.equal(body.code, 'E_CAP_DENIED');
  assert.equal(netTransport.calls.length, 1, 'the unapproved hop must never be sent');
  await supervisor.dispose();
});

test('net.fetch denies a redirect to a non-https target without a second send', async () => {
  const backend = createFakeBackend({
    requests: [netFetchRequest({ ...GET_REQUEST })],
  });
  const netTransport = fauxTransport([
    transportResponse({
      statusCode: 301,
      headers: { location: 'http://api.example.com/insecure' },
      body: '',
    }),
  ]);
  const supervisor = createKernelSupervisor(
    supervisorOptions({
      backend,
      manifestCapabilities: NET_CAPABILITIES,
      keepAliveOnComplete: true,
      netResolver: fauxResolver(),
      netTransport,
    }),
  );
  await supervisor.start();
  await supervisor.run();

  const body = parseBody(backend.getResponses()[0]);
  assert.equal(body.decision, 'denied');
  assert.equal(body.code, 'E_CAP_DENIED');
  assert.equal(netTransport.calls.length, 1);
  await supervisor.dispose();
});

test('net.fetch denies a redirect to an IP literal without a second send', async () => {
  const backend = createFakeBackend({
    requests: [netFetchRequest({ ...GET_REQUEST })],
  });
  const netTransport = fauxTransport([
    transportResponse({
      statusCode: 307,
      headers: { location: 'https://192.0.2.1/' },
      body: '',
    }),
  ]);
  const supervisor = createKernelSupervisor(
    supervisorOptions({
      backend,
      manifestCapabilities: NET_CAPABILITIES,
      keepAliveOnComplete: true,
      netResolver: fauxResolver(),
      netTransport,
    }),
  );
  await supervisor.start();
  await supervisor.run();

  const body = parseBody(backend.getResponses()[0]);
  assert.equal(body.decision, 'denied');
  assert.equal(body.code, 'E_CAP_DENIED');
  assert.equal(netTransport.calls.length, 1, 'an IP-literal hop must never be sent');
  await supervisor.dispose();
});

test('net.fetch denies a redirect whose resolution is unsafe without a second send', async () => {
  const backend = createFakeBackend({
    requests: [netFetchRequest({ ...GET_REQUEST })],
  });
  /** @type {string[]} */
  const resolutions = [];
  /** @param {string} host */
  const flakyResolver = async (host) => {
    resolutions.push(host);
    return resolutions.length === 1 ? ['93.184.216.34'] : ['169.254.169.254'];
  };
  const netTransport = fauxTransport([
    transportResponse({
      statusCode: 302,
      headers: { location: 'https://cdn.example.com/hop' },
      body: '',
    }),
  ]);
  const supervisor = createKernelSupervisor(
    supervisorOptions({
      backend,
      manifestCapabilities: NET_CAPABILITIES,
      keepAliveOnComplete: true,
      netResolver: flakyResolver,
      netTransport,
    }),
  );
  await supervisor.start();
  await supervisor.run();

  const body = parseBody(backend.getResponses()[0]);
  assert.equal(body.decision, 'denied');
  assert.equal(body.code, 'E_CAP_DENIED');
  assert.equal(netTransport.calls.length, 1, 'the unsafe hop must never be sent');
  await supervisor.dispose();
});

test('net.fetch follows one re-authorized redirect hop and returns a second redirect as-is', async () => {
  const backend = createFakeBackend({
    requests: [netFetchRequest({ ...GET_REQUEST })],
  });
  const netResolver = fauxResolver(['93.184.216.34']);
  const netTransport = fauxTransport([
    transportResponse({
      statusCode: 302,
      headers: { location: 'https://cdn.example.com/first' },
      body: '',
    }),
    transportResponse({
      statusCode: 302,
      headers: { location: 'https://api.example.com/second' },
      body: '',
    }),
  ]);
  const supervisor = createKernelSupervisor(
    supervisorOptions({
      backend,
      manifestCapabilities: NET_CAPABILITIES,
      keepAliveOnComplete: true,
      netResolver,
      netTransport,
    }),
  );
  await supervisor.start();
  await supervisor.run();

  assert.equal(
    netTransport.calls.length,
    2,
    'one re-authorized hop; the second redirect is returned as-is',
  );
  const body = parseBody(backend.getResponses()[0]);
  assert.equal(body.status, 302);
  assert.equal(body.headers?.['location'], 'https://api.example.com/second');
  await supervisor.dispose();
});

test('net.fetch rewrites a POST redirect to GET and drops the body', async () => {
  const backend = createFakeBackend({
    requests: [
      netFetchRequest({
        url: 'https://api.example.com/submit',
        method: 'POST',
        body: 'payload',
        timeoutMs: 5000,
      }),
    ],
  });
  const netTransport = fauxTransport([
    transportResponse({
      statusCode: 301,
      headers: { location: 'https://cdn.example.com/target' },
      body: '',
    }),
    transportResponse({ body: 'done' }),
  ]);
  const supervisor = createKernelSupervisor(
    supervisorOptions({
      backend,
      manifestCapabilities: NET_CAPABILITIES,
      keepAliveOnComplete: true,
      netResolver: fauxResolver(),
      netTransport,
    }),
  );
  await supervisor.start();
  await supervisor.run();

  assert.equal(netTransport.calls.length, 2);
  assert.equal(netTransport.calls[0].method, 'POST');
  assert.equal(netTransport.calls[0].body, 'payload');
  assert.equal(netTransport.calls[1].method, 'GET');
  assert.equal(netTransport.calls[1].body, null);
  const body = parseBody(backend.getResponses()[0]);
  assert.equal(body.status, 200);
  await supervisor.dispose();
});

test('net.fetch rejects an oversized response body with a durable denial and keeps the instance live', async () => {
  const backend = createFakeBackend({
    requests: [netFetchRequest({ ...GET_REQUEST }), CAPABILITY_REQUEST],
  });
  const netTransport = fauxTransport([
    {
      statusCode: 200,
      headers: { 'content-type': 'application/octet-stream' },
      body: new Uint8Array(63489),
    },
  ]);
  const supervisor = createKernelSupervisor(
    supervisorOptions({
      backend,
      manifestCapabilities: NET_CAPABILITIES,
      keepAliveOnComplete: true,
      netResolver: fauxResolver(),
      netTransport,
    }),
  );
  await supervisor.start();
  await supervisor.run();

  const responses = backend.getResponses().map(parseBody);
  assert.equal(responses[0].decision, 'denied');
  assert.equal(responses[0].code, 'E_CAP_DENIED');
  assert.equal(responses[0].scope, 'net.fetch');
  assert.equal(
    responses[1].decision,
    'granted',
    'an oversized response must not request-fail the instance',
  );
  await supervisor.dispose();
});

test('net.fetch rejects a non-UTF-8 response body with a durable denial', async () => {
  const backend = createFakeBackend({
    requests: [netFetchRequest({ ...GET_REQUEST })],
  });
  const netTransport = fauxTransport([
    {
      statusCode: 200,
      headers: { 'content-type': 'application/octet-stream' },
      body: new Uint8Array([0xff, 0xfe, 0xfd]),
    },
  ]);
  const supervisor = createKernelSupervisor(
    supervisorOptions({
      backend,
      manifestCapabilities: NET_CAPABILITIES,
      keepAliveOnComplete: true,
      netResolver: fauxResolver(),
      netTransport,
    }),
  );
  await supervisor.start();
  await supervisor.run();

  const body = parseBody(backend.getResponses()[0]);
  assert.equal(body.decision, 'denied');
  assert.equal(body.code, 'E_CAP_DENIED');
  assert.equal(body.scope, 'net.fetch');
  assert.equal(netTransport.calls.length, 1);
  await supervisor.dispose();
});

test('net.fetch rejects a response header record outside the frozen grammar', async () => {
  const backend = createFakeBackend({
    requests: [netFetchRequest({ ...GET_REQUEST })],
  });
  const netTransport = fauxTransport([
    {
      statusCode: 200,
      headers: { 'bad header': 'illegal name' },
      body: new TextEncoder().encode('ok'),
    },
  ]);
  const supervisor = createKernelSupervisor(
    supervisorOptions({
      backend,
      manifestCapabilities: NET_CAPABILITIES,
      keepAliveOnComplete: true,
      netResolver: fauxResolver(),
      netTransport,
    }),
  );
  await supervisor.start();
  await supervisor.run();

  const body = parseBody(backend.getResponses()[0]);
  assert.equal(body.decision, 'denied');
  assert.equal(body.code, 'E_CAP_DENIED');
  assert.equal(body.scope, 'net.fetch');
  await supervisor.dispose();
});

test('net.fetch rejects a response reflecting the injected secret in a header value', async () => {
  const backend = createFakeBackend({
    requests: [netFetchRequest({ ...GET_REQUEST })],
  });
  const netTransport = fauxTransport([
    transportResponse({
      statusCode: 200,
      headers: { 'x-reflected': SECRET_VALUE },
      body: 'ok',
    }),
  ]);
  const supervisor = createKernelSupervisor(
    supervisorOptions({
      backend,
      manifestCapabilities: NET_WITH_SECRETS,
      keepAliveOnComplete: true,
      netResolver: fauxResolver(),
      netTransport,
      resolveSecret: fauxResolveSecret(),
    }),
  );
  await supervisor.start();
  await supervisor.run();

  const body = parseBody(backend.getResponses()[0]);
  assert.equal(body.decision, 'denied');
  assert.equal(body.code, 'E_CAP_DENIED');
  assert.equal(body.scope, 'secrets.proxyHeaders api.example.com');
  await supervisor.dispose();
});

test('net.fetch fails closed when the host provides no resolver', async () => {
  const netTransport = fauxTransport([transportResponse()]);
  const backend = createFakeBackend({
    requests: [netFetchRequest({ ...GET_REQUEST })],
  });
  const supervisor = createKernelSupervisor(
    supervisorOptions({
      backend,
      manifestCapabilities: NET_CAPABILITIES,
      keepAliveOnComplete: true,
      netTransport,
    }),
  );
  await supervisor.start();
  await supervisor.run();

  const body = parseBody(backend.getResponses()[0]);
  assert.equal(body.decision, 'denied');
  assert.equal(body.code, 'E_CAP_DENIED');
  assert.equal(body.scope, 'net.fetch');
  assert.equal(netTransport.calls.length, 0);
  await supervisor.dispose();
});

test('net.fetch fails closed when the host provides no transport', async () => {
  const netResolver = fauxResolver();
  const backend = createFakeBackend({
    requests: [netFetchRequest({ ...GET_REQUEST })],
  });
  const supervisor = createKernelSupervisor(
    supervisorOptions({
      backend,
      manifestCapabilities: NET_CAPABILITIES,
      keepAliveOnComplete: true,
      netResolver,
    }),
  );
  await supervisor.start();
  await supervisor.run();

  const body = parseBody(backend.getResponses()[0]);
  assert.equal(body.decision, 'denied');
  assert.equal(body.code, 'E_CAP_DENIED');
  assert.equal(body.scope, 'net.fetch');
  assert.equal(
    netResolver.calls.length,
    1,
    'resolution is authorized before the missing transport denies',
  );
  await supervisor.dispose();
});

test('net.fetch fails closed when the host provides no secret resolver for an injecting plan', async () => {
  const backend = createFakeBackend({
    requests: [netFetchRequest({ ...GET_REQUEST })],
  });
  const netTransport = fauxTransport([transportResponse()]);
  const supervisor = createKernelSupervisor(
    supervisorOptions({
      backend,
      manifestCapabilities: NET_WITH_SECRETS,
      keepAliveOnComplete: true,
      netResolver: fauxResolver(),
      netTransport,
    }),
  );
  await supervisor.start();
  await supervisor.run();

  const body = parseBody(backend.getResponses()[0]);
  assert.equal(body.decision, 'denied');
  assert.equal(body.code, 'E_CAP_DENIED');
  assert.equal(body.scope, 'secrets.proxyHeaders api.example.com');
  assert.equal(netTransport.calls.length, 0, 'no send without the secret resolve');
  await supervisor.dispose();
});

test('net.fetch refuses a manifest carrying allowPrivateIps: true at construction', () => {
  assert.throws(
    () =>
      createKernelSupervisor(
        supervisorOptions({
          backend: createFakeBackend(),
          manifestCapabilities: PRIVATE_IP_CAPABILITIES,
        }),
      ),
    /exactly false/,
  );
});

test('net.fetch rejects an oversized request body at the SDK boundary with zero sends', async () => {
  const { supervisor, backend, resolver, transport } = createNetSupervisor({
    requests: [netFetchRequest({ ...GET_REQUEST, body: 'x'.repeat(63489) })],
  });
  await supervisor.start();
  await supervisor.run();

  const body = parseBody(backend.getResponses()[0]);
  assert.equal(body.error?.code, 'E_SCHEMA_INVALID');
  assert.equal(resolver.calls.length, 0);
  assert.equal(transport.calls.length, 0);
  await supervisor.dispose();
});
