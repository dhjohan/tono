/**
 * Tier 2 host egress mediation (`docs/tier2-os-sandbox-spec.md` §8,
 * `docs/host-policy-spec.md` §8–§9).
 *
 * This is the first consumption of the Phase D egress firewall and phantom
 * secret proxy in real host code. The sandbox guest itself has no socket
 * (Linux seccomp denies the socket family; Windows AppContainer holds no
 * network capability): every Tier 2 network request crosses this host
 * mediator, which runs the pure Phase D decisions in order and only then
 * touches the network:
 *
 * 1. exact target authorization against the approved `net.egress` entries,
 * 2. one host resolution, authorized as a whole (any unsafe candidate —
 *    private, loopback, link-local, metadata — denies everything, so a
 *    DNS-rebinding answer never reaches a socket),
 * 3. phantom-secret header planning (guest-supplied protected headers and
 *    placeholders deny; secret values are resolved exactly once here, at
 *    the send boundary, and never appear in the result or in errors),
 * 4. one pinned connection to the already-authorized address (the default
 *    transport's lookup returns the pinned address only — no second
 *    resolution can substitute a different one).
 *
 * Denials are the Phase D durable `E_CAP_DENIED` at stage `policy`, thrown
 * before the resolver or transport runs for that stage. Resolution and
 * transport failures propagate as ordinary host errors. Secret material
 * never enters returned values, decision records, or error text.
 */

import { Buffer } from 'node:buffer';
import { lookup as dnsLookup } from 'node:dns/promises';
import { request as httpRequest } from 'node:http';

import { createEgressFirewall } from '../policy/egress-firewall.mjs';
import { createPhantomSecretProxy } from '../policy/phantom-secret-proxy.mjs';
import { deepFreeze } from '../manifest/canonical-json.mjs';
import { policyFail } from '../schema-error.mjs';
import { wireDenial } from '../sdk/errors.mjs';

/**
 * @typedef {Object} Tier2EgressTransportRequest
 * @property {string} pinnedAddress already-authorized IP literal to connect to
 * @property {number} port
 * @property {string} host approved DNS host (Host header / SNI identity)
 * @property {string} method
 * @property {string} path
 * @property {Record<string, string>} headers wire headers incl. resolved secrets
 * @property {string | null} body
 * @typedef {Object} Tier2EgressTransportResponse
 * @property {number} statusCode
 * @property {Record<string, string>} headers
 * @property {Uint8Array} body
 * @typedef {(request: Tier2EgressTransportRequest) => Promise<Tier2EgressTransportResponse>} Tier2EgressTransport
 * @typedef {(host: string) => Promise<string[]>} Tier2EgressResolver
 * @typedef {(secretRef: string) => string} Tier2SecretResolver
 * @typedef {Object} Tier2EgressMediatorOptions
 * @property {{ pluginId: string, capabilities: Record<string, unknown> }} pack admitted Tier 2 policy pack
 * @property {number} instanceEpoch
 * @property {Tier2SecretResolver} resolveSecret host-held secret resolver (sync)
 * @property {Tier2EgressResolver} [resolveHost]
 * @property {Tier2EgressTransport} [transport]
 * @property {number} [timeoutMs]
 * @property {number} [maxResponseBytes]
 * @typedef {Object} Tier2EgressRequestInput
 * @property {string} target approved `host:port` target string
 * @property {string} [method]
 * @property {string} [path]
 * @property {Record<string, string>} [headers]
 * @property {string} [body]
 * @typedef {Object} Tier2EgressResult
 * @property {number} statusCode
 * @property {Record<string, string>} headers
 * @property {Uint8Array} body
 * @property {readonly string[]} decisionIds
 * @property {string} pinnedAddress
 * @property {Record<string, string>} guestVisibleHeaders placeholders only
 */

const REQUEST_KEYS = new Set(['target', 'method', 'path', 'headers', 'body']);
const ALLOWED_METHODS = new Set(['GET', 'HEAD', 'POST']);
const DEFAULT_TIMEOUT_MS = 10000;
const DEFAULT_MAX_RESPONSE_BYTES = 65536;
const MAX_SECRET_LENGTH = 4096;

/**
 * Default host resolution: one DNS lookup returning every candidate address.
 * The firewall then authorizes the complete candidate set before any socket.
 *
 * @type {Tier2EgressResolver}
 */
async function defaultResolveHost(host) {
  const records = await dnsLookup(host, { all: true });
  return records.map((record) => record.address);
}

/**
 * Default transport: one HTTP request pinned to the already-authorized
 * address. The `lookup` override returns only the pinned address, so the
 * connection cannot re-resolve to a different (unauthorized) one; the
 * `Host` header and request authority remain the approved DNS host.
 *
 * @param {Tier2EgressTransportRequest} request
 * @param {{ timeoutMs?: number, maxResponseBytes?: number }} [options]
 * @returns {Promise<Tier2EgressTransportResponse>}
 */
export async function sendPinnedHttpRequest(request, options = {}) {
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const maxResponseBytes = options.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
  const family = request.pinnedAddress.includes(':') ? 6 : 4;
  return new Promise((resolve, reject) => {
    const httpReq = httpRequest(
      /** @type {import('node:http').RequestOptions} */ ({
        host: request.host,
        port: request.port,
        method: request.method,
        path: request.path,
        headers: request.headers,
        lookup: (_hostname, lookupOptions, callback) => {
          if (lookupOptions.all === true) {
            // Node's all:true callback shape carries an address array; the
            // pinned entry is still the only candidate ever returned.
            /** @type {(err: Error | null, addrs: Array<{ address: string, family: number }>) => void} */ (
              callback
            )(null, [{ address: request.pinnedAddress, family }]);
          } else {
            callback(null, request.pinnedAddress, family);
          }
        },
        // Single pinned address by construction; happy-eyeballs racing
        // would consult other candidates the firewall did not authorize
        // for this connection attempt.
        autoSelectFamily: false,
        timeout: timeoutMs,
      }),
      (response) => {
        /** @type {Buffer[]} */
        const chunks = [];
        let received = 0;
        response.on('data', (/** @type {Buffer} */ chunk) => {
          received += chunk.length;
          if (received > maxResponseBytes) {
            httpReq.destroy(new Error('tier2 egress response exceeded the byte cap'));
            return;
          }
          chunks.push(chunk);
        });
        response.on('end', () => {
          /** @type {Record<string, string>} */
          const headers = {};
          for (const [name, value] of Object.entries(response.headers)) {
            if (typeof value === 'string') {
              headers[name] = value;
            } else if (Array.isArray(value)) {
              headers[name] = value.join(', ');
            }
          }
          resolve({
            statusCode: response.statusCode ?? 0,
            headers,
            body: new Uint8Array(Buffer.concat(chunks)),
          });
        });
        response.on('error', reject);
      },
    );
    httpReq.on('timeout', () => {
      httpReq.destroy(new Error('tier2 egress request timed out'));
    });
    httpReq.on('error', reject);
    if (request.body !== null) {
      httpReq.write(request.body);
    }
    httpReq.end();
  });
}

/**
 * @param {unknown} value
 * @returns {value is Record<string, unknown>}
 */
function isPlainRecord(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * @param {Tier2EgressMediatorOptions} options
 * @returns {{ mediateEgress: (request: Tier2EgressRequestInput) => Promise<Tier2EgressResult> }}
 */
export function createTier2EgressMediator(options) {
  if (
    !isPlainRecord(options) ||
    !isPlainRecord(options.pack) ||
    !isPlainRecord(options.pack.capabilities)
  ) {
    throw policyFail(
      'tier2 egress mediator options',
      'must carry an admitted Tier 2 policy pack',
      'type mismatch',
    );
  }
  const pluginId = options.pack.pluginId;
  if (typeof pluginId !== 'string' || pluginId.length === 0) {
    throw policyFail('tier2 egress mediator pack.pluginId', 'must be a non-empty string', pluginId);
  }
  if (typeof options.resolveSecret !== 'function') {
    throw policyFail(
      'tier2 egress mediator resolveSecret',
      'must be a host resolver function',
      'type mismatch',
    );
  }
  const capabilities = options.pack.capabilities;
  const netGroup = isPlainRecord(capabilities.net) ? capabilities.net : {};
  const secretsGroup = isPlainRecord(capabilities.secrets) ? capabilities.secrets : {};
  const firewall = createEgressFirewall({
    pluginId,
    instanceEpoch: options.instanceEpoch,
    egress: /** @type {string[]} */ (netGroup.egress ?? []),
    ...(netGroup.allowPrivateIps === false ? { allowPrivateIps: false } : {}),
  });
  const proxy = createPhantomSecretProxy({
    pluginId,
    instanceEpoch: options.instanceEpoch,
    proxyHeaders: /** @type {Array<{ host: string, header: string, secretRef: string }>} */ (
      secretsGroup.proxyHeaders ?? []
    ),
  });
  const resolveHost = options.resolveHost ?? defaultResolveHost;
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const maxResponseBytes = options.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
  const transport =
    options.transport ??
    ((/** @type {Tier2EgressTransportRequest} */ req) =>
      sendPinnedHttpRequest(req, { timeoutMs, maxResponseBytes }));

  /**
   * Mediate one guest egress request through firewall, resolution
   * authorization, secret planning, and one pinned send.
   *
   * @param {Tier2EgressRequestInput} requestInput
   * @returns {Promise<Tier2EgressResult>}
   */
  async function mediateEgress(requestInput) {
    if (!isPlainRecord(requestInput)) {
      throw policyFail('tier2 egress request', 'must be a plain object', requestInput);
    }
    for (const key of Object.keys(requestInput)) {
      if (!REQUEST_KEYS.has(key)) {
        throw policyFail(`tier2 egress request.${key}`, 'is not a permitted field', key);
      }
    }
    const target = requestInput.target;
    if (typeof target !== 'string') {
      throw policyFail('tier2 egress request.target', 'must be a host:port string', target);
    }
    const method = requestInput.method ?? 'GET';
    if (!ALLOWED_METHODS.has(method)) {
      throw policyFail('tier2 egress request.method', 'must be GET, HEAD, or POST', method);
    }
    const path = requestInput.path ?? '/';
    if (
      typeof path !== 'string' ||
      !path.startsWith('/') ||
      /[\r\n \t]/.test(path) ||
      path.length > 2048
    ) {
      throw policyFail(
        'tier2 egress request.path',
        'must be a single-line absolute path',
        'invalid path',
      );
    }
    const body = requestInput.body ?? null;
    if (body !== null && typeof body !== 'string') {
      throw policyFail('tier2 egress request.body', 'must be a string when present', typeof body);
    }
    if (body !== null && method === 'GET') {
      throw policyFail(
        'tier2 egress request.body',
        'must be absent for GET requests',
        'body on GET',
      );
    }

    // 1. Exact target authorization (denials throw before any IO).
    const targetEvaluation = firewall.assertTargetAllowed(target);
    const permit = targetEvaluation.permit;
    if (permit === null) {
      // assertTargetAllowed only returns with a permit; keep the guard for
      // the type checker and for defense in depth.
      throw wireDenial(
        'E_CAP_DENIED',
        'policy',
        'egress target must be approved',
        target,
        'policy',
      );
    }
    const separator = permit.target.lastIndexOf(':');
    const host = permit.host;
    const port = Number(permit.target.slice(separator + 1));

    // 2. One resolution, authorized as a whole (rebinding denies here).
    const addresses = await resolveHost(host);
    const resolvedEvaluation = firewall.assertResolvedAllowed(permit, addresses);
    const pinnedAddress = /** @type {string} */ (/** @type {unknown[]} */ (addresses)[0]);

    // 3. Secret planning; guest-supplied protected headers deny here.
    const secretEvaluation = proxy.assertEgressHeaders(host, requestInput.headers ?? {});
    const plan = secretEvaluation.plan;
    if (plan === null) {
      throw wireDenial(
        'E_CAP_DENIED',
        'policy',
        'secret proxy must produce an injection plan',
        host,
        'policy',
      );
    }
    /** @type {Record<string, string>} */
    const wireHeaders = { ...plan.guestHeaders };
    for (const entry of plan.secretHeaders) {
      const value = options.resolveSecret(entry.secretRef);
      if (
        typeof value !== 'string' ||
        value.length === 0 ||
        value.length > MAX_SECRET_LENGTH ||
        /[\r\n]/.test(value)
      ) {
        // The error names only the symbolic ref (already guest-visible);
        // the resolved value itself never appears in errors or results.
        throw policyFail(
          'tier2 egress secret resolution',
          'must resolve to a single-line string',
          entry.secretRef,
        );
      }
      wireHeaders[entry.header] = value;
    }

    // 4. One pinned send through the host transport.
    const response = await transport({
      pinnedAddress,
      port,
      host,
      method,
      path,
      headers: wireHeaders,
      body,
    });
    if (
      !isPlainRecord(response) ||
      typeof response.statusCode !== 'number' ||
      !(response.body instanceof Uint8Array)
    ) {
      throw policyFail(
        'tier2 egress transport',
        'must return a status code and byte body',
        'type mismatch',
      );
    }
    if (response.body.length > maxResponseBytes) {
      throw policyFail(
        'tier2 egress transport',
        'response exceeded the byte cap',
        'oversized response',
      );
    }

    return /** @type {Tier2EgressResult} */ (
      deepFreeze({
        statusCode: response.statusCode,
        headers: response.headers ?? {},
        body: response.body,
        decisionIds: [
          targetEvaluation.decision.decisionId,
          resolvedEvaluation.decision.decisionId,
          secretEvaluation.decision.decisionId,
        ],
        pinnedAddress,
        guestVisibleHeaders: plan.guestVisibleHeaders,
      })
    );
  }

  return Object.freeze({ mediateEgress });
}
