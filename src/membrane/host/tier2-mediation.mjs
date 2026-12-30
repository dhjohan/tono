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
 * 3. phantom-secret header planning (guest-supplied protected, authority,
 *    framing, and hop-by-hop headers deny; secret values are resolved exactly
 *    once here, at the send boundary, and never appear in results or errors),
 * 4. one pinned HTTPS connection to the already-authorized address (the
 *    lookup override returns the pinned address only, while SNI and normal
 *    certificate/hostname verification retain the approved DNS identity),
 * 5. response validation that fails closed if an injected secret is reflected
 *    in a response header or in the literal response-body bytes.
 *
 * One total deadline covers resolution, connection, request upload, and the
 * complete response. The default transport destroys its socket on expiry;
 * custom transports receive the same abort signal. Denials are the Phase D
 * durable `E_CAP_DENIED` at stage `policy`, thrown before the resolver or
 * transport runs for that stage. Resolution and transport failures otherwise
 * propagate as ordinary host errors. Secret resolver failures and reflected
 * secret failures are always replaced with sanitized structured errors.
 */

import { Buffer } from 'node:buffer';
import { lookup as dnsLookup } from 'node:dns/promises';
import { request as httpsRequest } from 'node:https';

import { createEgressFirewall } from '../policy/egress-firewall.mjs';
import { createPhantomSecretProxy } from '../policy/phantom-secret-proxy.mjs';
import { deepFreeze } from '../manifest/canonical-json.mjs';
import { findReservedRequestHeader, isReservedRequestHeader } from '../reserved-http-headers.mjs';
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
 * @property {AbortSignal} [signal] total mediation deadline cancellation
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
 * @property {{ append: (record: unknown) => unknown }} [journal] policy decision journal
 * @property {number} [timeoutMs] total DNS plus request/response deadline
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

/**
 * Detect C0 controls and DEL without a control-character regular expression,
 * which the lint configuration forbids.
 *
 * @param {string} text
 * @returns {boolean}
 */
function hasControlCharacters(text) {
  for (let index = 0; index < text.length; index += 1) {
    const code = text.charCodeAt(index);
    if (code <= 0x1f || (code >= 0x7f && code <= 0x9f)) {
      return true;
    }
  }
  return false;
}
const DEFAULT_TIMEOUT_MS = 10000;
const MAX_TIMEOUT_MS = 60000;
const DEFAULT_MAX_RESPONSE_BYTES = 65536;
const MAX_RESPONSE_BYTES = 1048576;
const MAX_REQUEST_BODY_BYTES = 65536;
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
 * @param {number | undefined} value
 * @param {number} fallback
 * @param {string} field
 * @param {number} maximum
 * @returns {number}
 */
function readBoundedOption(value, fallback, field, maximum) {
  const selected = value ?? fallback;
  if (!Number.isInteger(selected) || selected < 1 || selected > maximum) {
    throw policyFail(field, `must be an integer in [1, ${maximum}]`, selected);
  }
  return selected;
}

/**
 * @param {string} headerName
 * @returns {ReturnType<typeof wireDenial>}
 */
function reservedHeaderDenial(headerName) {
  return wireDenial(
    'E_CAP_DENIED',
    'policy',
    'authority, framing, and hop-by-hop headers are owned by the host transport',
    headerName,
    'policy',
  );
}

/**
 * Default transport: one HTTPS request pinned to the already-authorized
 * address. The `lookup` override returns only the pinned address, so the
 * connection cannot re-resolve to a different (unauthorized) one. SNI and the
 * default certificate/hostname checks use the approved DNS host, and a fresh
 * agent prevents an earlier socket from bypassing the pin. No redirects are
 * followed. Authority and body framing headers are generated here.
 *
 * @param {Tier2EgressTransportRequest} request
 * @param {{ timeoutMs?: number, maxResponseBytes?: number, ca?: string | Buffer }} [options]
 * @returns {Promise<Tier2EgressTransportResponse>}
 */
export async function sendPinnedHttpRequest(request, options = {}) {
  const timeoutMs = readBoundedOption(
    options.timeoutMs,
    DEFAULT_TIMEOUT_MS,
    'tier2 egress transport timeoutMs',
    MAX_TIMEOUT_MS,
  );
  const maxResponseBytes = readBoundedOption(
    options.maxResponseBytes,
    DEFAULT_MAX_RESPONSE_BYTES,
    'tier2 egress transport maxResponseBytes',
    MAX_RESPONSE_BYTES,
  );
  const bodyBytes = request.body === null ? 0 : Buffer.byteLength(request.body, 'utf8');
  if (bodyBytes > MAX_REQUEST_BODY_BYTES) {
    throw policyFail(
      'tier2 egress transport body',
      `must contain at most ${MAX_REQUEST_BODY_BYTES} UTF-8 bytes`,
      'oversized request body',
    );
  }
  const reservedHeader = findReservedRequestHeader(request.headers);
  if (reservedHeader !== null) {
    throw policyFail(
      'tier2 egress transport headers',
      'must leave authority, framing, and hop-by-hop headers to the wrapper',
      reservedHeader,
    );
  }
  if (request.signal?.aborted === true) {
    throw new Error('tier2 egress request timed out');
  }

  /** @type {Record<string, string>} */
  const wireHeaders = {
    ...request.headers,
    host: request.port === 443 ? request.host : `${request.host}:${request.port}`,
  };
  if (request.body !== null) {
    wireHeaders['content-length'] = String(bodyBytes);
  } else if (request.method === 'POST') {
    wireHeaders['content-length'] = '0';
  }

  const family = request.pinnedAddress.includes(':') ? 6 : 4;
  return new Promise((resolve, reject) => {
    let settled = false;
    /** @type {import('node:http').ClientRequest | undefined} */
    let clientRequest;
    /** @type {import('node:http').IncomingMessage | undefined} */
    let incomingResponse;
    /** @type {NodeJS.Timeout | undefined} */
    let deadline;

    const cleanup = () => {
      if (deadline !== undefined) {
        clearTimeout(deadline);
      }
      request.signal?.removeEventListener('abort', onAbort);
    };
    /** @param {Tier2EgressTransportResponse} value */
    const succeed = (value) => {
      if (settled) {
        return;
      }
      settled = true;
      cleanup();
      resolve(value);
    };
    /** @param {Error} error */
    const fail = (error) => {
      if (settled) {
        return;
      }
      settled = true;
      cleanup();
      incomingResponse?.destroy();
      clientRequest?.destroy();
      reject(error);
    };
    const onAbort = () => {
      fail(new Error('tier2 egress request timed out'));
    };

    request.signal?.addEventListener('abort', onAbort, { once: true });
    deadline = setTimeout(() => {
      fail(new Error('tier2 egress request timed out'));
    }, timeoutMs);

    try {
      clientRequest = httpsRequest(
        /** @type {import('node:https').RequestOptions} */ ({
          host: request.host,
          port: request.port,
          servername: request.host,
          method: request.method,
          path: request.path,
          headers: wireHeaders,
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
          // would consult other candidates the firewall did not authorize.
          autoSelectFamily: false,
          // A fresh connection makes this request's authorized address pin
          // authoritative instead of reusing the global agent's sockets.
          agent: false,
          rejectUnauthorized: true,
          ...(options.ca === undefined ? {} : { ca: options.ca }),
        }),
        (response) => {
          incomingResponse = response;
          /** @type {Buffer[]} */
          const chunks = [];
          let received = 0;
          response.on('data', (/** @type {Buffer} */ chunk) => {
            received += chunk.length;
            if (received > maxResponseBytes) {
              fail(new Error('tier2 egress response exceeded the byte cap'));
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
            succeed({
              statusCode: response.statusCode ?? 0,
              headers,
              body: new Uint8Array(Buffer.concat(chunks)),
            });
          });
          response.on('aborted', () => {
            fail(new Error('tier2 egress response was aborted'));
          });
          response.on('error', fail);
        },
      );
      clientRequest.on('error', fail);
      if (request.body !== null) {
        clientRequest.end(request.body);
      } else {
        clientRequest.end();
      }
    } catch (error) {
      fail(error instanceof Error ? error : new Error('tier2 egress transport failed'));
    }
  });
}

/**
 * @param {unknown} value
 * @returns {value is Record<string, unknown>}
 */
function isPlainRecord(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** @returns {import('../schema-error.mjs').SchemaError} */
function totalDeadlineFailure() {
  return policyFail(
    'tier2 egress request',
    'must complete DNS, upload, and the full response within the total deadline',
    'deadline exceeded',
  );
}

/** @param {AbortSignal} signal */
function throwIfDeadlineExceeded(signal) {
  if (signal.aborted) {
    throw totalDeadlineFailure();
  }
}

/**
 * Fail closed when any resolved secret appears literally in response metadata
 * or body bytes. Body matching is byte-oriented rather than UTF-8 decoding, so
 * a match survives arbitrary binary prefixes and chunk boundaries. No response
 * content is included in the error.
 *
 * @param {Record<string, string>} headers
 * @param {Uint8Array} body
 * @param {string[]} secrets
 */
function assertNoReflectedSecrets(headers, body, secrets) {
  if (secrets.length === 0) {
    return;
  }
  const utf8Secrets = secrets.map((secret) => Buffer.from(secret, 'utf8'));
  // Header values use Node's latin1 wire representation; checking that literal
  // form as well as UTF-8 also covers a non-ASCII value reflected into a body.
  const latin1Secrets = secrets.map((secret) => Buffer.from(secret, 'latin1'));
  const loweredSecrets = secrets.map((secret) => secret.toLowerCase());
  const bodyBuffer = Buffer.from(body.buffer, body.byteOffset, body.byteLength);
  // Node lowercases incoming header names, so compare names and values
  // case-insensitively: a mixed-case reflection of a secret in a header name or
  // value must not pass.
  for (const [name, value] of Object.entries(headers)) {
    const loweredName = name.toLowerCase();
    const loweredValue = value.toLowerCase();
    for (let index = 0; index < secrets.length; index += 1) {
      if (
        loweredName.includes(loweredSecrets[index]) ||
        loweredValue.includes(loweredSecrets[index])
      ) {
        throw policyFail(
          'tier2 egress response',
          'must not return injected secret material to the guest',
          'protected response',
        );
      }
    }
  }
  for (let index = 0; index < secrets.length; index += 1) {
    if (bodyBuffer.includes(utf8Secrets[index]) || bodyBuffer.includes(latin1Secrets[index])) {
      throw policyFail(
        'tier2 egress response',
        'must not return injected secret material to the guest',
        'protected response',
      );
    }
  }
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
  if (options.journal !== undefined && typeof options.journal.append !== 'function') {
    throw policyFail('tier2 egress mediator journal', 'must provide append()', 'type mismatch');
  }
  const timeoutMs = readBoundedOption(
    options.timeoutMs,
    DEFAULT_TIMEOUT_MS,
    'tier2 egress mediator timeoutMs',
    MAX_TIMEOUT_MS,
  );
  const maxResponseBytes = readBoundedOption(
    options.maxResponseBytes,
    DEFAULT_MAX_RESPONSE_BYTES,
    'tier2 egress mediator maxResponseBytes',
    MAX_RESPONSE_BYTES,
  );
  const transport =
    options.transport ??
    ((/** @type {Tier2EgressTransportRequest} */ req) =>
      sendPinnedHttpRequest(req, { timeoutMs, maxResponseBytes }));

  /**
   * Mediate one guest egress request through firewall, resolution
   * authorization, secret planning, and one pinned send.
   *
   * @param {Tier2EgressRequestInput} requestInput
   * @param {AbortSignal} signal
   * @returns {Promise<Tier2EgressResult>}
   */
  async function runMediation(requestInput, signal) {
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
    // A raw space is not permitted in an HTTP request target: it is the field
    // delimiter of the request line, so an unencoded space is a request-smuggling
    // vector. Spaces must arrive percent-encoded (%20). CR, LF, and tab are already
    // rejected as control characters; this restores the space rejection that the
    // control-character helper does not cover.
    if (
      typeof path !== 'string' ||
      !path.startsWith('/') ||
      hasControlCharacters(path) ||
      path.includes(' ') ||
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
    if (body !== null && Buffer.byteLength(body, 'utf8') > MAX_REQUEST_BODY_BYTES) {
      throw policyFail(
        'tier2 egress request.body',
        `must contain at most ${MAX_REQUEST_BODY_BYTES} UTF-8 bytes`,
        'oversized request body',
      );
    }
    if (body !== null && (method === 'GET' || method === 'HEAD')) {
      throw policyFail(
        'tier2 egress request.body',
        'must be absent for GET and HEAD requests',
        `body on ${method}`,
      );
    }

    // 1. Exact target authorization. The decision is journaled whether granted
    // or denied, and the denial throws only after the journal record exists
    // (INV-HOST-003: every decision is journaled before its effect).
    const targetEvaluation = firewall.authorizeTarget(target);
    options.journal?.append(targetEvaluation.decision);
    if (targetEvaluation.denial !== null) {
      const denial = targetEvaluation.denial;
      throw wireDenial(denial.code, denial.field, denial.expectation, denial.actual, 'policy');
    }
    if (targetEvaluation.permit === null) {
      // authorizeTarget returns without a permit only alongside a denial; this
      // guard fails closed if that contract ever changes.
      throw policyFail(
        'tier2 egress target',
        'must produce a resolution permit',
        'missing permit without denial',
      );
    }
    const permit = targetEvaluation.permit;
    const separator = permit.target.lastIndexOf(':');
    const host = permit.host;
    const port = Number(permit.target.slice(separator + 1));

    // 2. One resolution, authorized as a whole (rebinding denies here). The
    // granted target decision is durable before the DNS effect, and the
    // resolution decision — granted or denied — is durable before any further
    // effect.
    const addresses = await resolveHost(host);
    throwIfDeadlineExceeded(signal);
    const resolvedEvaluation = firewall.authorizeResolved(permit, addresses);
    options.journal?.append(resolvedEvaluation.decision);
    if (resolvedEvaluation.denial !== null) {
      const denial = resolvedEvaluation.denial;
      throw wireDenial(denial.code, denial.field, denial.expectation, denial.actual, 'policy');
    }
    const resolvedAddresses = /** @type {unknown[]} */ (addresses);
    // Defense in depth: the firewall already denies an empty resolution with a
    // durable decision record; this fails closed if that contract ever changes so
    // the pinned address is never read from an empty result.
    if (!Array.isArray(resolvedAddresses) || resolvedAddresses.length === 0) {
      throw policyFail(
        'tier2 egress resolved addresses',
        'must yield at least one authorized address before connection',
        'empty resolution',
      );
    }
    const pinnedAddress = /** @type {string} */ (resolvedAddresses[0]);

    // 3. Secret planning; protected and wrapper-owned headers deny before any
    // resolver callback runs. Resolved values stay scoped to this operation.
    // The proxy decision is journaled before any later check or effect, so a
    // reserved-header or protected-header denial is journaled too.
    const secretEvaluation = proxy.evaluateEgressHeaders(host, requestInput.headers ?? {});
    options.journal?.append(secretEvaluation.decision);
    if (secretEvaluation.denial !== null) {
      const denial = secretEvaluation.denial;
      throw wireDenial(denial.code, denial.field, denial.expectation, denial.actual, 'policy');
    }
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
    // Defense in depth: the proxy already denies reserved guest headers with a
    // durable decision record; these checks fail closed if that contract ever
    // changes.
    const reservedGuestHeader = findReservedRequestHeader(plan.guestHeaders);
    if (reservedGuestHeader !== null) {
      throw reservedHeaderDenial(reservedGuestHeader);
    }
    /** @type {Record<string, string>} */
    const wireHeaders = { ...plan.guestHeaders };
    /** @type {string[]} */
    const resolvedSecrets = [];
    for (const entry of plan.secretHeaders) {
      if (isReservedRequestHeader(entry.header)) {
        throw reservedHeaderDenial(entry.header);
      }
      /** @type {string} */
      let value;
      try {
        value = options.resolveSecret(entry.secretRef);
      } catch {
        // Never carry a backend exception, thrown string, cause, or stack into
        // the guest-visible failure. The symbolic ref is already guest-visible.
        throw policyFail(
          'tier2 egress secret resolution',
          'host resolver failed without exposing backend details',
          entry.secretRef,
        );
      }
      if (
        typeof value !== 'string' ||
        value.length === 0 ||
        value.length > MAX_SECRET_LENGTH ||
        /[\r\n]/.test(value)
      ) {
        throw policyFail(
          'tier2 egress secret resolution',
          'must resolve to a single-line string',
          entry.secretRef,
        );
      }
      resolvedSecrets.push(value);
      wireHeaders[entry.header] = value;
    }

    // 4. One pinned send through the host transport. The default transport
    // listens to this signal and destroys its socket at the total deadline.
    throwIfDeadlineExceeded(signal);
    const response = await transport({
      pinnedAddress,
      port,
      host,
      method,
      path,
      headers: wireHeaders,
      body,
      signal,
    });
    throwIfDeadlineExceeded(signal);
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
    const responseHeaders = response.headers ?? {};
    if (
      !isPlainRecord(responseHeaders) ||
      Object.values(responseHeaders).some((value) => typeof value !== 'string')
    ) {
      throw policyFail(
        'tier2 egress transport headers',
        'must contain only string response header values',
        'type mismatch',
      );
    }

    // 5. A reflecting origin must never become a secret exfiltration path.
    assertNoReflectedSecrets(
      /** @type {Record<string, string>} */ (responseHeaders),
      response.body,
      resolvedSecrets,
    );

    return /** @type {Tier2EgressResult} */ (
      deepFreeze({
        statusCode: response.statusCode,
        headers: responseHeaders,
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

  /**
   * @param {Tier2EgressRequestInput} requestInput
   * @returns {Promise<Tier2EgressResult>}
   */
  async function mediateEgress(requestInput) {
    const controller = new globalThis.AbortController();
    /** @type {NodeJS.Timeout | undefined} */
    let deadline;
    /** @type {Promise<never>} */
    const deadlineExceeded = new Promise((_, reject) => {
      deadline = setTimeout(() => {
        // Reject the race before aborting transport listeners so the sanitized
        // structured total-deadline failure wins over their local abort error.
        reject(totalDeadlineFailure());
        controller.abort();
      }, timeoutMs);
    });
    try {
      return await Promise.race([runMediation(requestInput, controller.signal), deadlineExceeded]);
    } finally {
      if (deadline !== undefined) {
        clearTimeout(deadline);
      }
    }
  }

  return Object.freeze({ mediateEgress });
}
