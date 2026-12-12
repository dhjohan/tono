/**
 * Guest SDK boundary guards (`docs/guest-sdk-core.md` §11, Phase C step 4b).
 *
 * The SDK under `src/membrane/sdk/` is a pure payload-schema layer: it must never
 * evaluate guest text, reach the host process, touch the disk, or open sockets, and its
 * two failure membranes (`SchemaError` at stage `sdk` via `sdkFail` and the frozen
 * `SdkWireError` denials) must stay distinct and non-convertible. Source guards strip
 * comments first so documentation can neither satisfy nor violate them.
 *
 * Two documented, narrow exceptions keep the guards free of false positives on
 * legitimate SDK code:
 *
 * - `node:net` is forbidden in every SDK source. The pure `isIP` classifier lives in the
 *   shared membrane dependency leaf `src/membrane/dns-host.mjs`; the SDK imports the
 *   stage-aware `validateSdkDnsHost`/`validateSdkEgressTarget` wrappers from
 *   `sdk-dns-host.mjs`, never a socket API. Every socket-capable form
 *   (`createConnection(`, `createServer(`, `new WebSocket`, `new XMLHttpRequest`) is
 *   separately forbidden.
 * - `fetch(` is not substring-checked: the validator name `validateFetchRequest` and
 *   payload text legitimately contain that word shape. Actual egress capability is
 *   guarded instead by the absence of the network modules and the socket call forms.
 *   A word-boundary, case-sensitive `\bfetch\s*\(` pattern only matches a real call.
 *
 * `node:crypto` is deliberately absent from the forbidden list: guest session request-ID
 * generation uses the CSPRNG-backed `randomBytes` from `session.mjs`. That allowance is
 * intentional and narrow; no other SDK module may import `node:crypto`.
 */

import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

import { assertAbortAllowed, validateAbortEvent } from '../../src/membrane/sdk/abort.mjs';
import { planBootOrder, validateBootBatch } from '../../src/membrane/sdk/boot-batch.mjs';
import {
  validateCapabilityDecision,
  validateCapabilityRequest,
} from '../../src/membrane/sdk/capability-request.mjs';
import { validateConsoleEntry } from '../../src/membrane/sdk/console-capture.mjs';
import { SdkWireError, SDK_WIRE_CODES, wireDenial } from '../../src/membrane/sdk/errors.mjs';
import {
  assertEgressAllowed,
  validateFetchRequest,
  validateFetchResponse,
} from '../../src/membrane/sdk/fetch-proxy.mjs';
import { assertKvBudgetAllowed, validateKvOperation } from '../../src/membrane/sdk/kv-schema.mjs';
import {
  assertPlainStructuralShape,
  cloneSdkJsonValue,
  jsonUtf8ByteLength,
  readSdkPayloadObject,
  stringifySdkKey,
  utf8ByteLength,
} from '../../src/membrane/sdk/json-payload.mjs';
import {
  validateSdkDnsHost,
  validateSdkEgressTarget,
} from '../../src/membrane/sdk/sdk-dns-host.mjs';
import { validateToolRegistrationBatch } from '../../src/membrane/sdk/tool-register.mjs';
import { assertUiFrameQuotas, validateUiFrame } from '../../src/membrane/sdk/ui-frame.mjs';
import { assertVfsScopeAllowed, validateVfsOperation } from '../../src/membrane/sdk/vfs-schema.mjs';
import { RPC_ERROR_CODES } from '../../src/membrane/rpc/wire-schema.mjs';
import { SchemaError, sdkFail } from '../../src/membrane/schema-error.mjs';

/**
 * Every file of the guest SDK, listed explicitly so a new file cannot silently escape
 * the guards below.
 */
const SDK_SOURCE_FILES = [
  '../../src/membrane/sdk/abort.mjs',
  '../../src/membrane/sdk/boot-batch.mjs',
  '../../src/membrane/sdk/capability-request.mjs',
  '../../src/membrane/sdk/console-capture.mjs',
  '../../src/membrane/sdk/errors.mjs',
  '../../src/membrane/sdk/fetch-proxy.mjs',
  '../../src/membrane/sdk/json-payload.mjs',
  '../../src/membrane/sdk/kv-schema.mjs',
  '../../src/membrane/sdk/sdk-dns-host.mjs',
  '../../src/membrane/sdk/session.mjs',
  '../../src/membrane/sdk/tool-register.mjs',
  '../../src/membrane/sdk/ui-frame.mjs',
  '../../src/membrane/sdk/vfs-schema.mjs',
];

/**
 * Forbidden in every SDK source after comment stripping. `node:net` is deliberately
 * absent here and guarded with a narrow exception in its own test.
 */
const FORBIDDEN_SDK_TOKENS = [
  'eval(',
  'new Function',
  'require(',
  'import(',
  'node:vm',
  'node:fs',
  'node:http',
  'child_process',
  'worker_threads',
  'spawn(',
  'execFile(',
  'process.env',
  'process.argv',
  'globalThis.process',
];

/** Disk and socket call forms; see the module header for the `fetch(` decision. */
const DISK_AND_SOCKET_CALLS = [
  'writeFileSync',
  'readFileSync',
  'appendFileSync',
  'openSync',
  'mkdirSync',
  'rmSync',
  'unlinkSync',
  'createWriteStream',
  'createReadStream',
  'createServer(',
  'createConnection(',
  'new WebSocket',
  'new XMLHttpRequest',
  'node:dns',
  'node:dgram',
  'node:tls',
];

/** Matches a real `fetch` call, never `validateFetchRequest` or payload text. */
const FETCH_CALL_PATTERN = /\bfetch\s*\(/;

/** Raw JSON stringify must have one centralized SDK home. */
const RAW_JSON_STRINGIFY_PATTERN = /JSON\s*\.\s*stringify\s*\(/;

/**
 * A redeclared wire-code taxonomy: an array literal starting at a wire-code string.
 * Usage sites (`wireDenial('E_CAP_DENIED', ...)`) are call arguments, not array
 * literals, so they do not match.
 */
const WIRE_CODE_TAXONOMY_REDECLARATION = /\[\s*'E_[A-Z_]+'/;

/**
 * The validator files of the SDK and the exports each one must provide. Values are
 * typed as records so the dynamically keyed lookups below stay type-safe.
 *
 * @type {Map<string, Record<string, unknown>>}
 */
const VALIDATOR_FILE_EXPORTS = new Map([
  ['abort.mjs', { assertAbortAllowed, validateAbortEvent }],
  ['boot-batch.mjs', { planBootOrder, validateBootBatch }],
  ['capability-request.mjs', { validateCapabilityDecision, validateCapabilityRequest }],
  ['console-capture.mjs', { validateConsoleEntry }],
  [
    'fetch-proxy.mjs',
    { assertEgressAllowed, cloneSdkJsonValue, validateFetchRequest, validateFetchResponse },
  ],
  ['kv-schema.mjs', { assertKvBudgetAllowed, validateKvOperation }],
  [
    'json-payload.mjs',
    {
      assertPlainStructuralShape,
      cloneSdkJsonValue,
      jsonUtf8ByteLength,
      readSdkPayloadObject,
      stringifySdkKey,
      utf8ByteLength,
    },
  ],
  ['sdk-dns-host.mjs', { validateSdkDnsHost, validateSdkEgressTarget }],
  ['tool-register.mjs', { validateToolRegistrationBatch }],
  ['ui-frame.mjs', { assertUiFrameQuotas, validateUiFrame }],
  ['vfs-schema.mjs', { assertVfsScopeAllowed, validateVfsOperation }],
]);

/** The exact `sdkFail` import every validator file must carry. */
const SDK_FAIL_IMPORT = /^import\s*\{[^}]*\bsdkFail\b[^}]*\}\s*from\s*'\.\.\/schema-error\.mjs';$/m;

/**
 * @param {string} relativePath
 * @returns {string}
 */
function read(relativePath) {
  return readFileSync(fileURLToPath(new URL(relativePath, import.meta.url)), 'utf8');
}

/**
 * Remove comments so documentation cannot satisfy or violate a source guard.
 *
 * @param {string} source
 * @returns {string}
 */
function stripComments(source) {
  return source.replace(/\/\*[\s\S]*?\*\//g, ' ').replace(/^\s*\/\/.*$/gm, ' ');
}

/**
 * @param {string} file
 * @returns {string}
 */
function basename(file) {
  return file.slice(file.lastIndexOf('/') + 1);
}

test('the guarded sdk file list is exhaustive over src/membrane/sdk', () => {
  const directory = fileURLToPath(new URL('../../src/membrane/sdk/', import.meta.url));
  const actual = readdirSync(directory)
    .filter((name) => name.endsWith('.mjs'))
    .sort();
  const listed = SDK_SOURCE_FILES.map((file) => basename(file)).sort();

  assert.deepEqual(listed, actual);
});

test('sdk modules never evaluate, require, spawn, or reach the host process', () => {
  for (const file of SDK_SOURCE_FILES) {
    const source = stripComments(read(file));
    for (const forbidden of FORBIDDEN_SDK_TOKENS) {
      assert.equal(source.includes(forbidden), false, `${file} must not reference ${forbidden}`);
    }
  }
});

test('sdk modules never import node:net directly', () => {
  for (const file of SDK_SOURCE_FILES) {
    const source = stripComments(read(file));

    assert.equal(
      source.includes('node:net'),
      false,
      `${file} must not reference node:net; DNS classification belongs to the membrane leaf`,
    );
  }
});

test('sdk modules never touch the disk or open sockets', () => {
  for (const file of SDK_SOURCE_FILES) {
    const source = stripComments(read(file));
    for (const call of DISK_AND_SOCKET_CALLS) {
      assert.equal(source.includes(call), false, `${file} must not reference ${call}`);
    }
    // Names like `validateFetchRequest` and payload text contain the word `fetch`,
    // so only an actual call form is forbidden here (word boundary, case-sensitive).
    assert.equal(FETCH_CALL_PATTERN.test(source), false, `${file} must not call fetch`);
  }
});

test('sdk raw JSON.stringify is centralized in json-payload.mjs', () => {
  for (const file of SDK_SOURCE_FILES) {
    const source = stripComments(read(file));
    const name = basename(file);

    if (name === 'json-payload.mjs') {
      continue;
    }
    assert.equal(
      RAW_JSON_STRINGIFY_PATTERN.test(source),
      false,
      `${file} must use the centralized SDK stringify or UTF-8 byte helpers`,
    );
  }
});

test('utf8 byte helpers measure bytes rather than UTF-16 code units', () => {
  const multibyte = '😀'.repeat(256);

  assert.equal(multibyte.length, 512);
  assert.equal(utf8ByteLength(multibyte), 1024);
  assert.equal(jsonUtf8ByteLength(multibyte, 'value'), 1026);
  assert.equal(stringifySdkKey('key'), '"key"');
});

test('every validator file imports sdkFail from ../schema-error.mjs', () => {
  for (const file of VALIDATOR_FILE_EXPORTS.keys()) {
    const source = stripComments(read(`../../src/membrane/sdk/${file}`));
    assert.match(source, SDK_FAIL_IMPORT, `${file} must import sdkFail from ../schema-error.mjs`);
  }
});

test('validator files export their payload validators and helper guards', () => {
  for (const [file, exports] of VALIDATOR_FILE_EXPORTS) {
    for (const name of Object.keys(exports)) {
      assert.equal(typeof exports[name], 'function', `${file} must export ${name}`);
    }
    assert.ok(
      SDK_SOURCE_FILES.some((source) => source.endsWith(`/${file}`)),
      `${file} must be part of the guarded sdk file list`,
    );
  }
});

test('errors.mjs exports the wire denial class and builder', () => {
  assert.equal(typeof SdkWireError, 'function');
  assert.equal(typeof wireDenial, 'function');
});

test('no sdk source redeclares the wire code taxonomy', () => {
  // The session transport crossing previously kept its own mirrored code set. A
  // mirrored list drifts silently: a newly approved code would then be reported as a
  // non-denial schema failure instead of its own denial. Only errors.mjs may declare
  // the taxonomy; every other module reads the exported list.
  for (const file of SDK_SOURCE_FILES) {
    if (basename(file) === 'errors.mjs') {
      continue;
    }
    const source = stripComments(read(file));
    assert.equal(
      WIRE_CODE_TAXONOMY_REDECLARATION.test(source),
      false,
      `${file} must read the SDK_WIRE_CODES taxonomy instead of redeclaring it`,
    );
  }
});

test('the wire denial taxonomy is frozen, unique, and host-representable', () => {
  assert.equal(Object.isFrozen(SDK_WIRE_CODES), true);
  assert.ok(SDK_WIRE_CODES.length > 0);
  assert.equal(new Set(SDK_WIRE_CODES).size, SDK_WIRE_CODES.length, 'codes must be unique');
  for (const code of SDK_WIRE_CODES) {
    assert.match(code, /^E_[A-Z_]+$/, `${code} must match the wire code shape`);
    assert.equal(
      RPC_ERROR_CODES.includes(code),
      true,
      `${code} must be a code a host peer can legally return in an error frame`,
    );
    const denial = wireDenial(code, 'field', 'is denied by approved host policy', 'value');
    assert.ok(denial instanceof SdkWireError);
    assert.equal(denial.code, code);
    assert.equal(denial.stage, 'sdk');
  }

  // Local validator and protocol codes are not SDK policy denials: they must stay
  // non-constructible here so the two failure membranes never conflate.
  for (const code of ['E_SCHEMA_INVALID', 'E_INTEGRITY_MISMATCH', 'E_PROTOCOL_INVALID']) {
    assert.equal(SDK_WIRE_CODES.includes(/** @type {never} */ (code)), false);
    assert.throws(
      () => new SdkWireError(/** @type {never} */ (code), 'expected', 'actual'),
      TypeError,
    );
  }
});

test('SdkWireError instances are frozen wire-fail records at stage sdk', () => {
  const error = new SdkWireError('E_CAP_DENIED', 'field expectation', 'actual text');

  assert.equal(error.code, 'E_CAP_DENIED');
  assert.equal(error.stage, 'sdk');
  assert.equal(error.expected, 'field expectation');
  assert.equal(error.actual, 'actual text');
  assert.equal(error.membrane, 'wire-fail');
  assert.equal(Object.isFrozen(new SdkWireError('E_CAP_DENIED', 'expected', 'actual')), true);
  assert.deepEqual(error.toJSON(), {
    membrane: 'wire-fail',
    code: 'E_CAP_DENIED',
    stage: 'sdk',
    expected: 'field expectation',
    actual: 'actual text',
  });

  const denial = wireDenial(
    'E_CAP_DENIED',
    'net.egress',
    'host is not approved',
    'blocked.example:443',
  );
  assert.ok(denial instanceof SdkWireError);
  assert.equal(denial.code, 'E_CAP_DENIED');
  assert.equal(denial.membrane, 'wire-fail');
  assert.equal(Object.isFrozen(denial), true);
});

test('validateToolRegistrationBatch returns an owned, deeply frozen batch', () => {
  /** @type {{ registrations: Array<Record<string, unknown>> }} */
  const input = {
    registrations: [
      {
        name: 'zulu_tool',
        description: 'zulu tool',
        parameters: { type: 'object' },
        pluginId: 'demo-plugin',
        instanceEpoch: 2,
      },
      {
        name: 'alpha_tool',
        description: 'alpha tool',
        parameters: { type: 'object', properties: { query: { type: 'string' } } },
        pluginId: 'demo-plugin',
        instanceEpoch: 7,
      },
    ],
  };
  const options = { allowedNames: ['zulu_tool', 'alpha_tool'] };
  const snapshot = JSON.stringify(input);

  const batch = validateToolRegistrationBatch(input, options);

  assert.equal(JSON.stringify(input), snapshot, 'caller input must stay byte-identical');
  assert.notEqual(batch[0], input.registrations[1], 'entries must be owned clones');
  assert.equal(Object.isFrozen(batch), true);
  for (const registration of batch) {
    assert.equal(Object.isFrozen(registration), true);
    assert.equal(Object.isFrozen(registration.parameters), true);
  }
  // Deliberately ill-typed argument: only the freeze can reject this push.
  const entry =
    /** @type {import('../../src/membrane/sdk/tool-register.mjs').ToolRegistration} */ ({});
  assert.throws(() => batch.push(entry), TypeError);
});

test('validateCapabilityRequest returns an owned, deeply frozen clone', () => {
  /** @type {Record<string, unknown>} */
  const input = {
    capability: 'net',
    target: 'api.example.com:443',
    pluginId: 'demo-plugin',
    instanceEpoch: 3,
  };
  const snapshot = JSON.stringify(input);

  const request = validateCapabilityRequest(input);

  assert.equal(JSON.stringify(input), snapshot, 'caller input must stay byte-identical');
  assert.notEqual(request, input, 'the request must be an owned clone');
  assert.equal(Object.isFrozen(request), true);
  for (const value of Object.values(request)) {
    assert.equal(Object.isFrozen(value), true);
  }
  assert.throws(() => {
    request.capability = 'fs';
  }, TypeError);
});

test('schema failures and wire denials stay distinct, non-convertible membranes', () => {
  const failure = sdkFail('vfs operation.op', 'must be one of: read, write', 'nope');
  assert.ok(failure instanceof SchemaError);
  assert.equal(failure.code, 'E_SCHEMA_INVALID');
  assert.equal(failure.stage, 'sdk');
  assert.equal(failure.membrane, 'schema-fail');
  assert.ok(failure.expected.length > 0);
  assert.ok(failure.actual.length > 0);

  const denial = wireDenial('E_CAP_DENIED', 'fs', 'scope is not approved', 'nope');
  assert.ok(denial instanceof SdkWireError);
  assert.ok(!(denial instanceof SchemaError));
  assert.equal(denial.code, 'E_CAP_DENIED');
  assert.equal(denial.membrane, 'wire-fail');
  assert.notEqual(failure.membrane, denial.membrane);
});

test('SchemaError structurally rejects wire codes', () => {
  // Deliberate type-level violation, cast through unknown: a wire code is not a
  // SchemaErrorCode, and the constructor must reject it at runtime.
  const wireCode = /** @type {import('../../src/membrane/schema-error.mjs').SchemaErrorCode} */ (
    /** @type {unknown} */ ('E_CAP_DENIED')
  );
  assert.throws(() => new SchemaError(wireCode, 'sdk', 'x', 'y'), TypeError);
});
