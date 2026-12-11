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
 * - `node:net` may appear only as `import { isIP } from 'node:net'` in the two
 *   DNS-host validators (`capability-request.mjs`, `fetch-proxy.mjs`), mirroring the
 *   manifest schema: `isIP` is a pure string classifier, not a socket API. Every other
 *   `node:net` occurrence, and every socket-capable form (`createConnection(`,
 *   `createServer(`, `new WebSocket`, `new XMLHttpRequest`), is forbidden, so only the
 *   single-identifier import can ever satisfy this exception.
 * - `fetch(` is not substring-checked: the validator name `validateFetchRequest` and
 *   payload text legitimately contain that word shape. Actual egress capability is
 *   guarded instead by the absence of the network modules and the socket call forms.
 *   A word-boundary, case-sensitive `\bfetch\s*\(` pattern only matches a real call.
 *
 * `node:crypto` is deliberately absent from the forbidden list: request-ID generation
 * is allowed to use it (`docs/guest-sdk-core.md` §2); it is currently unreferenced by
 * the SDK sources.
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
import { SdkWireError, wireDenial } from '../../src/membrane/sdk/errors.mjs';
import {
  assertEgressAllowed,
  cloneSdkJsonValue,
  validateFetchRequest,
  validateFetchResponse,
} from '../../src/membrane/sdk/fetch-proxy.mjs';
import { assertKvBudgetAllowed, validateKvOperation } from '../../src/membrane/sdk/kv-schema.mjs';
import { validateToolRegistrationBatch } from '../../src/membrane/sdk/tool-register.mjs';
import { assertUiFrameQuotas, validateUiFrame } from '../../src/membrane/sdk/ui-frame.mjs';
import { assertVfsScopeAllowed, validateVfsOperation } from '../../src/membrane/sdk/vfs-schema.mjs';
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
  '../../src/membrane/sdk/kv-schema.mjs',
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
  ['tool-register.mjs', { validateToolRegistrationBatch }],
  ['ui-frame.mjs', { assertUiFrameQuotas, validateUiFrame }],
  ['vfs-schema.mjs', { assertVfsScopeAllowed, validateVfsOperation }],
]);

/** The exact `sdkFail` import every validator file must carry. */
const SDK_FAIL_IMPORT = /^import\s*\{[^}]*\bsdkFail\b[^}]*\}\s*from\s*'\.\.\/schema-error\.mjs';$/m;

/**
 * The only permitted shape of a `node:net` reference: a named import of the pure
 * `isIP` classifier, and only in the DNS-host validators.
 */
const ISIP_IMPORT = /^import\s*\{\s*isIP\s*\}\s*from\s*'node:net';$/m;
const NODE_NET_ISIP_FILES = new Set(['capability-request.mjs', 'fetch-proxy.mjs']);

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

test('node:net appears only as the pure isIP import in the DNS-host validators', () => {
  for (const file of SDK_SOURCE_FILES) {
    const name = basename(file);
    const source = stripComments(read(file));
    const occurrences = source.match(/node:net/g) ?? [];

    if (NODE_NET_ISIP_FILES.has(name)) {
      assert.equal(occurrences.length, 1, `${name} must reference node:net exactly once`);
      assert.match(
        source,
        ISIP_IMPORT,
        `${name} may import only isIP from node:net, never a socket API`,
      );
    } else {
      assert.equal(occurrences.length, 0, `${name} must not reference node:net`);
    }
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
