import {
  isAllDecimalDigitLabels,
  isIpHost,
  isNumericIpv4Host,
  matchesDnsHostPattern,
} from '../dns-host.mjs';
import { isWindowsDeviceSegment } from '../windows-paths.mjs';
import { SchemaError, schemaFail } from '../schema-error.mjs';
import { parseStrictJson } from '../json/strict-json.mjs';
import { SECRET_HEADER_NAME_PATTERN, SECRET_REF_PATTERN } from '../secret-reference.mjs';
import {
  canonicalJsonStringify,
  cloneJsonValue,
  computeDigest,
  deepFreeze,
  isPlainObject,
} from './canonical-json.mjs';

/**
 * @typedef {'manifest' | 'lockfile' | 'rpc'} ValidationStage
 * @typedef {Object} ValidatedManifest
 * @property {string} schema
 * @property {string} pluginId
 * @property {string} version
 * @property {number} tier
 * @property {string} entry
 * @property {string} entrySha256
 * @property {Record<string, string>} hostContracts
 * @property {Record<string, unknown>} capabilities
 * @typedef {Object} ValidatedLockEntry
 * @property {string} pluginId
 * @property {string} version
 * @property {number} tier
 * @property {string} entrySha256
 * @property {string} manifestSha256
 * @property {string} capabilitiesSha256
 * @property {Record<string, string>} hostContracts
 * @property {string} approvalId
 */

export const MANIFEST_SCHEMA_VERSION = 'membrane.v1';

const PRERELEASE_SOURCE =
  '(?:0|[1-9]\\d*|\\d*[A-Za-z-][0-9A-Za-z-]*)(?:\\.(?:0|[1-9]\\d*|\\d*[A-Za-z-][0-9A-Za-z-]*))*';
const SEMVER_PATTERN = new RegExp(
  `^(0|[1-9]\\d*)\\.(0|[1-9]\\d*)\\.(0|[1-9]\\d*)(?:-(${PRERELEASE_SOURCE}))?(?:\\+([0-9A-Za-z-]+(?:\\.[0-9A-Za-z-]+)*))?$`,
);
const HOST_CONTRACT_RANGE_PATTERN = new RegExp(
  `^(\\^|~|>=)?(0|[1-9]\\d*)\\.(0|[1-9]\\d*)\\.(0|[1-9]\\d*)(?:-(${PRERELEASE_SOURCE}))?$`,
);
const IDENTIFIER_PATTERN = /^[a-z][a-z0-9-]{0,62}$/;
const ENTRY_PATTERN = /^(?:[A-Za-z0-9._-]+\/)*[A-Za-z0-9._-]+\.(?:mjs|cjs)$/;
const TOOL_NAME_PATTERN = /^[a-z][a-z0-9_]{0,63}$/;
const SHA256_PATTERN = /^[0-9a-f]{64}$/;
// Canonical decimal port spellings only: no leading zero, no zero value. `0443`, `00`,
// and `0` are rejected rather than normalized to a canonical spelling.
const PORT_PATTERN = /^[1-9][0-9]{0,4}$/;

/**
 * Detect C0 control characters without a control-character regular expression, which the
 * lint configuration forbids.
 *
 * @param {string} value
 * @returns {boolean}
 */
function hasControlCharacters(value) {
  for (let index = 0; index < value.length; index += 1) {
    if (value.charCodeAt(index) <= 0x1f) {
      return true;
    }
  }
  return false;
}

const TOP_LEVEL_KEYS = new Set([
  'schema',
  'pluginId',
  'version',
  'tier',
  'entry',
  'entrySha256',
  'hostContracts',
  'capabilities',
]);
const REQUIRED_MANIFEST_KEYS = new Set([
  'schema',
  'pluginId',
  'version',
  'tier',
  'entry',
  'entrySha256',
  'hostContracts',
]);
const HOST_CONTRACT_KEYS = new Set(['piExtensionApi', 'dshStd']);
const TIER_VALUES = new Set([0, 1, 2]);
const CAPABILITY_GROUPS = new Set(['tools', 'hooks', 'ui', 'fs', 'net', 'secrets', 'kv', 'limits']);
const TOOLS_KEYS = new Set(['register', 'allowOverrideBuiltins']);
const HOOKS_KEYS = new Set(['subscribe', 'canMutateToolArgs', 'canBlockToolCall']);
const HOOK_TYPES = new Set([
  'session_start',
  'session_end',
  'tool_call',
  'tool_result',
  'install',
  'unload',
]);
const UI_KEYS = new Set(['slots', 'maxFrameBytes', 'maxHz']);
const UI_SLOTS = new Set(['statusline', 'widget', 'panel', 'notification']);
const FS_KEYS = new Set(['read', 'write']);
const FS_SCOPE_TOKENS = new Set(['$WORKSPACE', '$STATE']);
const NET_KEYS = new Set(['egress', 'allowPrivateIps']);
const SECRETS_KEYS = new Set(['proxyHeaders']);
const SECRET_HEADER_KEYS = new Set(['host', 'header', 'secretRef']);
const KV_KEYS = new Set(['maxBytes']);
const LIMITS_KEYS = new Set([
  'memoryBytes',
  'initTimeoutMs',
  'callTimeoutMs',
  'fuelPerCall',
  'maxInflightHostCalls',
]);
const LIMITS_BOUNDS = new Map([
  ['memoryBytes', { min: 1, max: 536870912 }],
  ['initTimeoutMs', { min: 1, max: 10000 }],
  ['callTimeoutMs', { min: 1, max: 60000 }],
  ['fuelPerCall', { min: 1, max: 1000000000 }],
  ['maxInflightHostCalls', { min: 1, max: 64 }],
]);
const RESERVED_TOOL_NAMES = new Set(['host', 'membrane', 'system', 'admin']);

/**
 * @param {unknown} value
 * @param {string} field
 * @param {ValidationStage} stage
 * @returns {Record<string, unknown>}
 */
function readRecord(value, field, stage) {
  if (!isPlainObject(value)) {
    throw schemaFail(stage, field, 'must be a plain object', value);
  }
  try {
    return /** @type {Record<string, unknown>} */ (cloneJsonValue(value, stage));
  } catch (error) {
    if (error instanceof SchemaError) {
      throw schemaFail(stage, field, 'must contain only strict plain JSON data', error.actual);
    }
    throw error;
  }
}

/**
 * @param {Record<string, unknown>} record
 * @param {Set<string>} allowedKeys
 * @param {string} field
 * @param {ValidationStage} stage
 */
function checkClosedKeys(record, allowedKeys, field, stage) {
  for (const key of Object.keys(record)) {
    if (!allowedKeys.has(key)) {
      throw schemaFail(stage, `${field}.${key}`, 'is not a permitted field', key);
    }
  }
}

/**
 * @param {Record<string, unknown>} record
 * @param {Set<string>} requiredKeys
 * @param {string} field
 * @param {ValidationStage} stage
 */
function checkRequiredKeys(record, requiredKeys, field, stage) {
  for (const key of requiredKeys) {
    if (!(key in record)) {
      throw schemaFail(stage, `${field}.${key}`, 'is required', undefined);
    }
  }
}

/**
 * @param {unknown} value
 * @param {string} field
 * @param {RegExp} pattern
 * @param {string} expectation
 * @param {ValidationStage} stage
 * @returns {string}
 */
function readPattern(value, field, pattern, expectation, stage) {
  if (typeof value !== 'string' || !pattern.test(value)) {
    throw schemaFail(stage, field, expectation, value);
  }
  return value;
}

/**
 * @param {unknown} value
 * @param {string} field
 * @param {number} min
 * @param {number} max
 * @param {ValidationStage} stage
 * @returns {number}
 */
function readBoundedInteger(value, field, min, max, stage) {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < min || value > max) {
    throw schemaFail(stage, field, `must be an integer in [${min}, ${max}]`, value);
  }
  return value;
}

/**
 * @param {unknown} value
 * @param {string} field
 * @param {boolean} allowed
 * @param {ValidationStage} stage
 * @returns {boolean}
 */
function readBooleanExactly(value, field, allowed, stage) {
  if (typeof value !== 'boolean' || value !== allowed) {
    throw schemaFail(stage, field, `must be exactly ${allowed}`, value);
  }
  return value;
}

/**
 * @param {unknown} value
 * @param {string} field
 * @param {ValidationStage} stage
 * @returns {string[]}
 */
function readUniqueStringArray(value, field, stage) {
  if (!Array.isArray(value)) {
    throw schemaFail(stage, field, 'must be an array of strings', value);
  }
  const entries = /** @type {string[]} */ ([]);
  const seen = new Set();
  for (const item of value) {
    if (typeof item !== 'string') {
      throw schemaFail(stage, field, 'must contain only strings', item);
    }
    if (seen.has(item)) {
      throw schemaFail(stage, field, 'must not contain duplicate entries', item);
    }
    seen.add(item);
    entries.push(item);
  }
  return entries;
}

/**
 * @param {unknown} value
 * @param {string} field
 * @param {Set<string>} allowed
 * @param {ValidationStage} stage
 * @returns {string}
 */
function readEnumMember(value, field, allowed, stage) {
  if (typeof value !== 'string' || !allowed.has(value)) {
    throw schemaFail(stage, field, `must be one of: ${[...allowed].join(', ')}`, value);
  }
  return value;
}

/**
 * @param {unknown} value
 * @param {string} field
 * @param {ValidationStage} stage
 * @returns {string}
 */
export function validateIdentifier(value, field, stage) {
  const identifier = readPattern(
    value,
    field,
    IDENTIFIER_PATTERN,
    'must be a lowercase ASCII identifier of 1-63 characters',
    stage,
  );
  if (identifier.endsWith('-')) {
    throw schemaFail(stage, field, 'must not end with a hyphen', identifier);
  }
  return identifier;
}

/**
 * @param {unknown} value
 * @param {string} field
 * @param {ValidationStage} stage
 * @returns {string}
 */
export function validateStrictSemver(value, field, stage) {
  return readPattern(value, field, SEMVER_PATTERN, 'must be a strict semver version', stage);
}

/**
 * @param {unknown} value
 * @param {string} field
 * @param {ValidationStage} stage
 * @returns {string}
 */
export function validateSha256Literal(value, field, stage) {
  return readPattern(value, field, SHA256_PATTERN, 'must be a lowercase SHA-256 hex digest', stage);
}

/**
 * Validate a lowercase DNS host name against the shared grammar in
 * `src/membrane/dns-host.mjs`, so the manifest and the guest SDK egress grammar stay
 * one rule rather than two copies that can drift apart. IPv4 and IPv6 literals are
 * rejected through the shared `isIpHost` classifier, and hosts whose labels are all
 * decimal digits are rejected as IP literals in malformed form or malformed numeric
 * candidates. The source string is returned unchanged on success: no lowercasing,
 * trimming, or other normalization.
 *
 * @param {unknown} value
 * @param {string} field
 * @param {boolean} requireDot
 * @param {ValidationStage} stage
 * @returns {string}
 */
export function validateDnsHost(value, field, requireDot, stage) {
  if (typeof value !== 'string' || !matchesDnsHostPattern(value)) {
    throw schemaFail(stage, field, 'must be a lowercase DNS host name', value);
  }
  const host = value;
  if (isIpHost(host)) {
    throw schemaFail(stage, field, 'must be a DNS host name, not an IP literal', host);
  }
  if (isNumericIpv4Host(host)) {
    throw schemaFail(
      stage,
      field,
      'must be a DNS host name, not a numeric IPv4 literal in any URL spelling',
      host,
    );
  }
  if (isAllDecimalDigitLabels(host)) {
    throw schemaFail(
      stage,
      field,
      'must be a DNS host name, not a numeric IP literal in malformed form',
      host,
    );
  }
  if (requireDot && !host.includes('.')) {
    throw schemaFail(stage, field, 'must be a fully qualified host name containing a dot', host);
  }
  return host;
}

/**
 * @param {unknown} value
 * @param {string} field
 * @param {ValidationStage} stage
 * @returns {string}
 */
function validateHostContractRange(value, field, stage) {
  if (typeof value !== 'string' || !HOST_CONTRACT_RANGE_PATTERN.test(value)) {
    throw schemaFail(stage, field, 'must be a supported semver range (exact, ^, ~, or >=)', value);
  }
  const match = HOST_CONTRACT_RANGE_PATTERN.exec(value);
  if (match === null) {
    throw schemaFail(stage, field, 'must be a supported semver range', value);
  }
  // A non-participating optional group reads as undefined, not empty string: an absent
  // operator with a prerelease is the valid exact-pin case, not an operator combination.
  const operator = match[1];
  const prerelease = match[5];
  if (operator !== undefined && prerelease !== undefined) {
    throw schemaFail(stage, field, 'must not combine an operator with a prerelease', value);
  }
  return value;
}

/**
 * Validate a host contract map. Shared by manifest and lockfile validation so both stages
 * enforce the same key set and range grammar.
 *
 * @param {unknown} value
 * @param {ValidationStage} stage
 * @returns {Record<string, string>}
 */
export function validateHostContracts(value, stage) {
  const record = readRecord(value, 'hostContracts', stage);
  checkClosedKeys(record, HOST_CONTRACT_KEYS, 'hostContracts', stage);
  if (Object.keys(record).length === 0) {
    throw schemaFail(stage, 'hostContracts', 'must declare at least one host contract', record);
  }
  /** @type {Record<string, string>} */
  const hostContracts = {};
  for (const key of HOST_CONTRACT_KEYS) {
    if (record[key] !== undefined) {
      hostContracts[key] = validateHostContractRange(record[key], `hostContracts.${key}`, stage);
    }
  }
  return hostContracts;
}

/**
 * @param {unknown} value
 * @param {ValidationStage} stage
 * @returns {string}
 */
function validateSchemaVersion(value, stage) {
  if (value !== MANIFEST_SCHEMA_VERSION) {
    throw schemaFail(stage, 'schema', `must be exactly "${MANIFEST_SCHEMA_VERSION}"`, value);
  }
  return MANIFEST_SCHEMA_VERSION;
}

/**
 * @param {unknown} value
 * @param {ValidationStage} stage
 * @returns {number}
 */
/**
 * Validate a tier value: the integer 0, 1, or 2.
 *
 * @param {unknown} value
 * @param {string} field
 * @param {ValidationStage} stage
 * @returns {number}
 */
export function validateTier(value, field, stage) {
  if (typeof value !== 'number' || !TIER_VALUES.has(value)) {
    throw schemaFail(stage, field, 'must be one of: 0, 1, 2', value);
  }
  return value;
}

/**
 * @param {unknown} value
 * @param {ValidationStage} stage
 * @returns {string}
 */
function validateEntryPath(value, stage) {
  const entry = readPattern(
    value,
    'entry',
    ENTRY_PATTERN,
    'must be a relative POSIX path ending in .mjs or .cjs',
    stage,
  );
  if (hasControlCharacters(entry)) {
    throw schemaFail(stage, 'entry', 'must not contain control characters', entry);
  }
  for (const segment of entry.split('/')) {
    if (segment === '' || segment === '.' || segment === '..') {
      throw schemaFail(
        stage,
        'entry',
        'must not contain empty, current, or parent segments',
        entry,
      );
    }
    if (segment.endsWith('.') || isWindowsDeviceSegment(segment)) {
      throw schemaFail(
        stage,
        'entry',
        'must not contain a trailing-dot or Windows device-name segment',
        entry,
      );
    }
  }
  return entry;
}

/**
 * @param {unknown} value
 * @param {ValidationStage} stage
 * @returns {Record<string, unknown>}
 */
function validateTools(value, stage) {
  const field = 'capabilities.tools';
  const record = readRecord(value, field, stage);
  checkClosedKeys(record, TOOLS_KEYS, field, stage);
  /** @type {Record<string, unknown>} */
  const tools = {};
  if (record.register !== undefined) {
    const names = readUniqueStringArray(record.register, `${field}.register`, stage);
    const register = /** @type {string[]} */ ([]);
    for (const name of names) {
      if (!TOOL_NAME_PATTERN.test(name)) {
        throw schemaFail(stage, `${field}.register entry`, 'must be a lowercase tool name', name);
      }
      if (RESERVED_TOOL_NAMES.has(name)) {
        throw schemaFail(
          stage,
          `${field}.register entry`,
          'must not use a reserved tool name',
          name,
        );
      }
      register.push(name);
    }
    tools.register = register;
  }
  if (record.allowOverrideBuiltins !== undefined) {
    tools.allowOverrideBuiltins = readBooleanExactly(
      record.allowOverrideBuiltins,
      `${field}.allowOverrideBuiltins`,
      false,
      stage,
    );
  }
  return tools;
}

/**
 * @param {unknown} value
 * @param {ValidationStage} stage
 * @returns {Record<string, unknown>}
 */
function validateHooks(value, stage) {
  const field = 'capabilities.hooks';
  const record = readRecord(value, field, stage);
  checkClosedKeys(record, HOOKS_KEYS, field, stage);
  /** @type {Record<string, unknown>} */
  const hooks = {};
  if (record.subscribe !== undefined) {
    const events = readUniqueStringArray(record.subscribe, `${field}.subscribe`, stage);
    const subscribe = /** @type {string[]} */ ([]);
    for (const event of events) {
      subscribe.push(readEnumMember(event, `${field}.subscribe entry`, HOOK_TYPES, stage));
    }
    hooks.subscribe = subscribe;
  }
  if (record.canMutateToolArgs !== undefined) {
    hooks.canMutateToolArgs = readBooleanExactly(
      record.canMutateToolArgs,
      `${field}.canMutateToolArgs`,
      false,
      stage,
    );
  }
  if (record.canBlockToolCall !== undefined) {
    if (typeof record.canBlockToolCall !== 'boolean') {
      throw schemaFail(
        stage,
        `${field}.canBlockToolCall`,
        'must be a boolean',
        record.canBlockToolCall,
      );
    }
    hooks.canBlockToolCall = record.canBlockToolCall;
  }
  return hooks;
}

/**
 * @param {unknown} value
 * @param {ValidationStage} stage
 * @returns {Record<string, unknown>}
 */
function validateUi(value, stage) {
  const field = 'capabilities.ui';
  const record = readRecord(value, field, stage);
  checkClosedKeys(record, UI_KEYS, field, stage);
  checkRequiredKeys(record, new Set(['maxFrameBytes', 'maxHz']), field, stage);
  /** @type {Record<string, unknown>} */
  const ui = {
    maxFrameBytes: readBoundedInteger(
      record.maxFrameBytes,
      `${field}.maxFrameBytes`,
      1,
      65536,
      stage,
    ),
    maxHz: readBoundedInteger(record.maxHz, `${field}.maxHz`, 1, 10, stage),
  };
  if (record.slots !== undefined) {
    const slots = readUniqueStringArray(record.slots, `${field}.slots`, stage);
    const validatedSlots = /** @type {string[]} */ ([]);
    for (const slot of slots) {
      validatedSlots.push(readEnumMember(slot, `${field}.slots entry`, UI_SLOTS, stage));
    }
    ui.slots = validatedSlots;
  }
  return ui;
}

/**
 * @param {unknown} value
 * @param {ValidationStage} stage
 * @returns {Record<string, unknown>}
 */
function validateFs(value, stage) {
  const field = 'capabilities.fs';
  const record = readRecord(value, field, stage);
  checkClosedKeys(record, FS_KEYS, field, stage);
  /** @type {Record<string, unknown>} */
  const fs = {};
  for (const key of ['read', 'write']) {
    if (record[key] !== undefined) {
      const scopes = readUniqueStringArray(record[key], `${field}.${key}`, stage);
      const validatedScopes = /** @type {string[]} */ ([]);
      for (const scope of scopes) {
        validatedScopes.push(
          readEnumMember(scope, `${field}.${key} entry`, FS_SCOPE_TOKENS, stage),
        );
      }
      fs[key] = validatedScopes;
    }
  }
  return fs;
}

/**
 * Validate one `host:port` egress entry. Ports must be canonical decimal spellings in
 * `1..65535`; noncanonical forms such as `0443`, `00`, and `0` are rejected rather than
 * normalized. The source text is returned unchanged on success: a valid entry is
 * preserved exactly, never reconstructed.
 *
 * @param {unknown} value
 * @param {string} field
 * @param {ValidationStage} stage
 * @returns {string}
 */
function validateEgressEntry(value, field, stage) {
  if (typeof value !== 'string') {
    throw schemaFail(stage, field, 'must be a host:port string', value);
  }
  const separator = value.lastIndexOf(':');
  if (separator <= 0 || separator === value.length - 1) {
    throw schemaFail(stage, field, 'must be in host:port form', value);
  }
  validateDnsHost(value.slice(0, separator), `${field} host`, true, stage);
  const portText = value.slice(separator + 1);
  if (!PORT_PATTERN.test(portText)) {
    throw schemaFail(stage, field, `port must be an integer in [1, 65535]`, value);
  }
  const port = Number(portText);
  if (port < 1 || port > 65535) {
    throw schemaFail(stage, field, `port must be an integer in [1, 65535]`, value);
  }
  return value;
}

/**
 * @param {unknown} value
 * @param {ValidationStage} stage
 * @returns {Record<string, unknown>}
 */
function validateNet(value, stage) {
  const field = 'capabilities.net';
  const record = readRecord(value, field, stage);
  checkClosedKeys(record, NET_KEYS, field, stage);
  /** @type {Record<string, unknown>} */
  const net = {};
  if (record.egress !== undefined) {
    const egress = readUniqueStringArray(record.egress, `${field}.egress`, stage);
    const validatedEgress = /** @type {string[]} */ ([]);
    for (const entry of egress) {
      validatedEgress.push(validateEgressEntry(entry, `${field}.egress entry`, stage));
    }
    net.egress = validatedEgress;
  }
  if (record.allowPrivateIps !== undefined) {
    net.allowPrivateIps = readBooleanExactly(
      record.allowPrivateIps,
      `${field}.allowPrivateIps`,
      false,
      stage,
    );
  }
  return net;
}

/**
 * @param {unknown} value
 * @param {ValidationStage} stage
 * @returns {Record<string, unknown>[]}
 */
function validateSecretHeaders(value, stage) {
  const field = 'capabilities.secrets.proxyHeaders';
  if (!Array.isArray(value)) {
    throw schemaFail(stage, field, 'must be an array of proxy header entries', value);
  }
  const headers = /** @type {Record<string, unknown>[]} */ ([]);
  const seen = new Set();
  for (const entry of value) {
    const record = readRecord(entry, `${field} entry`, stage);
    checkClosedKeys(record, SECRET_HEADER_KEYS, `${field} entry`, stage);
    checkRequiredKeys(record, SECRET_HEADER_KEYS, `${field} entry`, stage);
    const host = validateDnsHost(record.host, `${field} entry host`, true, stage);
    const headerName = readPattern(
      record.header,
      `${field} entry header`,
      SECRET_HEADER_NAME_PATTERN,
      'must be a header name of 1-64 header-name characters',
      stage,
    );
    const secretRef = readPattern(
      record.secretRef,
      `${field} entry secretRef`,
      SECRET_REF_PATTERN,
      'must be an uppercase symbolic secret reference',
      stage,
    );
    const pairKey = `${host}|${headerName.toLowerCase()}`;
    if (seen.has(pairKey)) {
      throw schemaFail(stage, field, 'must not repeat a host and header pair', entry);
    }
    seen.add(pairKey);
    headers.push({ host, header: headerName, secretRef });
  }
  return headers;
}

/**
 * @param {unknown} value
 * @param {ValidationStage} stage
 * @returns {Record<string, unknown>}
 */
function validateSecrets(value, stage) {
  const field = 'capabilities.secrets';
  const record = readRecord(value, field, stage);
  checkClosedKeys(record, SECRETS_KEYS, field, stage);
  /** @type {Record<string, unknown>} */
  const secrets = {};
  if (record.proxyHeaders !== undefined) {
    secrets.proxyHeaders = validateSecretHeaders(record.proxyHeaders, stage);
  }
  return secrets;
}

/**
 * @param {unknown} value
 * @param {ValidationStage} stage
 * @returns {Record<string, unknown>}
 */
function validateKv(value, stage) {
  const field = 'capabilities.kv';
  const record = readRecord(value, field, stage);
  checkClosedKeys(record, KV_KEYS, field, stage);
  checkRequiredKeys(record, KV_KEYS, field, stage);
  return {
    maxBytes: readBoundedInteger(record.maxBytes, `${field}.maxBytes`, 1, 16777216, stage),
  };
}

/**
 * @param {unknown} value
 * @param {ValidationStage} stage
 * @returns {Record<string, unknown>}
 */
function validateLimits(value, stage) {
  const field = 'capabilities.limits';
  const record = readRecord(value, field, stage);
  checkClosedKeys(record, LIMITS_KEYS, field, stage);
  checkRequiredKeys(record, LIMITS_KEYS, field, stage);
  /** @type {Record<string, unknown>} */
  const limits = {};
  for (const [key, bounds] of LIMITS_BOUNDS) {
    limits[key] = readBoundedInteger(record[key], `${field}.${key}`, bounds.min, bounds.max, stage);
  }
  return limits;
}

/**
 * Validate a capabilities value. An absent value is an empty grant set; an empty object is
 * the same. Unknown groups are rejected, never ignored.
 *
 * @param {unknown} value
 * @param {ValidationStage} stage
 * @returns {Record<string, unknown>}
 */
export function validateCapabilities(value, stage = 'manifest') {
  if (value === undefined) {
    return {};
  }
  const record = readRecord(value, 'capabilities', stage);
  checkClosedKeys(record, CAPABILITY_GROUPS, 'capabilities', stage);
  /** @type {Record<string, unknown>} */
  const capabilities = {};
  if (record.tools !== undefined) {
    capabilities.tools = validateTools(record.tools, stage);
  }
  if (record.hooks !== undefined) {
    capabilities.hooks = validateHooks(record.hooks, stage);
  }
  if (record.ui !== undefined) {
    capabilities.ui = validateUi(record.ui, stage);
  }
  if (record.fs !== undefined) {
    capabilities.fs = validateFs(record.fs, stage);
  }
  if (record.net !== undefined) {
    capabilities.net = validateNet(record.net, stage);
  }
  if (record.secrets !== undefined) {
    capabilities.secrets = validateSecrets(record.secrets, stage);
  }
  if (record.kv !== undefined) {
    capabilities.kv = validateKv(record.kv, stage);
  }
  if (record.limits !== undefined) {
    capabilities.limits = validateLimits(record.limits, stage);
  }
  return capabilities;
}

/**
 * Validate a capability manifest. Returns a deeply frozen clone in canonical field order.
 * Unknown fields, implicit capability expansion, and repaired input never occur.
 *
 * @param {unknown} value
 * @returns {ValidatedManifest}
 */
export function validateManifest(value) {
  const input = readRecord(value, 'manifest', 'manifest');
  checkClosedKeys(input, TOP_LEVEL_KEYS, 'manifest', 'manifest');
  checkRequiredKeys(input, REQUIRED_MANIFEST_KEYS, 'manifest', 'manifest');

  /** @type {ValidatedManifest} */
  const manifest = {
    schema: validateSchemaVersion(input.schema, 'manifest'),
    pluginId: validateIdentifier(input.pluginId, 'pluginId', 'manifest'),
    version: validateStrictSemver(input.version, 'version', 'manifest'),
    tier: validateTier(input.tier, 'tier', 'manifest'),
    entry: validateEntryPath(input.entry, 'manifest'),
    entrySha256: validateSha256Literal(input.entrySha256, 'entrySha256', 'manifest'),
    hostContracts: validateHostContracts(input.hostContracts, 'manifest'),
    capabilities: validateCapabilities(input.capabilities, 'manifest'),
  };

  return /** @type {ValidatedManifest} */ (deepFreeze(manifest));
}

/**
 * Lowercase SHA-256 digest of the canonical manifest bytes.
 *
 * @param {unknown} value
 * @returns {string}
 */
export function computeManifestDigest(value) {
  const manifest = validateManifest(value);
  return computeDigest(canonicalJsonStringify(manifest, 'manifest'));
}

/**
 * Lowercase SHA-256 digest of the canonical capability object bytes. An absent capabilities
 * value hashes the empty grant set.
 *
 * @param {unknown} value
 * @returns {string}
 */
export function computeCapabilitiesDigest(value) {
  const capabilities = validateCapabilities(value, 'manifest');
  return computeDigest(canonicalJsonStringify(capabilities, 'manifest'));
}

/**
 * Parse one manifest JSON text with strict duplicate-key rejection. Parsing happens before
 * schema validation; the caller must still call `validateManifest` on the parsed value.
 *
 * @param {string} text
 * @returns {import('../json/strict-json.mjs').StrictJsonValue}
 */
export function parseManifestJson(text) {
  return parseStrictJson(text, 'manifest');
}
