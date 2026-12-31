/**
 * Trusted adapter import-closure verification.
 *
 * The wrapper owns a manifest covering every JavaScript module the adapter can load,
 * including the QuickJS worker referenced through `new URL(..., import.meta.url)`. Before
 * launch it re-reads the actual relative import closure, requires an exact path match, and
 * verifies every file digest plus the manifest's canonical bundle digest.
 *
 * Module discovery is literal-only: static `import`/`export from`, one-literal-string
 * `import(...)`, and the `new URL('literal', import.meta.url)` asset idiom. A `new URL`
 * whose first argument is not a string literal (and whose base is not `import.meta.url`)
 * is not a module reference and is admitted — HTTP and filesystem URL parsing legitimately
 * occurs inside the closure (ADR 0008). A non-literal first argument with an
 * `import.meta.url` base, a string literal outside the complete asset idiom, `require`,
 * and `createRequire` all fail closed.
 *
 * This is a file-integrity boundary, not a hermetic distribution or TOCTOU proof. Package
 * dependencies remain pinned by the lockfile and runtime digests.
 */

import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, isAbsolute, relative, resolve } from 'node:path';

import { scanJavaScriptSource, ScanAmbiguityError } from '../membrane/audit/js-scan.mjs';
import { parseStrictJson } from '../membrane/json/strict-json.mjs';
import { canonicalJsonStringify } from '../membrane/manifest/canonical-json.mjs';
import { describeJsonValue, SchemaError } from '../membrane/schema-error.mjs';

export const ADAPTER_BUNDLE_SCHEMA = 'membrane.adapter-bundle.v1';

const SHA256_PATTERN = /^[0-9a-f]{64}$/;

/**
 * @param {unknown} value
 * @param {string} field
 * @param {string} expected
 * @returns {string}
 */
function readExactString(value, field, expected) {
  if (value !== expected) {
    throw new SchemaError(
      'E_SCHEMA_INVALID',
      'manifest',
      `${field} must equal ${expected}`,
      describeJsonValue(value),
    );
  }
  return expected;
}

/**
 * @param {unknown} value
 * @param {string} field
 * @returns {string}
 */
function readRelativeModulePath(value, field) {
  if (typeof value !== 'string' || value.length === 0) {
    throw new SchemaError(
      'E_SCHEMA_INVALID',
      'manifest',
      `${field} must be a relative path`,
      describeJsonValue(value),
    );
  }
  if (
    isAbsolute(value) ||
    value.includes('\\') ||
    value.split('/').some((segment) => segment === '..' || segment === '.') ||
    !value.endsWith('.mjs')
  ) {
    throw new SchemaError(
      'E_SCHEMA_INVALID',
      'manifest',
      `${field} must be a normalized relative .mjs path inside the repository`,
      describeJsonValue(value),
    );
  }
  return value;
}

/**
 * @param {unknown} value
 * @param {string} field
 * @returns {string}
 */
function readDigest(value, field) {
  if (typeof value !== 'string' || !SHA256_PATTERN.test(value)) {
    throw new SchemaError(
      'E_SCHEMA_INVALID',
      'manifest',
      `${field} must be a lowercase SHA-256 digest`,
      describeJsonValue(value),
    );
  }
  return value;
}

/**
 * @param {string} path
 * @returns {string}
 */
function sha256File(path) {
  return createHash('sha256').update(readFileSync(path)).digest('hex');
}

/**
 * @param {string} expectation
 * @returns {never}
 */
function unsupportedModuleLoading(expectation) {
  throw new SchemaError(
    'E_SCHEMA_INVALID',
    'manifest',
    'adapter closure must use supported static module references',
    expectation,
  );
}

/**
 * @param {import('../membrane/audit/js-scan.mjs').ScanToken} token
 * @returns {string}
 */
function decodeStringToken(token) {
  const raw = token.value;
  let decoded = '';
  for (let index = 1; index < raw.length - 1; index += 1) {
    const char = raw[index];
    if (char !== '\\') {
      decoded += char;
      continue;
    }
    const escape = raw[index + 1];
    if (escape === undefined) {
      unsupportedModuleLoading('complete string escape in module specifier');
    }
    index += 1;
    switch (escape) {
      case 'n':
        decoded += '\n';
        break;
      case 'r':
        decoded += '\r';
        break;
      case 't':
        decoded += '\t';
        break;
      case 'b':
        decoded += '\b';
        break;
      case 'f':
        decoded += '\f';
        break;
      case 'v':
        decoded += '\v';
        break;
      case '0':
        decoded += '\0';
        break;
      case '\n':
        break;
      case '\r':
        if (raw[index + 1] === '\n') index += 1;
        break;
      case 'x': {
        const hex = raw.slice(index + 1, index + 3);
        if (!/^[0-9a-fA-F]{2}$/.test(hex)) {
          unsupportedModuleLoading('complete hexadecimal escape in module specifier');
        }
        decoded += String.fromCharCode(Number.parseInt(hex, 16));
        index += 2;
        break;
      }
      case 'u': {
        if (raw[index + 1] === '{') {
          const close = raw.indexOf('}', index + 2);
          const hex = close === -1 ? '' : raw.slice(index + 2, close);
          if (!/^[0-9a-fA-F]+$/.test(hex)) {
            unsupportedModuleLoading('complete unicode escape in module specifier');
          }
          const codePoint = Number.parseInt(hex, 16);
          if (codePoint > 0x10ffff) {
            unsupportedModuleLoading('in-range unicode escape in module specifier');
          }
          decoded += String.fromCodePoint(codePoint);
          index = close;
        } else {
          const hex = raw.slice(index + 1, index + 5);
          if (!/^[0-9a-fA-F]{4}$/.test(hex)) {
            unsupportedModuleLoading('complete unicode escape in module specifier');
          }
          decoded += String.fromCharCode(Number.parseInt(hex, 16));
          index += 4;
        }
        break;
      }
      default:
        decoded += escape;
        break;
    }
  }
  return decoded;
}

/**
 * Discover relative module specifiers from conservative scanner tokens. This
 * deliberately fails closed on dynamic or otherwise unrecognized module-loading
 * forms instead of letting generation and verification share a regex blind spot.
 *
 * @param {string} source
 * @returns {string[]}
 */
function relativeImportSpecifiers(source) {
  /** @type {import('../membrane/audit/js-scan.mjs').ScanToken[]} */
  let scanned;
  try {
    scanned = scanJavaScriptSource(source);
  } catch (error) {
    if (error instanceof ScanAmbiguityError) {
      throw new SchemaError(
        'E_SCHEMA_INVALID',
        'manifest',
        'adapter closure source must lex with the conservative scanner',
        error.message,
      );
    }
    throw error;
  }
  const tokens = scanned.filter((token) => token.type !== 'comment');
  /** @type {Set<string>} */
  const specifiers = new Set();

  /**
   * @param {number} index
   * @returns {import('../membrane/audit/js-scan.mjs').ScanToken | undefined}
   */
  const at = (index) => tokens[index];
  /**
   * @param {import('../membrane/audit/js-scan.mjs').ScanToken | undefined} token
   * @param {string} value
   * @returns {boolean}
   */
  const isIdentifier = (token, value) => token?.type === 'identifier' && token.value === value;
  /**
   * @param {import('../membrane/audit/js-scan.mjs').ScanToken | undefined} token
   * @param {string} value
   * @returns {boolean}
   */
  const isPunct = (token, value) => token?.type === 'punct' && token.value === value;
  /**
   * @param {import('../membrane/audit/js-scan.mjs').ScanToken} token
   */
  const addSpecifier = (token) => {
    const specifier = decodeStringToken(token);
    if (specifier.startsWith('.')) {
      specifiers.add(specifier);
    }
  };

  for (let index = 0; index < tokens.length; index += 1) {
    const token = tokens[index];
    if (token.type !== 'identifier') {
      continue;
    }

    if (
      (token.value === 'require' || token.value === 'createRequire') &&
      !isPunct(at(index - 1), '.')
    ) {
      unsupportedModuleLoading('adapter closure without require or createRequire');
    }

    if (token.value === 'import') {
      const next = at(index + 1);
      if (isPunct(next, '(')) {
        const argumentTokens = [];
        let depth = 1;
        let cursor = index + 2;
        for (; cursor < tokens.length; cursor += 1) {
          const argumentToken = tokens[cursor];
          if (isPunct(argumentToken, '(')) depth += 1;
          if (isPunct(argumentToken, ')')) {
            depth -= 1;
            if (depth === 0) break;
          }
          argumentTokens.push(argumentToken);
        }
        if (depth !== 0) {
          unsupportedModuleLoading('complete dynamic import expression');
        }
        const first = argumentTokens[0];
        const second = argumentTokens[1];
        if (first?.type !== 'string' || (argumentTokens.length !== 1 && !isPunct(second, ','))) {
          unsupportedModuleLoading('dynamic import with exactly one literal string specifier');
        }
        addSpecifier(/** @type {import('../membrane/audit/js-scan.mjs').ScanToken} */ (first));
        index = cursor;
        continue;
      }
      if (isPunct(next, '.')) {
        continue;
      }
      if (next?.type === 'string') {
        addSpecifier(next);
        continue;
      }
      for (let cursor = index + 1; cursor < tokens.length; cursor += 1) {
        const candidate = tokens[cursor];
        if (isPunct(candidate, ';')) break;
        if (candidate.type === 'string') break;
        if (isIdentifier(candidate, 'from')) {
          const specifier = at(cursor + 1);
          if (specifier?.type === 'string') addSpecifier(specifier);
          break;
        }
      }
      continue;
    }

    if (token.value === 'export') {
      for (let cursor = index + 1; cursor < tokens.length; cursor += 1) {
        const candidate = tokens[cursor];
        if (isPunct(candidate, ';') || candidate.type === 'string') break;
        if (isIdentifier(candidate, 'from')) {
          const specifier = at(cursor + 1);
          if (specifier?.type === 'string') addSpecifier(specifier);
          break;
        }
      }
      continue;
    }

    if (token.value === 'new' && isIdentifier(at(index + 1), 'URL')) {
      // ADR 0008: the adapter closure legitimately parses runtime URLs (the
      // guest-initiated net.fetch mediation chain), and `new URL` is not a
      // module reference. The asset discipline is unchanged: a string-literal
      // first argument must still be the complete `new URL('literal',
      // import.meta.url)` module-asset idiom, and a non-literal first argument
      // paired with an import.meta.url base still fails closed. Only a
      // `new URL` whose first argument is not a string literal (and whose base
      // is not import.meta.url) is admitted; it cannot statically name a
      // module. The import() and require scans remain the module-discovery
      // boundary in both cases.
      if (!isPunct(at(index + 2), '(')) {
        unsupportedModuleLoading('new URL with a parenthesized argument list');
      }
      // Split the argument list at top-level commas, tracking every nesting
      // frame (parentheses, brackets, braces, and template interpolations), so
      // a comma inside an object, array, regex, string, or template chunk can
      // never impersonate an argument boundary.
      /** @type {import('../membrane/audit/js-scan.mjs').ScanToken[][]} */
      const urlArgs = [[]];
      let urlDepth = 1;
      let urlCursor = index + 3;
      for (; urlCursor < tokens.length; urlCursor += 1) {
        const argumentToken = tokens[urlCursor];
        const opens =
          isPunct(argumentToken, '(') ||
          isPunct(argumentToken, '[') ||
          isPunct(argumentToken, '{') ||
          isPunct(argumentToken, '${');
        const closes =
          isPunct(argumentToken, ')') || isPunct(argumentToken, ']') || isPunct(argumentToken, '}');
        if (opens) {
          urlDepth += 1;
          urlArgs[urlArgs.length - 1].push(argumentToken);
          continue;
        }
        if (closes) {
          urlDepth -= 1;
          if (urlDepth === 0) {
            break;
          }
          urlArgs[urlArgs.length - 1].push(argumentToken);
          continue;
        }
        if (isPunct(argumentToken, ',') && urlDepth === 1) {
          urlArgs.push([]);
          continue;
        }
        urlArgs[urlArgs.length - 1].push(argumentToken);
      }
      if (urlDepth !== 0) {
        unsupportedModuleLoading('complete new URL expression');
      }
      /**
       * @param {import('../membrane/audit/js-scan.mjs').ScanToken[]} arg
       * @returns {boolean}
       */
      const isImportMetaUrlArg = (arg) =>
        arg.length === 5 &&
        isIdentifier(arg[0], 'import') &&
        isPunct(arg[1], '.') &&
        isIdentifier(arg[2], 'meta') &&
        isPunct(arg[3], '.') &&
        isIdentifier(arg[4], 'url');
      const firstArg = /** @type {import('../membrane/audit/js-scan.mjs').ScanToken[]} */ (
        urlArgs[0]
      );
      const secondArg = urlArgs[1];
      const firstIsStringLiteral = firstArg.length === 1 && firstArg[0]?.type === 'string';
      if (firstIsStringLiteral) {
        // A string-literal first argument keeps the exact asset rule: only the
        // complete `new URL('literal', import.meta.url)` module-asset idiom is
        // supported, and only its specifier enters the closure.
        if (urlArgs.length !== 2 || secondArg === undefined || !isImportMetaUrlArg(secondArg)) {
          unsupportedModuleLoading('new URL with a literal specifier and import.meta.url');
        }
        addSpecifier(firstArg[0]);
        continue;
      }
      // A `new URL` whose first argument is not a string literal cannot
      // statically name a module asset. A non-literal first argument with an
      // import.meta.url base still fails closed.
      if (urlArgs.length === 2 && secondArg !== undefined && isImportMetaUrlArg(secondArg)) {
        unsupportedModuleLoading('new URL with a literal specifier and import.meta.url');
      }
      // Otherwise it is HTTP/asset parsing, not a module reference; no
      // specifier enters the closure.
      continue;
    }
  }
  return [...specifiers];
}

/**
 * Resolve the exact relative module closure rooted at one adapter entrypoint. Imported
 * package dependencies and Node builtins are outside this file-integrity manifest.
 *
 * @param {string} entryPath absolute entrypoint path
 * @returns {string[]} absolute module paths, sorted
 */
export function discoverAdapterClosure(entryPath) {
  if (!isAbsolute(entryPath)) {
    throw new SchemaError(
      'E_SCHEMA_INVALID',
      'manifest',
      'adapter entrypoint must be an absolute path',
      entryPath,
    );
  }
  /** @type {Set<string>} */
  const visited = new Set();
  /** @type {string[]} */
  const pending = [entryPath];
  while (pending.length > 0) {
    const current = /** @type {string} */ (pending.pop());
    if (visited.has(current)) {
      continue;
    }
    if (!current.endsWith('.mjs') || !existsSync(current)) {
      throw new SchemaError(
        'E_SCHEMA_INVALID',
        'manifest',
        'adapter import must resolve to an existing .mjs file',
        current,
      );
    }
    visited.add(current);
    const source = readFileSync(current, 'utf8');
    for (const specifier of relativeImportSpecifiers(source)) {
      pending.push(resolve(dirname(current), specifier));
    }
  }
  return [...visited].sort();
}

/**
 * @param {unknown} value
 * @param {string} field
 * @returns {Array<{ path: string, sha256: string }>}
 */
function readFiles(value, field) {
  if (!Array.isArray(value) || value.length === 0) {
    throw new SchemaError(
      'E_SCHEMA_INVALID',
      'manifest',
      `${field} must be a non-empty array`,
      describeJsonValue(value),
    );
  }
  /** @type {Array<{ path: string, sha256: string }>} */
  const files = [];
  const seen = new Set();
  for (let index = 0; index < value.length; index += 1) {
    const entry = value[index];
    const entryField = `${field}[${index}]`;
    if (typeof entry !== 'object' || entry === null || Array.isArray(entry)) {
      throw new SchemaError(
        'E_SCHEMA_INVALID',
        'manifest',
        `${entryField} must be an object`,
        describeJsonValue(entry),
      );
    }
    const record = /** @type {Record<string, unknown>} */ (entry);
    const keys = Object.keys(record).sort();
    if (keys.join(',') !== 'path,sha256') {
      throw new SchemaError(
        'E_SCHEMA_INVALID',
        'manifest',
        `${entryField} must carry exactly path and sha256`,
        keys.join(','),
      );
    }
    const path = readRelativeModulePath(record.path, `${entryField}.path`);
    if (seen.has(path)) {
      throw new SchemaError(
        'E_SCHEMA_INVALID',
        'manifest',
        `${entryField}.path must be unique`,
        path,
      );
    }
    seen.add(path);
    files.push({ path, sha256: readDigest(record.sha256, `${entryField}.sha256`) });
  }
  files.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  return files;
}

/**
 * Compute the canonical bundle digest over the exact entry and file digest list.
 *
 * @param {string} entry
 * @param {Array<{ path: string, sha256: string }>} files
 * @returns {string}
 */
export function computeAdapterBundleDigest(entry, files) {
  return createHash('sha256')
    .update(
      canonicalJsonStringify({
        schema: ADAPTER_BUNDLE_SCHEMA,
        entry,
        files,
      }),
    )
    .digest('hex');
}

/**
 * @typedef {Object} AdapterBundleVerification
 * @property {string} bundleDigest
 * @property {string} entryPath
 * @property {string[]} files
 */

/**
 * Verify the wrapper-owned adapter bundle against the actual import closure.
 *
 * @param {{
 *   root: string,
 *   manifestPath: string,
 *   entryPath: string,
 *   expectedBundleDigest: string,
 * }} input
 * @returns {AdapterBundleVerification}
 */
export function verifyAdapterBundle(input) {
  const expectedBundleDigest = readDigest(
    input.expectedBundleDigest,
    'adapter bundle expectedBundleDigest',
  );
  let manifestText;
  try {
    manifestText = readFileSync(input.manifestPath, 'utf8');
  } catch {
    throw new SchemaError(
      'E_SCHEMA_INVALID',
      'manifest',
      'adapter bundle manifest must be readable',
      'read failed',
    );
  }
  let parsed;
  try {
    parsed = parseStrictJson(manifestText, 'manifest');
  } catch (error) {
    if (error instanceof SchemaError) {
      throw new SchemaError(
        'E_SCHEMA_INVALID',
        'manifest',
        'adapter bundle manifest must be strict plain JSON',
        error.actual,
      );
    }
    throw error;
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new SchemaError(
      'E_SCHEMA_INVALID',
      'manifest',
      'adapter bundle manifest must be an object',
      describeJsonValue(parsed),
    );
  }
  const manifest = /** @type {Record<string, unknown>} */ (parsed);
  const keys = Object.keys(manifest).sort();
  if (keys.join(',') !== 'entry,files,schema') {
    throw new SchemaError(
      'E_SCHEMA_INVALID',
      'manifest',
      'adapter bundle manifest must carry exactly schema, entry, and files',
      keys.join(','),
    );
  }
  readExactString(manifest.schema, 'adapter bundle schema', ADAPTER_BUNDLE_SCHEMA);
  const entry = readRelativeModulePath(manifest.entry, 'adapter bundle entry');
  const files = readFiles(manifest.files, 'adapter bundle files');
  const bundleDigest = computeAdapterBundleDigest(entry, files);
  if (bundleDigest !== expectedBundleDigest) {
    throw new SchemaError(
      'E_INTEGRITY_MISMATCH',
      'manifest',
      `adapter bundle must hash to ${expectedBundleDigest}`,
      bundleDigest,
    );
  }

  const entryPath = resolve(input.root, entry);
  if (entryPath !== resolve(input.entryPath)) {
    throw new SchemaError(
      'E_INTEGRITY_MISMATCH',
      'manifest',
      'adapter bundle entry must equal the configured adapter path',
      relative(input.root, input.entryPath),
    );
  }
  const actualClosure = discoverAdapterClosure(entryPath).map((path) =>
    relative(input.root, path).replaceAll('\\', '/'),
  );
  const actualSet = new Set(actualClosure);
  const manifestSet = new Set(files.map((file) => file.path));
  if (
    actualSet.size !== manifestSet.size ||
    [...actualSet].some((path) => !manifestSet.has(path))
  ) {
    throw new SchemaError(
      'E_INTEGRITY_MISMATCH',
      'manifest',
      'adapter bundle manifest must cover the exact import closure',
      [...actualSet].sort().join(','),
    );
  }
  for (const file of files) {
    const path = resolve(input.root, file.path);
    const digest = sha256File(path);
    if (digest !== file.sha256) {
      throw new SchemaError(
        'E_INTEGRITY_MISMATCH',
        'manifest',
        `${file.path} must hash to ${file.sha256}`,
        digest,
      );
    }
  }
  return Object.freeze({
    bundleDigest,
    entryPath,
    files: files.map((file) => file.path),
  });
}
