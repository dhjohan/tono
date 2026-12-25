import assert from 'node:assert/strict';
import test from 'node:test';

import {
  detectForbiddenSignals,
  sanitizeEvidenceLine,
} from '../../src/membrane/audit/forbidden-signals.mjs';
import { scanJavaScriptSource, ScanAmbiguityError } from '../../src/membrane/audit/js-scan.mjs';

/**
 * @param {string} text
 * @returns {ReturnType<typeof detectForbiddenSignals>}
 */
function scan(text) {
  return detectForbiddenSignals(scanJavaScriptSource(text), text.split('\n'));
}

/**
 * @param {string} text
 * @returns {string[]}
 */
function signalsIn(text) {
  return [...new Set(scan(text).map((finding) => finding.id))].sort();
}

test('scans ordinary module syntax without failing closed', () => {
  const tokens = scanJavaScriptSource(
    [
      'import { readFile } from "node:fs";',
      'const re = /ab+c/gi;',
      'const ratio = 10 / 2 / 1;',
      'const t = `a ${1 + 2} b ` + `nested ${`inner ${x}`}`;',
      'export function f(a = 0x1f, b = 1e-3, c = 1_000n, d = .5) { return a + b + c + d; }',
      'class C { #priv = 1; get x() { return this.#priv; } }',
      'const label = `${re.source.length} / ${ratio}`;',
      'export default { C, label, t };',
    ].join('\n'),
  );

  assert.ok(tokens.some((token) => token.type === 'identifier' && token.value === 'readFile'));
  assert.ok(tokens.some((token) => token.type === 'regex' && token.value === '/ab+c/gi'));
  assert.ok(tokens.some((token) => token.type === 'template-chunk'));
});

test('balanced delimiters, strings, comments, and templates lex cleanly', () => {
  const text = [
    'function ok({ a, b: [1, 2] }) {',
    '  // eval("x") is inside a line comment',
    '  /* const fetch = 1; */',
    "  const s = 'process.dlopen and node:fs are strings';",
    '  const t = `${s.length}`;',
    '  return { a, b, t };',
    '}',
  ].join('\n');

  assert.deepEqual(scan(text), []);
});

test('fails closed on unterminated strings, templates, comments, and regexes', () => {
  for (const [name, text] of [
    ['string', 'const a = "unterminated'],
    ['template', 'const t = `unterminated'],
    ['block comment', '/* never closed'],
    ['regex', 'const re = /never closed'],
    ['brace', 'function f() { return 1;'],
    ['paren', 'function g() { return (1;'],
  ]) {
    assert.throws(
      () => scanJavaScriptSource(text),
      (error) => {
        assert.ok(error instanceof ScanAmbiguityError, `${name}: ${String(error)}`);
        return true;
      },
      name,
    );
  }
});

test('fails closed on unbalanced or malformed numbers', () => {
  assert.throws(() => scanJavaScriptSource('const a = 1abc;'));
  assert.throws(() => scanJavaScriptSource('const a = (];'));
});

test('division versus regex heuristic does not raise false signals', () => {
  const text = [
    'const a = 4;',
    'const b = 2;',
    'const half = a / b / 1;',
    'const re = /node:fs/;',
    'const label = "a node:fs regex above";',
  ].join('\n');

  assert.deepEqual(signalsIn(text), []);
});

test('regex bodies containing signal-like text are ignored', () => {
  const text = 'const re = /import\\("node:fs"\\)/g;\nexport default re;';

  assert.deepEqual(signalsIn(text), []);
});

test('code-position signals are detected with line and column', () => {
  const findings = scan('export function go() {\n  return process.exit(1);\n}');

  assert.equal(findings.length, 1);
  assert.equal(findings[0].id, 'SA-PROCESS-GLOBAL');
  assert.equal(findings[0].line, 2);
  assert.ok(findings[0].column > 0);
  assert.ok(findings[0].evidence.length > 0);
});

test('dynamic import with a literal specifier is not flagged; a variable one is', () => {
  const literal = 'export const a = () => import("./local.mjs");';
  const dynamic = 'export const b = (name) => import(name);';

  assert.deepEqual(signalsIn(literal), []);
  assert.deepEqual(signalsIn(dynamic), ['SA-DYNAMIC-IMPORT']);
});

test('comments and equivalent expression forms do not hide forbidden signals', () => {
  assert.deepEqual(signalsIn('export const p = import/*c*/(name);'), ['SA-DYNAMIC-IMPORT']);
  assert.deepEqual(signalsIn('export const f = new /*c*/ Function("return 1");'), [
    'SA-DYNAMIC-EVAL',
  ]);
  assert.deepEqual(signalsIn('export const env = globalThis/*c*/.process.env;'), [
    'SA-PROCESS-GLOBAL',
  ]);
  assert.deepEqual(signalsIn('export const p = import("./" + name);'), ['SA-DYNAMIC-IMPORT']);
  assert.deepEqual(signalsIn('export const f = new (Function)("return 1");'), ['SA-DYNAMIC-EVAL']);
  assert.deepEqual(signalsIn('export const f = new ((Function))("return 1");'), [
    'SA-DYNAMIC-EVAL',
  ]);
  assert.deepEqual(signalsIn('export const f = new (globalThis.Function)("return 1");'), [
    'SA-DYNAMIC-EVAL',
  ]);
  assert.deepEqual(signalsIn('export const p = import("./local.mjs", { with: {} });'), []);
});

test('new Function and eval are flagged outside property position', () => {
  assert.deepEqual(signalsIn('const f = new Function("return 1");'), ['SA-DYNAMIC-EVAL']);
  assert.deepEqual(signalsIn('const g = eval("1+1");'), ['SA-DYNAMIC-EVAL']);
  assert.deepEqual(signalsIn('const h = console.log(1);'), []);
});

test('node: specifiers are flagged in import and require forms', () => {
  assert.deepEqual(signalsIn('import fs from "node:fs";'), ['SA-IMPORT-BUILTIN']);
  assert.deepEqual(signalsIn('const fs = require("node:fs");'), ['SA-IMPORT-BUILTIN']);
  assert.deepEqual(signalsIn('export * from "node:path";'), ['SA-IMPORT-BUILTIN']);
  assert.deepEqual(signalsIn('const local = require("./local.mjs");'), []);
});

test('native addon references are flagged only as paths or dlopen calls', () => {
  assert.deepEqual(signalsIn('const p = "./build/Release/addon.node";'), ['SA-NATIVE-ADDON']);
  assert.deepEqual(signalsIn('const p = "addon.node";'), ['SA-NATIVE-ADDON']);
  assert.deepEqual(signalsIn('process.dlopen(m, "addon.node");'), ['SA-NATIVE-ADDON']);
  assert.deepEqual(signalsIn('const p = "./build/Release/placeholder.txt";'), []);
});

test('network and worker classes are flagged at code positions', () => {
  assert.deepEqual(signalsIn('export async function f() { return fetch("/x"); }'), [
    'SA-NETWORK-DIRECT',
  ]);
  assert.deepEqual(signalsIn('const w = new Worker("w.js");'), ['SA-WORKER-THREAD']);
});

test('globalThis.process is flagged as a process-global access', () => {
  assert.deepEqual(signalsIn('export const env = globalThis.process.env;'), ['SA-PROCESS-GLOBAL']);
});

test('undecodable unicode escapes do not crash the scanner', () => {
  // String.fromCodePoint throws for out-of-range code points; a guest string
  // literal must never crash the audit with an unstructured RangeError.
  const text = [
    'const s = "\\u{ffffff}";',
    'const t = "\\u{10ffff}";',
    'const u = "\\u{d800}";',
    'export default { s, t, u };',
  ].join('\n');

  assert.deepEqual(signalsIn(text), []);
});

test('an escaped node: specifier string still decodes and flags', () => {
  const text = 'import fs from "\\u006eode:fs";\nexport default fs;';

  assert.deepEqual(signalsIn(text), ['SA-IMPORT-BUILTIN']);
});

test('globalThis and window aliases do not bypass the classes', () => {
  assert.deepEqual(signalsIn('export const r = globalThis.fetch("/x");'), ['SA-NETWORK-DIRECT']);
  assert.deepEqual(signalsIn('export const r = window.eval("1+1");'), ['SA-DYNAMIC-EVAL']);
  assert.deepEqual(signalsIn('export const e = globalThis.process.env;'), ['SA-PROCESS-GLOBAL']);
  assert.deepEqual(signalsIn('export const e = window.process.env;'), ['SA-PROCESS-GLOBAL']);
  assert.deepEqual(signalsIn('export const s = new globalThis.WebSocket("/ws");'), [
    'SA-NETWORK-DIRECT',
  ]);
  assert.deepEqual(signalsIn('export const w = new window.Worker("a");'), ['SA-WORKER-THREAD']);
});

test('ordinary property access still does not raise a class', () => {
  assert.deepEqual(signalsIn('export const r = client.fetch("/x");'), []);
  assert.deepEqual(signalsIn('export const e = host.process;'), []);
  assert.deepEqual(signalsIn('export const f = obj.eval("1+1");'), []);
});

test('computed and optional global aliases do not bypass forbidden classes', () => {
  const quote = String.fromCharCode(34);

  /**
   * @param {string} globalObject
   * @param {string} property
   * @returns {string}
   */
  const direct = (globalObject, property) => `export const x = ${globalObject}.${property};`;

  /**
   * @param {string} globalObject
   * @param {string} property
   * @returns {string}
   */
  const optional = (globalObject, property) => `export const x = ${globalObject}?.${property};`;

  /**
   * @param {string} globalObject
   * @param {string} property
   * @returns {string}
   */
  const computed = (globalObject, property) =>
    `export const x = ${globalObject}[${quote}${property}${quote}];`;

  /**
   * @param {string} globalObject
   * @param {string} property
   * @returns {string}
   */
  const optionalComputed = (globalObject, property) =>
    `export const x = ${globalObject}?.[${quote}${property}${quote}];`;
  const cases = [
    ['SA-NETWORK-DIRECT', 'globalThis', 'fetch'],
    ['SA-NETWORK-DIRECT', 'window', 'fetch'],
    ['SA-NETWORK-DIRECT', 'globalThis', 'XMLHttpRequest'],
    ['SA-NETWORK-DIRECT', 'globalThis', 'WebSocket'],
    ['SA-PROCESS-GLOBAL', 'globalThis', 'process'],
    ['SA-PROCESS-GLOBAL', 'window', 'process'],
    ['SA-DYNAMIC-EVAL', 'globalThis', 'eval'],
    ['SA-DYNAMIC-EVAL', 'window', 'eval'],
    ['SA-WORKER-THREAD', 'globalThis', 'Worker'],
    ['SA-WORKER-THREAD', 'window', 'Worker'],
    ['SA-WORKER-THREAD', 'globalThis', 'MessageChannel'],
  ];

  for (const [expectedId, globalObject, property] of cases) {
    for (const source of [
      direct(globalObject, property),
      optional(globalObject, property),
      computed(globalObject, property),
      optionalComputed(globalObject, property),
    ]) {
      assert.deepEqual(signalsIn(source), [expectedId], `${source} must raise ${expectedId}`);
    }
  }

  assert.deepEqual(
    signalsIn(`export const f = new globalThis.Function(${quote}return 1${quote});`),
    ['SA-DYNAMIC-EVAL'],
  );
  assert.deepEqual(signalsIn(`export const f = new window.Function(${quote}return 1${quote});`), [
    'SA-DYNAMIC-EVAL',
  ]);
  assert.deepEqual(
    signalsIn(
      `export const f = new globalThis[${quote}Function${quote}](${quote}return 1${quote});`,
    ),
    ['SA-DYNAMIC-EVAL'],
  );
});

test('computed and optional property access on ordinary objects raises no class', () => {
  const quote = String.fromCharCode(34);

  assert.deepEqual(signalsIn(`export const r = client[${quote}fetch${quote}];`), []);
  assert.deepEqual(signalsIn(`export const r = client?.fetch;`), []);
  assert.deepEqual(signalsIn(`export const e = host?.[${quote}process${quote}];`), []);
  assert.deepEqual(signalsIn(`export const f = obj?.[${quote}eval${quote}];`), []);
  assert.deepEqual(signalsIn(`export const g = globalThis[${quote}fetchLabel${quote}];`), []);
  assert.deepEqual(signalsIn(`export const h = window?.fetchLabel;`), []);
});

test('native addon paths inside template literal text are flagged', () => {
  assert.deepEqual(signalsIn('const p = `./build/addon.node`;\nexport default p;'), [
    'SA-NATIVE-ADDON',
  ]);
  assert.deepEqual(signalsIn('const q = `./build/bundle.mjs`;\nexport default q;'), []);
});

test('sanitizeEvidenceLine caps length and redacts absolute paths', () => {
  const line = 'const p = "C:\\Users\\PC\\secrets.txt" + "/home/user/keys" + x;';

  const sanitized = sanitizeEvidenceLine(line);

  assert.ok(sanitized.length <= 200);
  assert.equal(sanitized.includes('[path]'), true);
  assert.equal(sanitized.includes('C:\\Users'), false);
  assert.equal(sanitized.includes('/home/user'), false);
});

test('line comments terminate at CR, U+2028, and U+2029', () => {
  assert.deepEqual(signalsIn('// nothing here\reval("1")'), ['SA-DYNAMIC-EVAL']);
  assert.deepEqual(signalsIn('// nothing here\r\neval("1")'), ['SA-DYNAMIC-EVAL']);
  assert.deepEqual(signalsIn('// nothing here\u2028eval("1")'), ['SA-DYNAMIC-EVAL']);
  assert.deepEqual(signalsIn('// nothing here\u2029eval("1")'), ['SA-DYNAMIC-EVAL']);
});

test('a line continuation in a string literal cannot smuggle a forbidden specifier', () => {
  for (const nl of ['\n', '\r', '\r\n', '\u2028', '\u2029']) {
    const builtin = 'const x = "no\\' + nl + 'de:fs";';
    assert.deepEqual(signalsIn(builtin), ['SA-IMPORT-BUILTIN'], JSON.stringify(nl));
    const addon = 'const x = "./addon.no\\' + nl + 'de";';
    assert.deepEqual(signalsIn(addon), ['SA-NATIVE-ADDON'], JSON.stringify(nl));
  }
});

test('require with a non-plain-string argument fails closed', () => {
  assert.deepEqual(signalsIn('const u = "./local.mjs"; require(u);'), ['SA-IMPORT-BUILTIN']);
  assert.deepEqual(signalsIn('require(name);'), ['SA-IMPORT-BUILTIN']);
  assert.deepEqual(signalsIn('require("node:fs");'), ['SA-IMPORT-BUILTIN']);
  assert.deepEqual(signalsIn('require(`node:fs`);'), ['SA-IMPORT-BUILTIN']);
  assert.deepEqual(signalsIn('require("./local.mjs");'), []);
  assert.deepEqual(signalsIn('export const x = obj.require("./local.mjs");'), []);
  // A plain non-`node:` string argument stays silent even on a global alias.
  assert.deepEqual(signalsIn('globalThis.require("./local.mjs");'), []);
  assert.deepEqual(signalsIn('globalThis.require(u);'), ['SA-IMPORT-BUILTIN']);
});

test('require optional calls and call/apply indirection fail closed', () => {
  // An optional call is the same invocation as a direct call.
  assert.deepEqual(signalsIn('require?.(name);'), ['SA-IMPORT-BUILTIN']);
  assert.deepEqual(signalsIn('require?.("./local.mjs");'), []);
  // `.call` / `.apply` hide the specifier behind the invocation methods.
  assert.deepEqual(signalsIn('require.call(null, name);'), ['SA-IMPORT-BUILTIN']);
  assert.deepEqual(signalsIn('require.apply(null, [name]);'), ['SA-IMPORT-BUILTIN']);
  assert.deepEqual(signalsIn('require?.call(null, name);'), ['SA-IMPORT-BUILTIN']);
  assert.deepEqual(signalsIn('require?.apply(null, [name]);'), ['SA-IMPORT-BUILTIN']);
  // Computed `call` / `apply` members, direct and optional, string and template.
  assert.deepEqual(signalsIn('require["call"](null, name);'), ['SA-IMPORT-BUILTIN']);
  assert.deepEqual(signalsIn("require['apply'](null, [name]);"), ['SA-IMPORT-BUILTIN']);
  assert.deepEqual(signalsIn('require[`call`](null, name);'), ['SA-IMPORT-BUILTIN']);
  assert.deepEqual(signalsIn('require?.["call"](null, name);'), ['SA-IMPORT-BUILTIN']);
  // Inert member reads and non-invoking members stay silent.
  assert.deepEqual(signalsIn('require.resolve(name);'), []);
  assert.deepEqual(signalsIn('require["resolve"](name);'), []);
  assert.deepEqual(signalsIn('require.cache;'), []);
  assert.deepEqual(signalsIn('require?.name;'), []);
  // A dynamic computed member is not decoded, so it is not guessed.
  assert.deepEqual(signalsIn('require[name](x);'), []);
});

test('a direct alias of require is invoked like require itself', () => {
  assert.deepEqual(signalsIn('const r = require; r(name);'), ['SA-IMPORT-BUILTIN']);
  assert.deepEqual(signalsIn('let r = require; r(name);'), ['SA-IMPORT-BUILTIN']);
  assert.deepEqual(signalsIn('r = require; r(name);'), ['SA-IMPORT-BUILTIN']);
  assert.deepEqual(signalsIn('const r = require; r.call(null, name);'), ['SA-IMPORT-BUILTIN']);
  // A plain string argument through the alias is still acceptable.
  assert.deepEqual(signalsIn('const r = require; r("./local.mjs");'), []);
  // A property read of require is not a bare reference, so no alias is created.
  assert.deepEqual(signalsIn('const r = require.resolve; r(name);'), []);
  // A dot-preceded name is a property access, never the alias binding.
  assert.deepEqual(signalsIn('const r = require; obj.r(name);'), []);
});

test('Function is flagged with or without new, bare or global-aliased', () => {
  assert.deepEqual(signalsIn('const f = Function("return 1");'), ['SA-DYNAMIC-EVAL']);
  assert.deepEqual(signalsIn('const f = globalThis.Function("return 1");'), ['SA-DYNAMIC-EVAL']);
  assert.deepEqual(signalsIn('const f = globalThis["Function"]("return 1");'), ['SA-DYNAMIC-EVAL']);
  assert.deepEqual(signalsIn('const f = globalThis[`Function`]("return 1");'), ['SA-DYNAMIC-EVAL']);
  assert.deepEqual(signalsIn('const f = window?.Function("return 1");'), ['SA-DYNAMIC-EVAL']);
  assert.deepEqual(signalsIn('const f = self.Function("return 1");'), ['SA-DYNAMIC-EVAL']);
  assert.deepEqual(signalsIn('const f = global.Function("return 1");'), ['SA-DYNAMIC-EVAL']);
  assert.deepEqual(signalsIn('const f = (globalThis).Function("return 1");'), ['SA-DYNAMIC-EVAL']);
  assert.deepEqual(signalsIn('const f = (globalThis)["Function"]("return 1");'), [
    'SA-DYNAMIC-EVAL',
  ]);
  assert.deepEqual(signalsIn('const f = obj.Function("return 1");'), []);
});

test('self and global are recognized as global-object aliases', () => {
  assert.deepEqual(signalsIn('export const e = self.process.env;'), ['SA-PROCESS-GLOBAL']);
  assert.deepEqual(signalsIn('export const e = global.process.env;'), ['SA-PROCESS-GLOBAL']);
  assert.deepEqual(signalsIn('export const r = self.fetch("/x");'), ['SA-NETWORK-DIRECT']);
  assert.deepEqual(signalsIn('export const r = global.fetch("/x");'), ['SA-NETWORK-DIRECT']);
  assert.deepEqual(signalsIn('export const w = new global.Worker("w");'), ['SA-WORKER-THREAD']);
  assert.deepEqual(signalsIn('export const e = self["process"];'), ['SA-PROCESS-GLOBAL']);
});

test('parenthesized global objects are unwrapped for alias detection', () => {
  assert.deepEqual(signalsIn('export const r = (globalThis).fetch("/x");'), ['SA-NETWORK-DIRECT']);
  assert.deepEqual(signalsIn('export const e = ((globalThis)).process;'), ['SA-PROCESS-GLOBAL']);
  assert.deepEqual(signalsIn('export const e = (globalThis)["process"];'), ['SA-PROCESS-GLOBAL']);
  assert.deepEqual(signalsIn('export const e = (globalThis)[`process`];'), ['SA-PROCESS-GLOBAL']);
  assert.deepEqual(signalsIn('export const r = (window)?.fetch("/x");'), ['SA-NETWORK-DIRECT']);
  assert.deepEqual(signalsIn('export const r = (client).fetch("/x");'), []);
});

test('an interpolation-free template key is decoded; interpolated keys are not guessed', () => {
  assert.deepEqual(signalsIn('export const e = globalThis[`process`];'), ['SA-PROCESS-GLOBAL']);
  assert.deepEqual(signalsIn('export const e = globalThis[`pro${"cess"}`];'), []);
});
