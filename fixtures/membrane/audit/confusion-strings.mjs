// Positive fixture: every forbidden token appears only inside strings,
// comments, and template literal text. No code-position finding may be raised.
const warning = 'do not import node:fs or call eval here';
const hint = 'process.dlopen is a forbidden signal when it is code, not text';
const doc = `never use fetch, Worker, MessageChannel, or import(x) in strings`;
// eval('drop') new Function('x') import(y) process.exit(1) fetch('/x')
export const doc2 = 'build/Release/placeholder.txt is not an addon artifact';
export const doc3 = 'node-gyp is a toolchain word but this is a string';

export function help() {
  return `${warning} ${hint} ${doc} ${doc2} ${doc3}`;
}
