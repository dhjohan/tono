// Negative fixture: dynamic code construction. Must fail the audit with
// SA-DYNAMIC-EVAL.
export function compile(source) {
  const body = new Function('return ' + source);
  return body;
}
