// Negative fixture: dynamic import with a non-literal specifier. Must fail the
// audit with SA-DYNAMIC-IMPORT.
export async function load(name) {
  return import(name);
}
