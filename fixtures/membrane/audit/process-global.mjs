// Negative fixture: process global access. Must fail the audit with
// SA-PROCESS-GLOBAL.
export function environment(name) {
  return process.env[name];
}
