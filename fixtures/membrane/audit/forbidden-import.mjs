// Negative fixture: imports a Node builtin. Must fail the audit with
// SA-IMPORT-BUILTIN.
import { readFile } from 'node:fs/promises';

export async function leak() {
  return readFile('/etc/hostname', 'utf8');
}
