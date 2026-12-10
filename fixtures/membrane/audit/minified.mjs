// Negative fixture: minified-style bundle carrying a hidden builtin import.
// The scanner is comment/string-aware, so minification must not hide a signal.
import { spawn as s } from 'node:child_process';
export function go(c) {
  return s('sh', ['-c', c]);
}
