#!/usr/bin/env node
/**
 * `membrane` CLI entry (Phase G minimal slice).
 *
 * Operator-facing commands are thin argv/file adapters over the pure approval
 * core in `src/membrane/cli/approval.mjs`. Approval is the operator's explicit
 * action; a guest can never invoke this entry. Failures are structured
 * schema-fail JSON on stderr with a non-zero exit; nothing is written when
 * validation fails.
 *
 * Usage:
 *   membrane approve --manifest <path> --entry <path> --lock <path> --approval-id <id> [--artifact <path>]...
 *   membrane inspect --manifest <path> --entry <path> --lock <path> [--artifact <path>]...
 */

import { existsSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';

import { approveTier2, inspectTier2 } from '../../src/membrane/cli/approval.mjs';
import { SchemaError } from '../../src/membrane/schema-error.mjs';

const USAGE =
  'usage: membrane approve --manifest <path> --entry <path> --lock <path> --approval-id <id> [--artifact <path>]...\n' +
  '       membrane inspect --manifest <path> --entry <path> --lock <path> [--artifact <path>]...';

/**
 * @param {string[]} argv
 * @returns {Map<string, string[]>}
 */
function parseFlags(argv) {
  /** @type {Map<string, string[]>} */
  const flags = new Map();
  for (let index = 0; index < argv.length; index += 2) {
    const flag = argv[index];
    const value = argv[index + 1];
    if (flag === undefined || value === undefined || !flag.startsWith('--')) {
      throw new Error(USAGE);
    }
    const key = flag.slice(2);
    const values = flags.get(key) ?? [];
    values.push(value);
    flags.set(key, values);
  }
  return flags;
}

/**
 * @param {Map<string, string[]>} flags
 * @param {string} name
 * @returns {string}
 */
function requireFlag(flags, name) {
  const values = flags.get(name);
  if (values === undefined) {
    throw new Error(`missing required --${name}\n${USAGE}`);
  }
  if (values.length !== 1) {
    throw new Error(`--${name} must be supplied exactly once\n${USAGE}`);
  }
  return values[0];
}

/**
 * Read the entry plus repeatable companion artifacts relative to the manifest
 * root. The artifact validator enforces exact entry membership, byte caps,
 * native payload presence, and cross-platform path safety.
 *
 * @param {Map<string, string[]>} flags
 * @returns {{ manifestText: string, entryBytes: Uint8Array, artifacts: Array<{ path: string, bytes: Uint8Array }> }}
 */
function readClosureFlags(flags) {
  const manifestPath = requireFlag(flags, 'manifest');
  const entryPath = requireFlag(flags, 'entry');
  const root = dirname(resolve(manifestPath));
  /** @type {Array<{ path: string, bytes: Uint8Array }>} */
  const artifacts = [];
  for (const filePath of [entryPath, ...(flags.get('artifact') ?? [])]) {
    const relativePath = relative(root, resolve(filePath));
    if (relativePath.length === 0 || relativePath.startsWith('..') || isAbsolute(relativePath)) {
      throw new Error(`artifact must be inside the manifest root: ${filePath}`);
    }
    const entryBytes = new Uint8Array(readFileSync(filePath));
    artifacts.push({ path: relativePath.split(sep).join('/'), bytes: entryBytes });
  }
  return {
    manifestText: readFileSync(manifestPath, 'utf8'),
    entryBytes: new Uint8Array(readFileSync(entryPath)),
    artifacts,
  };
}

/**
 * Write lockfile text atomically next to its target: a crash mid-write must
 * never leave a truncated approval artifact behind.
 *
 * @param {string} lockPath
 * @param {string} lockfileText
 * @returns {void}
 */
function writeLockfileAtomically(lockPath, lockfileText) {
  const temporaryPath = join(lockPath, '..', `.membrane-lock-${process.pid}.tmp`);
  writeFileSync(temporaryPath, lockfileText, 'utf8');
  renameSync(temporaryPath, lockPath);
}

/**
 * @returns {number}
 */
function main() {
  const [command, ...rest] = process.argv.slice(2);
  try {
    if (command === 'approve') {
      const flags = parseFlags(rest);
      // Reject unknown flags instead of silently ignoring operator typos.
      for (const key of flags.keys()) {
        if (!['manifest', 'entry', 'lock', 'approval-id', 'artifact'].includes(key)) {
          throw new Error(`unknown flag --${key}\n${USAGE}`);
        }
      }
      const lockPath = requireFlag(flags, 'lock');
      const result = approveTier2({
        ...readClosureFlags(flags),
        approvalId: requireFlag(flags, 'approval-id'),
        existingLockfileText: existsSync(lockPath) ? readFileSync(lockPath, 'utf8') : null,
        platform: process.platform,
      });
      writeLockfileAtomically(lockPath, result.lockfileText);
      process.stdout.write(`${JSON.stringify({ command, ...result.summary }, null, 2)}\n`);
      return 0;
    }
    if (command === 'inspect') {
      const flags = parseFlags(rest);
      for (const key of flags.keys()) {
        if (!['manifest', 'entry', 'lock', 'artifact'].includes(key)) {
          throw new Error(`unknown flag --${key}\n${USAGE}`);
        }
      }
      const summary = inspectTier2({
        ...readClosureFlags(flags),
        lockfileText: readFileSync(requireFlag(flags, 'lock'), 'utf8'),
        platform: process.platform,
      });
      process.stdout.write(`${JSON.stringify({ command, ...summary }, null, 2)}\n`);
      return 0;
    }
    process.stderr.write(`${USAGE}\n`);
    return 2;
  } catch (error) {
    if (error instanceof SchemaError) {
      process.stderr.write(`${JSON.stringify(error.toJSON())}\n`);
      return 1;
    }
    process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
    return 2;
  }
}

process.exitCode = main();
