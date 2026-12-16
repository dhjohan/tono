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
 *   membrane approve --manifest <path> --entry <path> --lock <path> --approval-id <id>
 *   membrane inspect --manifest <path> --entry <path> --lock <path>
 */

import { existsSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

import { approveTier2, inspectTier2 } from '../../src/membrane/cli/approval.mjs';
import { SchemaError } from '../../src/membrane/schema-error.mjs';

const USAGE =
  'usage: membrane approve --manifest <path> --entry <path> --lock <path> --approval-id <id>\n' +
  '       membrane inspect --manifest <path> --entry <path> --lock <path>';

/**
 * @param {string[]} argv
 * @returns {Map<string, string>}
 */
function parseFlags(argv) {
  /** @type {Map<string, string>} */
  const flags = new Map();
  for (let index = 0; index < argv.length; index += 2) {
    const flag = argv[index];
    const value = argv[index + 1];
    if (flag === undefined || value === undefined || !flag.startsWith('--')) {
      throw new Error(USAGE);
    }
    flags.set(flag.slice(2), value);
  }
  return flags;
}

/**
 * @param {Map<string, string>} flags
 * @param {string} name
 * @returns {string}
 */
function requireFlag(flags, name) {
  const value = flags.get(name);
  if (value === undefined) {
    throw new Error(`missing required --${name}\n${USAGE}`);
  }
  return value;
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
        if (!['manifest', 'entry', 'lock', 'approval-id'].includes(key)) {
          throw new Error(`unknown flag --${key}\n${USAGE}`);
        }
      }
      const lockPath = requireFlag(flags, 'lock');
      const result = approveTier2({
        manifestText: readFileSync(requireFlag(flags, 'manifest'), 'utf8'),
        entryBytes: new Uint8Array(readFileSync(requireFlag(flags, 'entry'))),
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
        if (!['manifest', 'entry', 'lock'].includes(key)) {
          throw new Error(`unknown flag --${key}\n${USAGE}`);
        }
      }
      const summary = inspectTier2({
        manifestText: readFileSync(requireFlag(flags, 'manifest'), 'utf8'),
        lockfileText: readFileSync(requireFlag(flags, 'lock'), 'utf8'),
        entryBytes: new Uint8Array(readFileSync(requireFlag(flags, 'entry'))),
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
