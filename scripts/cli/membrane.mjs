#!/usr/bin/env node
/**
 * `membrane` CLI entry (Phase G minimal slice).
 *
 * Operator-facing commands are thin argv/file adapters over pure cores in
 * `src/membrane/cli/`: approval (`approval.mjs`) and read-only trace validation
 * and summarization (`trace.mjs`). Every command is the operator's explicit
 * action; a guest can never invoke this entry. Failures are structured
 * schema-fail JSON on stderr with a non-zero exit; nothing is written when
 * validation fails.
 *
 * Usage:
 *   membrane approve --manifest <path> --entry <path> --lock <path> --approval-id <id> [--artifact <path>]...
 *   membrane inspect --manifest <path> --entry <path> --lock <path> [--artifact <path>]...
 *   membrane trace --schema <bootstrap-trace|host-evidence> --file <path>
 *   membrane quarantine --action <quarantine|release> --manifest <path>
 *     --entry <path> --lock <path> --quarantine <path> [--reason <text>]
 *     [--artifact <path>]...
 */

import { existsSync, lstatSync, readFileSync, realpathSync } from 'node:fs';
import { dirname, isAbsolute, relative, resolve, sep } from 'node:path';

import { approveTier2, inspectTier2 } from '../../src/membrane/cli/approval.mjs';
import {
  applyQuarantineAction,
  preflightQuarantine,
} from '../../src/membrane/cli/quarantine-command.mjs';
import {
  readQuarantineStoreTextOrNull,
  withQuarantineLock,
  writeQuarantineAtomically,
} from '../../src/membrane/quarantine/quarantine-io.mjs';
import {
  isTraceCliSchema,
  summarizeTrace,
  TRACE_CLI_SCHEMAS,
} from '../../src/membrane/cli/trace.mjs';
import { SchemaError } from '../../src/membrane/schema-error.mjs';
import { withApprovalLock, writeLockfileAtomically } from './lockfile-io.mjs';

const USAGE =
  'usage: membrane approve --manifest <path> --entry <path> --lock <path> --approval-id <id> [--artifact <path>]...\n' +
  '       membrane inspect --manifest <path> --entry <path> --lock <path> [--artifact <path>]...\n' +
  '       membrane trace --schema <bootstrap-trace|host-evidence> --file <path>\n' +
  '       membrane quarantine --action <quarantine|release> --manifest <path> --entry <path> --lock <path> --quarantine <path> [--reason <text>] [--artifact <path>]...';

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
  const root = realpathSync.native(dirname(resolve(manifestPath)));
  /** @type {Array<{ path: string, bytes: Uint8Array }>} */
  const artifacts = [];
  for (const filePath of [entryPath, ...(flags.get('artifact') ?? [])]) {
    const candidate = resolve(filePath);
    const stat = lstatSync(candidate);
    if (stat.isSymbolicLink()) {
      throw new Error(`artifact must not be a symlink: ${filePath}`);
    }
    if (!stat.isFile()) {
      throw new Error(`artifact must be a regular file: ${filePath}`);
    }
    // Containment is checked against the fully resolved realpath, so a symlinked
    // parent directory cannot smuggle an artifact in from outside the root.
    const resolved = realpathSync.native(candidate);
    const relativePath = relative(root, resolved);
    if (
      relativePath.length === 0 ||
      relativePath === '..' ||
      relativePath.startsWith(`..${sep}`) ||
      isAbsolute(relativePath)
    ) {
      throw new Error(`artifact must be inside the manifest root: ${filePath}`);
    }
    const bytes = new Uint8Array(readFileSync(resolved));
    artifacts.push({ path: relativePath.split(sep).join('/'), bytes });
  }
  return {
    manifestText: readFileSync(manifestPath, 'utf8'),
    entryBytes: artifacts[0].bytes,
    artifacts,
  };
}

/**
 * Read an existing readable regular trace file. Missing, symlinked,
 * non-regular, or unreadable paths fail closed with a bounded structured error
 * that never echoes the path; an absent path is never an empty trace.
 *
 * @param {string} filePath
 * @returns {string}
 */
function readTraceText(filePath) {
  let stat;
  try {
    stat = lstatSync(filePath);
  } catch (error) {
    const missing =
      error !== null && typeof error === 'object' && 'code' in error && error.code === 'ENOENT';
    throw new SchemaError(
      'E_SCHEMA_INVALID',
      'rpc',
      'trace input must be an existing readable regular file',
      missing ? 'input path is missing' : 'input path cannot be inspected',
    );
  }
  if (stat.isSymbolicLink()) {
    throw new SchemaError(
      'E_SCHEMA_INVALID',
      'rpc',
      'trace input must be an existing readable regular file',
      'input path is a symbolic link',
    );
  }
  if (!stat.isFile()) {
    throw new SchemaError(
      'E_SCHEMA_INVALID',
      'rpc',
      'trace input must be an existing readable regular file',
      'input path is not a regular file',
    );
  }
  try {
    return readFileSync(filePath, 'utf8');
  } catch {
    throw new SchemaError(
      'E_SCHEMA_INVALID',
      'rpc',
      'trace input must be an existing readable regular file',
      'input file cannot be read',
    );
  }
}

/**
 * Read the lockfile text for a preflight. A missing or unreadable lockfile is
 * an integrity mismatch at the existing `lockfile` stage, never a silent empty
 * lockfile and never a store write.
 *
 * @param {string} lockPath
 * @returns {string}
 */
function readLockfileText(lockPath) {
  try {
    return readFileSync(lockPath, 'utf8');
  } catch (error) {
    const missing =
      error !== null && typeof error === 'object' && 'code' in error && error.code === 'ENOENT';
    throw new SchemaError(
      'E_INTEGRITY_MISMATCH',
      'lockfile',
      'lockfile must be a readable wrapper-owned file',
      missing ? 'missing' : 'unreadable',
    );
  }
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
      const result = withApprovalLock(lockPath, () => {
        const approved = approveTier2({
          ...readClosureFlags(flags),
          approvalId: requireFlag(flags, 'approval-id'),
          existingLockfileText: existsSync(lockPath) ? readFileSync(lockPath, 'utf8') : null,
          platform: process.platform,
        });
        writeLockfileAtomically(lockPath, approved.lockfileText);
        return approved;
      });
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
    if (command === 'trace') {
      const flags = parseFlags(rest);
      for (const key of flags.keys()) {
        if (!['schema', 'file'].includes(key)) {
          throw new Error(`unknown flag --${key}\n${USAGE}`);
        }
      }
      const schema = requireFlag(flags, 'schema');
      if (!isTraceCliSchema(schema)) {
        throw new Error(`--schema must be one of ${TRACE_CLI_SCHEMAS.join(', ')}\n${USAGE}`);
      }
      const summary = summarizeTrace({
        schema,
        text: readTraceText(requireFlag(flags, 'file')),
      });
      process.stdout.write(`${JSON.stringify(summary, null, 2)}\n`);
      return 0;
    }
    if (command === 'quarantine') {
      const flags = parseFlags(rest);
      for (const key of flags.keys()) {
        if (
          !['action', 'manifest', 'entry', 'lock', 'quarantine', 'reason', 'artifact'].includes(key)
        ) {
          throw new Error(`unknown flag --${key}\n${USAGE}`);
        }
      }
      const action = requireFlag(flags, 'action');
      if (action !== 'quarantine' && action !== 'release') {
        throw new Error(`--action must be one of: quarantine, release\n${USAGE}`);
      }
      requireFlag(flags, 'manifest');
      requireFlag(flags, 'entry');
      requireFlag(flags, 'lock');
      const quarantinePath = requireFlag(flags, 'quarantine');
      const reasonValues = flags.get('reason') ?? [];
      if (action === 'quarantine') {
        if (reasonValues.length !== 1) {
          throw new Error(`--reason is required exactly once for --action quarantine\n${USAGE}`);
        }
      } else if (reasonValues.length !== 0) {
        throw new Error(`--reason is forbidden for --action release\n${USAGE}`);
      }

      // Preflight runs before the quarantine store is read or replaced. A
      // manifest/lock/entry/audit/tier failure therefore never touches the store.
      const closure = readClosureFlags(flags);
      const inspected = preflightQuarantine({
        manifestText: closure.manifestText,
        lockfileText: readLockfileText(requireFlag(flags, 'lock')),
        entryBytes: closure.entryBytes,
        artifacts: closure.artifacts,
        platform: process.platform,
      });

      const result = withQuarantineLock(quarantinePath, () => {
        const quarantineStoreText = readQuarantineStoreTextOrNull(quarantinePath);
        const applied = applyQuarantineAction({
          inspected,
          action,
          quarantineStoreText,
          reason: reasonValues[0],
          now: () => new Date().toISOString(),
        });
        writeQuarantineAtomically(quarantinePath, applied.storeText, {
          platform: process.platform,
        });
        return applied;
      });
      process.stdout.write(`${JSON.stringify(result.summary, null, 2)}\n`);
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
