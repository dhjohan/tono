/**
 * Source/boundary guards for the `membrane quarantine` slice
 * (`docs/trace-quarantine-cli-spec.md`, ADR 0007).
 *
 * The pure store core must stay IO-free; the IO module owns the only filesystem
 * and mutex primitives; the CLI must preflight before reading the store; and the
 * wired Tier 2 launchers must consult the quarantine gate after pack admission
 * and before authorization consumption or `child_process.spawn`.
 */

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

const quarantineCoreSource = readFileSync(
  new URL('../../src/membrane/quarantine/quarantine-store.mjs', import.meta.url),
  'utf8',
);
const quarantineIoSource = readFileSync(
  new URL('../../src/membrane/quarantine/quarantine-io.mjs', import.meta.url),
  'utf8',
);
const quarantineCommandSource = readFileSync(
  new URL('../../src/membrane/cli/quarantine-command.mjs', import.meta.url),
  'utf8',
);
const quarantineGateSource = readFileSync(
  new URL('../../src/membrane/tier2/quarantine-gate.mjs', import.meta.url),
  'utf8',
);
const linuxLauncherSource = readFileSync(
  new URL('../../src/membrane/tier2/linux-bwrap.mjs', import.meta.url),
  'utf8',
);
const windowsLauncherSource = readFileSync(
  new URL('../../src/membrane/tier2/windows-appcontainer.mjs', import.meta.url),
  'utf8',
);
const cliEntrySource = readFileSync(
  new URL('../../scripts/cli/membrane.mjs', import.meta.url),
  'utf8',
);
const membranePiSource = readFileSync(
  new URL('../../src/bootstrap/membrane-pi.mjs', import.meta.url),
  'utf8',
);
const adapterSource = readFileSync(
  new URL('../../src/membrane/host/adapter.mjs', import.meta.url),
  'utf8',
);

/**
 * Remove comments so prose about forbidden operations cannot trip or satisfy a
 * source guard.
 *
 * @param {string} source
 * @returns {string}
 */
function stripComments(source) {
  return source.replace(/\/\*[\s\S]*?\*\//g, ' ').replace(/^\s*\/\/.*$/gm, ' ');
}

test('the pure quarantine store core has no IO, spawn, or network primitives', () => {
  const source = stripComments(quarantineCoreSource);
  for (const forbidden of [
    'node:fs',
    'node:child_process',
    'node:net',
    'node:http',
    'node:https',
    'node:dns',
    'node:process',
    'node:vm',
    'node:worker_threads',
    'writeFileSync',
    'readFileSync',
    'appendFileSync',
    'mkdirSync',
    'renameSync',
    'spawn(',
    'execFile(',
    'fork(',
    'fetch(',
    'process.env',
  ]) {
    assert.equal(source.includes(forbidden), false, `quarantine core must not use ${forbidden}`);
  }
  assert.match(source, /export function parseQuarantineStoreText/);
  assert.match(source, /export function upsertQuarantineEntry/);
  assert.match(source, /export function releaseQuarantineEntry/);
  assert.match(source, /parseStrictJson/);
  assert.match(source, /validateHostContracts/);
});

test('the quarantine IO module owns the atomic replacement and mutex primitives', () => {
  const source = stripComments(quarantineIoSource);
  assert.match(source, /node:fs/);
  assert.match(source, /export function writeQuarantineAtomically/);
  assert.match(source, /export function withQuarantineLock/);
  assert.match(source, /export function readQuarantineStoreTextOrNull/);
  assert.match(source, /export function resolveQuarantineStorePath/);
  // The mutex is published with a hard link and never truncated/followed.
  assert.match(source, /linkSync\(temporaryPath, mutexPath\)/);
  assert.match(source, /isSymbolicLink\(\)/);
  assert.match(source, /pre-positioned or malformed/);
});

test('the quarantine command preflights before reading or replacing the store', () => {
  const source = stripComments(quarantineCommandSource);
  assert.match(source, /export function preflightQuarantine/);
  assert.match(source, /export function applyQuarantineAction/);
  assert.match(source, /inspectTier2/);
  // The command itself is pure; IO stays in the CLI/IO layers.
  for (const forbidden of ['node:fs', 'readFileSync', 'writeFileSync', 'renameSync']) {
    assert.equal(source.includes(forbidden), false, `quarantine command must not use ${forbidden}`);
  }
});

test('the CLI entry quarantines after preflight and writes only through the atomic replacement', () => {
  const source = stripComments(cliEntrySource);
  assert.match(source, /membrane quarantine --action <quarantine\|release>/);
  assert.match(source, /--quarantine <path>/);
  assert.match(source, /--reason is required exactly once/);
  assert.match(source, /--reason is forbidden for --action release/);
  const preflight = source.indexOf('preflightQuarantine({');
  const readStore = source.indexOf('readQuarantineStoreTextOrNull(quarantinePath)');
  const writeStore = source.indexOf('writeQuarantineAtomically(quarantinePath');
  assert.ok(preflight >= 0, 'CLI must preflight');
  assert.ok(readStore > preflight, 'CLI must read the store after preflight');
  assert.ok(writeStore > readStore, 'CLI must write the store after reading it');
  // The CLI still has no spawn/network primitive.
  for (const forbidden of [
    'node:child_process',
    'node:net',
    'node:http',
    'node:https',
    'node:dns',
    'node:vm',
    'node:worker_threads',
    'spawn(',
    'execFile(',
    'fork(',
    'fetch(',
    'connect(',
  ]) {
    assert.equal(source.includes(forbidden), false, `CLI entry must not use ${forbidden}`);
  }
});

test('both wired launchers run the quarantine gate before authorization and spawn', () => {
  for (const [name, source, rawSource, functionName] of [
    ['linux', stripComments(linuxLauncherSource), linuxLauncherSource, 'launchLinuxTier2'],
    ['windows', stripComments(windowsLauncherSource), windowsLauncherSource, 'launchWindowsTier2'],
  ]) {
    const start = source.indexOf(`export async function ${functionName}`);
    assert.ok(start >= 0, `${name} launcher must define ${functionName}`);
    const rest = source.slice(start);
    const nextExport = rest.indexOf('\nexport ', 10);
    const body = nextExport >= 0 ? rest.slice(0, nextExport) : rest;
    const gateCall = body.indexOf('quarantineAdmissionDenialForPath(pack, options.quarantinePath)');
    const authorize = body.indexOf('authorizeTier2Launch(pack)');
    assert.ok(gateCall >= 0, `${name} launcher must call the quarantine gate`);
    assert.ok(authorize > gateCall, `${name} launcher must gate before authorization`);
    // The launch function delegates to the backend after the gate; it must not
    // itself reach a spawn before the gate has run.
    assert.equal(
      body.includes('childProcess.spawn('),
      false,
      `${name} launcher must not spawn before the gate`,
    );
    // The gate is mandatory: the wrapper-owned store path is validated before
    // the gate and the gate can never be skipped behind an optional check.
    assert.equal(
      body.includes('options.quarantinePath !== undefined'),
      false,
      `${name} launcher must not make the quarantine gate conditional`,
    );
    const requireCall = body.indexOf('requireQuarantinePath(');
    assert.ok(requireCall >= 0, `${name} launcher must require the quarantine path`);
    assert.ok(
      requireCall < gateCall,
      `${name} launcher must validate the quarantine path before the gate`,
    );
    assert.match(
      rawSource,
      /@property \{string\} quarantinePath/,
      `${name} launcher must declare quarantinePath as a required option`,
    );
    assert.equal(
      rawSource.includes('[quarantinePath]'),
      false,
      `${name} launcher must not declare quarantinePath as optional`,
    );
    assert.equal(
      rawSource.includes('quarantinePath?:'),
      false,
      `${name} launcher must not declare quarantinePath with an optional marker`,
    );
  }
  // The Linux launcher keeps its backend runner module-private: the only
  // exported launch entry point is the gate-enforcing launchLinuxTier2.
  const linuxSource = stripComments(linuxLauncherSource);
  assert.equal(
    /export\s*(?:async\s+function\s+runLinuxBwrap\b|\{[^}]*\brunLinuxBwrap\b)/.test(linuxSource),
    false,
    'Linux launcher must not export the gate-less backend runner',
  );
  assert.match(linuxSource, /export async function launchLinuxTier2\(/);
});

test('the Tier 0/1 managed host-adapter path requires and runs the quarantine gate before effects', () => {
  const bootstrap = stripComments(membranePiSource);
  assert.match(
    bootstrap,
    /import \{ quarantineAdmissionDenialForPath \} from '\.\.\/membrane\/tier2\/quarantine-gate\.mjs'/,
  );
  const planStart = bootstrap.indexOf('export function createProtectedPlan');
  assert.ok(planStart >= 0, 'planner must define createProtectedPlan');
  const planRest = bootstrap.slice(planStart);
  const planNext = planRest.indexOf('\nexport ', 10);
  const planBody = planNext >= 0 ? planRest.slice(0, planNext) : planRest;
  const requirePath = planBody.indexOf(
    "assertAbsolutePath(input.quarantinePath, 'quarantinePath')",
  );
  const gateCall = planBody.indexOf('quarantineAdmissionDenialForPath(policy, quarantinePath)');
  const runRoot = planBody.indexOf('const runRoot = input.runRoot');
  assert.ok(requirePath >= 0, 'planner must require an absolute quarantinePath');
  assert.ok(gateCall > requirePath, 'planner must call the gate after validating quarantinePath');
  assert.ok(runRoot > gateCall, 'planner must gate before creating the run root');
  assert.match(planBody, /adapterEnvironment\.TONO_QUARANTINE_FILE = quarantinePath/);

  const adapter = stripComments(adapterSource);
  assert.match(
    adapter,
    /import \{ quarantineAdmissionDenialForPath \} from '\.\.\/tier2\/quarantine-gate\.mjs'/,
  );
  const requiredStart = adapter.indexOf('const REQUIRED_ENV_KEYS = Object.freeze([');
  const requiredEnd = adapter.indexOf(']);', requiredStart);
  assert.ok(requiredStart >= 0 && requiredEnd > requiredStart, 'adapter must declare required env');
  assert.ok(
    adapter.slice(requiredStart, requiredEnd).includes("'TONO_QUARANTINE_FILE'"),
    'adapter must require TONO_QUARANTINE_FILE',
  );
  const configStart = adapter.indexOf('export function loadAdapterConfig');
  assert.ok(configStart >= 0, 'adapter must define loadAdapterConfig');
  const configRest = adapter.slice(configStart);
  const configNext = configRest.indexOf('\nexport ', 10);
  const configBody = configNext >= 0 ? configRest.slice(0, configNext) : configRest;
  const gate = configBody.indexOf(
    'quarantineAdmissionDenialForPath(policy, environment.quarantineFile)',
  );
  const backend = configBody.indexOf('const backend =');
  assert.ok(gate >= 0, 'adapter must call the quarantine gate');
  assert.ok(backend > gate, 'adapter must gate before creating the backend');
  assert.equal(
    configBody.includes('environment.quarantineFile !== undefined'),
    false,
    'adapter must not make the quarantine gate conditional',
  );
});

test('the quarantine gate uses only the frozen code/stage and decision-record discipline', () => {
  const source = stripComments(quarantineGateSource);
  for (const forbidden of [
    'node:fs',
    'node:child_process',
    'node:net',
    'node:http',
    'node:https',
    'node:dns',
    'node:process',
    'node:vm',
    'node:worker_threads',
    'spawn(',
    'fetch(',
    'process.env',
  ]) {
    assert.equal(source.includes(forbidden), false, `quarantine gate must not use ${forbidden}`);
  }
  assert.match(source, /E_GUEST_QUARANTINED/);
  assert.match(source, /POLICY_STAGE/);
  assert.match(source, /createPolicyDecisionRecord/);
  assert.match(source, /wireDenial/);
  // No new code or stage is introduced.
  assert.equal(source.includes("'E_SCHEMA_INVALID'"), false);
  assert.equal(source.includes("'lockfile'"), false);
});

test('the frozen store/summary key sets are closed and exact', () => {
  const source = stripComments(quarantineCoreSource);
  for (const key of [
    'pluginId',
    'version',
    'tier',
    'entrySha256',
    'manifestSha256',
    'capabilitiesSha256',
    'hostContracts',
    'reason',
    'quarantinedAtUtc',
  ]) {
    assert.match(source, new RegExp(`'${key}'`), `store entry must close ${key}`);
  }
  assert.match(source, /membrane\.quarantine\.v1/);
  const summaryStart = source.indexOf('export function summarizeQuarantine');
  assert.ok(summaryStart >= 0, 'the closed summary builder must exist');
  const summaryBody = source.slice(summaryStart);
  for (const key of [
    'command',
    'action',
    'pluginId',
    'version',
    'tier',
    'entrySha256',
    'manifestSha256',
    'capabilitiesSha256',
    'quarantineEntryCount',
  ]) {
    assert.match(summaryBody, new RegExp(`${key}[:,]`), `summary must close ${key}`);
  }
  assert.equal(
    source.includes('approvalId'),
    false,
    'approvalId must not be part of the stored identity',
  );
});
