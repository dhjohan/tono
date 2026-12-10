import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

import { CASES as DIRECT_CASES } from '../../scripts/bootstrap/run.mjs';
import { PROTECTED_CASE_ID, REJECTION_CASES } from '../../scripts/bootstrap/protected-run.mjs';
import { CASES as LIFECYCLE_CASES } from '../../scripts/bootstrap/lifecycle-run.mjs';

const contractPath = fileURLToPath(
  new URL('../../docs/bootstrap-verification-contract.md', import.meta.url),
);
const contract = readFileSync(contractPath, 'utf8');

/**
 * @typedef {{ level: number, title: string, body: string }} Section
 */

/**
 * Split a markdown document into sections, one per heading. Each section body
 * runs until the next heading of any level.
 *
 * @param {string} markdown
 * @returns {Section[]}
 */
function parseSections(markdown) {
  /** @type {Section[]} */
  const sections = [];
  /** @type {{ level: number, title: string, lines: string[] } | null} */
  let current = null;
  for (const line of markdown.split('\n')) {
    const heading = /^(#{1,6})\s+(.+?)\s*$/.exec(line);
    if (heading) {
      current = { level: heading[1].length, title: heading[2], lines: [] };
      sections.push({ level: current.level, title: current.title, body: '' });
    } else if (current !== null) {
      current.lines.push(line);
      sections[sections.length - 1].body = current.lines.join('\n');
    }
  }
  return sections;
}

/**
 * Extract every fenced `text` code block from a markdown body.
 *
 * @param {string} body
 * @returns {string[]}
 */
function textBlocks(body) {
  return [...body.matchAll(/```text\n([\s\S]*?)```/g)].map((match) => match[1]);
}

/**
 * Collect the sorted unique IDs matching `pattern` from text blocks.
 *
 * @param {string[]} blocks
 * @param {RegExp} pattern
 * @returns {string[]}
 */
function collectIds(blocks, pattern) {
  const ids = new Set();
  for (const block of blocks) {
    for (const match of block.matchAll(pattern)) {
      ids.add(match[0]);
    }
  }
  return [...ids].sort();
}

/**
 * All sections of one level-1 chapter, including its subsections.
 *
 * @param {Section[]} sections
 * @param {string} title
 * @returns {Section[]}
 */
function chapterSections(sections, title) {
  const start = sections.findIndex((section) => section.level === 1 && section.title === title);
  assert.ok(start >= 0, `contract is missing chapter "${title}"`);
  const end = sections.findIndex((section, index) => index > start && section.level === 1);
  return sections.slice(start, end === -1 ? sections.length : end);
}

/**
 * @returns {string[]}
 */
function harnessCaseIds() {
  return [
    ...DIRECT_CASES.map((entry) => entry.id),
    PROTECTED_CASE_ID,
    ...REJECTION_CASES.map((entry) => entry.id),
    ...LIFECYCLE_CASES.map((entry) => entry.id),
  ].sort();
}

test('importing the harness modules does not execute main', () => {
  assert.equal(process.exitCode, undefined);
});

test('harness case exports are non-empty arrays with unique string ids', () => {
  const caseLists = [
    ['direct', DIRECT_CASES],
    ['rejection', REJECTION_CASES],
    ['lifecycle', LIFECYCLE_CASES],
  ];
  for (const [name, cases] of caseLists) {
    assert.ok(Array.isArray(cases), `${name} CASES must be an array`);
    assert.ok(cases.length > 0, `${name} CASES must be non-empty`);
    const ids = cases.map((entry) => entry.id);
    for (const id of ids) {
      assert.equal(typeof id, 'string', `${name} case id must be a string`);
      assert.ok(id.length > 0, `${name} case id must be non-empty`);
    }
    assert.equal(new Set(ids).size, ids.length, `${name} case ids must be unique`);
  }
  assert.equal(typeof PROTECTED_CASE_ID, 'string');
  assert.ok(PROTECTED_CASE_ID.length > 0);
});

test('harness-emitted case IDs equal the contract §2 proven IDs in both directions', () => {
  const sections = parseSections(contract);
  const proven = sections.find((section) => section.title === 'Proven in retained matrix');
  assert.ok(proven, 'contract must contain the "Proven in retained matrix" section');
  const provenIds = collectIds(textBlocks(proven.body), /PI-[A-Z0-9-]+/g);
  assert.ok(provenIds.length > 0, 'proven section must list PI-* IDs');

  const harnessIds = harnessCaseIds();
  assert.equal(new Set(harnessIds).size, harnessIds.length, 'harness case IDs must be unique');

  const missing = provenIds.filter((id) => !harnessIds.includes(id));
  const extra = harnessIds.filter((id) => !provenIds.includes(id));
  assert.deepEqual(missing, [], `doc-proven IDs missing from the harness: ${missing.join(', ')}`);
  assert.deepEqual(extra, [], `harness IDs not proven in the doc: ${extra.join(', ')}`);
  assert.deepEqual(harnessIds, provenIds);
});

test('contract §6 direct baselines match the direct harness cases exactly', () => {
  const sections = parseSections(contract);
  const direct = sections.find((section) => section.title === '6. Direct-launch baselines');
  assert.ok(direct, 'contract must contain §6 Direct-launch baselines');
  const directIds = collectIds(textBlocks(direct.body), /PI-[A-Z0-9-]+/g);
  assert.deepEqual(directIds, DIRECT_CASES.map((entry) => entry.id).sort());
});

test('contract §7 case matrix lists exactly the managed harness cases', () => {
  const sections = parseSections(contract);
  const chapter = chapterSections(sections, '7. Bootstrap and lifecycle case matrix');
  const matrixTitles = ['Bootstrap cases', 'Rejection cases', 'pi lifecycle cases'];
  const matrixBlocks = matrixTitles.map((title) => {
    const section = chapter.find((entry) => entry.title === title);
    assert.ok(section, `contract §7 must contain "${title}"`);
    return textBlocks(section.body);
  });
  const matrixIds = collectIds(matrixBlocks.flat(), /PI-[A-Z0-9-]+/g);

  const managedIds = [
    PROTECTED_CASE_ID,
    ...REJECTION_CASES.map((entry) => entry.id),
    ...LIFECYCLE_CASES.map((entry) => entry.id),
  ].sort();
  assert.deepEqual(matrixIds, managedIds);
});

test('planned, not-run, and DSH case IDs are never emitted by the harness', () => {
  const harnessIds = harnessCaseIds();

  const sections = parseSections(contract);
  const chapter = chapterSections(sections, '7. Bootstrap and lifecycle case matrix');
  const planned = chapter.find((section) => section.title === 'pi policy/discovery cases');
  assert.ok(planned, 'contract §7 must contain "pi policy/discovery cases"');
  const plannedIds = collectIds(textBlocks(planned.body), /PI-[A-Z0-9-]+/g);
  assert.ok(plannedIds.length > 0, 'planned policy/discovery IDs must be listed');
  for (const id of plannedIds) {
    assert.ok(!harnessIds.includes(id), `${id} is planned/not-run and must not be harness-emitted`);
  }

  const dshIds = collectIds(textBlocks(contract), /DSH-[A-Z0-9-]+/g);
  assert.ok(dshIds.length > 0, 'DSH IDs must remain listed as unsupported');
  for (const id of dshIds) {
    assert.ok(!harnessIds.includes(id), `${id} must not be harness-emitted`);
  }
});

test('contract §3 requires perProcessSequence and no bare sequence trace field', () => {
  assert.ok(contract.includes('perProcessSequence'), 'contract must document perProcessSequence');

  const sections = parseSections(contract);
  const trace = sections.find((section) => section.title === '3. Required trace events');
  assert.ok(trace, 'contract must contain §3 Required trace events');
  const blocks = textBlocks(trace.body);
  assert.ok(blocks.length > 0, '§3 must contain a text block of trace fields');
  const fieldBlock = blocks[0];
  assert.ok(
    fieldBlock.includes('perProcessSequence'),
    '§3 field block must list perProcessSequence',
  );
  assert.equal(
    /^\s*sequence\s*$/m.test(fieldBlock),
    false,
    '§3 field block must not list a bare sequence field',
  );
});

test('retired numeric aliases never appear as case entries in the contract', () => {
  const retiredAliases = [
    ...Array.from({ length: 9 }, (_, index) => `PI-REJECT-00${index + 1}`),
    ...Array.from({ length: 5 }, (_, index) => `PI-LIFECYCLE-00${index + 1}`),
    'PI-BOOT-001',
  ];

  const blocks = textBlocks(contract);
  const lines = contract.split('\n');
  for (const alias of retiredAliases) {
    for (const block of blocks) {
      assert.ok(!block.includes(alias), `a contract text block lists retired alias ${alias}`);
    }
    for (const line of lines) {
      assert.notEqual(line.trim(), alias, `a contract line lists retired alias ${alias}`);
    }
  }
});
