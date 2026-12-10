import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

const DOCUMENT_PATHS = [
  '../../docs/pi-launch-policy.md',
  '../../docs/adr/0001-trust-bootstrap.md',
  '../../SECURITY.md',
  '../../docs/membrane-roadmap.md',
  '../../docs/supported-host-targets.md',
];

const STALE_PHRASES = [
  'Phase 0',
  'runtime proof pending',
  'proof pending',
  'not yet established',
  'repository-hardening Phase 0',
];

const NON_CLAIM_PHRASES = [
  'capability enforcement',
  'guest confinement',
  'Tier 1/2',
  'dsh-Go',
  'macOS',
  'Web/TUI',
  'production',
];

const CLASSIFICATION_VALUES = ['supported', 'experimental', 'blocked', 'excluded'];

const documents = new Map(
  DOCUMENT_PATHS.map((relativePath) => [
    relativePath,
    readFileSync(fileURLToPath(new URL(relativePath, import.meta.url)), 'utf8'),
  ]),
);

test('owned status documents do not contain stale proof vocabulary', () => {
  for (const [relativePath, document] of documents) {
    const normalizedDocument = document.toLowerCase();
    for (const stalePhrase of STALE_PHRASES) {
      assert.equal(
        normalizedDocument.includes(stalePhrase.toLowerCase()),
        false,
        `${relativePath} contains stale phrase "${stalePhrase}"`,
      );
    }
  }
});

test('owned status documents retain explicit non-claim vocabulary', () => {
  for (const [relativePath, document] of documents) {
    const missingPhrases = NON_CLAIM_PHRASES.filter((phrase) => !document.includes(phrase));
    assert.deepEqual(
      missingPhrases,
      [],
      `${relativePath} is missing explicit non-claim phrases: ${missingPhrases.join(', ')}`,
    );
  }
});

test('supported-host-targets retains every classification value', () => {
  const document = documents.get('../../docs/supported-host-targets.md');
  assert.ok(document, 'docs/supported-host-targets.md must be loaded');
  for (const classification of CLASSIFICATION_VALUES) {
    assert.ok(
      document.includes(classification),
      `docs/supported-host-targets.md is missing classification "${classification}"`,
    );
  }
});
