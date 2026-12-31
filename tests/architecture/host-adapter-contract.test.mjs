import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

const spec = readFileSync(new URL('../../docs/host-adapter-spec.md', import.meta.url), 'utf8');
const invariants = readFileSync(
  new URL('../../docs/capability-schema-invariants.md', import.meta.url),
  'utf8',
);
const contract = readFileSync(
  new URL('../../docs/bootstrap-verification-contract.md', import.meta.url),
  'utf8',
);
const roadmap = readFileSync(new URL('../../docs/membrane-roadmap.md', import.meta.url), 'utf8');
const agents = readFileSync(new URL('../../AGENTS.md', import.meta.url), 'utf8');

test('Phase F documents only the public pi extension surface', () => {
  assert.match(spec, /Host pin: `@earendil-works\/pi-coding-agent@1\.8\.0`/);
  assert.match(spec, /pi\.registerTool/);
  assert.match(spec, /pi\.on\("session_shutdown"/);
  assert.match(spec, /pi\.events\.on\/off/);
  assert.match(spec, /Host-core patches/);
  assert.match(spec, /private fields/i);
  assert.match(spec, /Treating extension registration order as a security boundary/);
});

test('Phase F freezes wrapper identity and policy-before-effect ordering', () => {
  assert.match(spec, /TONO_POLICY_MANIFEST/);
  assert.match(spec, /TONO_POLICY_DIGEST/);
  assert.match(spec, /TONO_ADAPTER_DIGEST/);
  assert.match(spec, /Append the frozen decision record to the journal/);
  assert.match(spec, /An effect is never started before its decision is journaled/);
});

test('Phase F records all host invariants and runtime case boundaries', () => {
  for (let index = 1; index <= 11; index += 1) {
    assert.match(spec, new RegExp(`INV-HOST-0${String(index).padStart(2, '0')}`));
  }
  assert.match(invariants, /INV-HOST-001\.\.011/);
  for (const caseId of [
    'MI-TOOL-001',
    'MI-HOOK-001',
    'MI-HOOK-002',
    'MI-UI-001',
    'MI-UI-002',
    'MI-RATE-001',
    'MI-CRASH-001',
    'MI-NET-001',
    'MI-NET-002',
    'MI-ENV-001',
    'MI-ENV-002',
  ]) {
    assert.ok(spec.includes(caseId), `host-adapter spec missing ${caseId}`);
    assert.ok(contract.includes(caseId), `contract missing ${caseId}`);
  }
  assert.match(
    contract,
    /Phase F host-adapter cases - startup\/tool\/result-bound\/env-probe\/env-diag\/hook-mutation\/hook-forged-sender\/ui-escape\/ui-quota\/rate-quarantine\/reload\/crash\/tool-denial implemented, remaining adversarial cases not-run/,
  );
  assert.match(contract, /PI-HOST-ADAPTER-RELOAD-ORDER/);
  assert.match(spec, /PI-HOST-ADAPTER-RELOAD-ORDER/);
  assert.match(contract, /PI-HOST-ADAPTER-LIFECYCLE-RELOAD/);
  assert.match(spec, /PI-HOST-ADAPTER-LIFECYCLE-RELOAD/);
  assert.match(contract, /PI-HOST-ADAPTER-CRASH/);
  assert.match(spec, /PI-HOST-ADAPTER-CRASH/);
  assert.match(contract, /PI-HOST-ADAPTER-TOOL-DENIALS/);
  assert.match(spec, /PI-HOST-ADAPTER-TOOL-DENIALS/);
  assert.match(contract, /PI-HOST-ADAPTER-TOOL-COLLISION/);
  assert.match(spec, /PI-HOST-ADAPTER-TOOL-COLLISION/);
  assert.match(contract, /PI-HOST-ADAPTER-RESULT-BOUND/);
  assert.match(spec, /PI-HOST-ADAPTER-RESULT-BOUND/);
  assert.match(contract, /PI-HOST-ADAPTER-ENV-PROBE/);
  assert.match(spec, /PI-HOST-ADAPTER-ENV-PROBE/);
  assert.match(contract, /PI-HOST-ADAPTER-ENV-DIAG/);
  assert.match(spec, /PI-HOST-ADAPTER-ENV-DIAG/);
  assert.match(contract, /PI-HOST-ADAPTER-UI-ESCAPE/);
  assert.match(spec, /PI-HOST-ADAPTER-UI-ESCAPE/);
  assert.match(contract, /PI-HOST-ADAPTER-UI-QUOTA/);
  assert.match(spec, /PI-HOST-ADAPTER-UI-QUOTA/);
  assert.match(contract, /PI-HOST-ADAPTER-RATE-QUARANTINE/);
  assert.match(spec, /PI-HOST-ADAPTER-RATE-QUARANTINE/);
  assert.match(contract, /PI-HOST-ADAPTER-QUARANTINE/);
  assert.match(spec, /PI-HOST-ADAPTER-QUARANTINE/);
  assert.match(spec, /TONO_QUARANTINE_FILE/);
  assert.match(spec, /TONO_HOST_EVIDENCE_FILE/);
});

test('Phase F records refreshed implementation-head case IDs on all retained targets', () => {
  const implementationHead = '74997d1f196f57bc39e8855717839b748c8882c2';
  for (const source of [spec, contract]) {
    assert.match(source, new RegExp(`implementation head\\s*\\\`?${implementationHead}`));
  }
  for (const caseId of [
    'PI-HOST-ADAPTER-STARTUP',
    'PI-HOST-ADAPTER-TOOL-CALL',
    'PI-HOST-ADAPTER-RELOAD-ORDER',
    'PI-HOST-ADAPTER-LIFECYCLE-RELOAD',
    'PI-HOST-ADAPTER-CRASH',
    'PI-HOST-ADAPTER-TOOL-DENIALS',
    'PI-HOST-ADAPTER-TOOL-COLLISION',
  ]) {
    for (const source of [spec, contract]) {
      const refreshedTable = source.split(implementationHead).slice(1).join('');
      assert.ok(refreshedTable.includes(caseId), `refreshed records missing ${caseId}`);
    }
  }
  const resultBoundHead = 'a32d7b4e7ec8056cca58fd88de19820f92121fbd';
  for (const source of [spec, contract]) {
    assert.match(source, new RegExp(`implementation head\\s*\\\`?${resultBoundHead}`));
    const refreshedRecords = source.split(resultBoundHead).slice(1).join('');
    assert.ok(
      refreshedRecords.includes('PI-HOST-ADAPTER-RESULT-BOUND'),
      'refreshed result-bound records missing PI-HOST-ADAPTER-RESULT-BOUND',
    );
  }
  const envProbeHead = '8447ad09283c4ac0b2c9aca627ea56e902535966';
  for (const source of [spec, contract]) {
    assert.match(source, new RegExp(`implementation head\\s*\\\`?${envProbeHead}`));
    const refreshedRecords = source.split(envProbeHead).slice(1).join('');
    assert.ok(
      refreshedRecords.includes('PI-HOST-ADAPTER-ENV-PROBE'),
      'refreshed environment-probe records missing PI-HOST-ADAPTER-ENV-PROBE',
    );
  }
  const envDiagHead = '4ecceef5b42056ebbb54dd3596e0ddf1d81dd050';
  for (const source of [spec, contract]) {
    assert.match(source, new RegExp(`implementation head\\s*\\\`?${envDiagHead}`));
    const refreshedRecords = source.split(envDiagHead).slice(1).join('');
    assert.ok(
      refreshedRecords.includes('PI-HOST-ADAPTER-ENV-DIAG'),
      'refreshed env-diag records missing PI-HOST-ADAPTER-ENV-DIAG',
    );
    for (const caseId of [
      'PI-HOST-ADAPTER-ENV-DIAG-d5f2cdae',
      'PI-HOST-ADAPTER-ENV-DIAG-3ec27924',
      'PI-HOST-ADAPTER-ENV-DIAG-59e1c068',
      'PI-HOST-ADAPTER-ENV-DIAG-53936bce',
    ]) {
      assert.ok(refreshedRecords.includes(caseId), `refreshed env-diag records missing ${caseId}`);
    }
  }
  const hookMutationHead = 'ed85a964fc30b8d208bba2bf96a1c52bee606977';
  for (const source of [spec, contract]) {
    assert.match(source, new RegExp(`implementation head\\s*\\\`?${hookMutationHead}`));
    const refreshedRecords = source.split(hookMutationHead).slice(1).join('');
    assert.ok(
      refreshedRecords.includes('PI-HOST-ADAPTER-HOOK-MUTATION'),
      'refreshed hook-mutation records missing PI-HOST-ADAPTER-HOOK-MUTATION',
    );
  }
  const forgedSenderHead = 'd28a81ad0d624ccceb3fedf90548afc06119a5f2';
  for (const source of [spec, contract]) {
    assert.match(source, new RegExp(`implementation head\\s*\\\`?${forgedSenderHead}`));
    const refreshedRecords = source.split(forgedSenderHead).slice(1).join('');
    assert.ok(
      refreshedRecords.includes('PI-HOST-ADAPTER-HOOK-FORGED-SENDER'),
      'refreshed forged-sender records missing PI-HOST-ADAPTER-HOOK-FORGED-SENDER',
    );
  }
  const uiEscapeHead = '411fe3693caf02cd377c8b38163078ab8217b866';
  for (const source of [spec, contract]) {
    assert.match(source, new RegExp(`implementation head\\s*\\\`?${uiEscapeHead}`));
    const refreshedRecords = source.split(uiEscapeHead).slice(1).join('');
    assert.ok(
      refreshedRecords.includes('PI-HOST-ADAPTER-UI-ESCAPE'),
      'refreshed ui-escape records missing PI-HOST-ADAPTER-UI-ESCAPE',
    );
  }
  const uiQuotaHead = '97ba0692ae021ed8e24a42dd9d4cb174458d4d61';
  for (const source of [spec, contract]) {
    assert.match(source, new RegExp(`implementation head\\s*\\\`?${uiQuotaHead}`));
    const refreshedRecords = source.split(uiQuotaHead).slice(1).join('');
    assert.ok(
      refreshedRecords.includes('PI-HOST-ADAPTER-UI-QUOTA'),
      'refreshed ui-quota records missing PI-HOST-ADAPTER-UI-QUOTA',
    );
  }
  const rateQuarantineHead = '3fe79041b0edb022db0f4d54549a1892ef27e72a';
  for (const source of [spec, contract]) {
    assert.match(source, new RegExp(`implementation head\\s*\\\`?${rateQuarantineHead}`));
    const refreshedRecords = source.split(rateQuarantineHead).slice(1).join('');
    assert.ok(
      refreshedRecords.includes('PI-HOST-ADAPTER-RATE-QUARANTINE'),
      'refreshed rate-quarantine records missing PI-HOST-ADAPTER-RATE-QUARANTINE',
    );
    for (const caseId of [
      'PI-HOST-ADAPTER-RATE-QUARANTINE-801d6c6d',
      'PI-HOST-ADAPTER-RATE-QUARANTINE-5dba2aa5',
      'PI-HOST-ADAPTER-RATE-QUARANTINE-5be7c0c0',
      'PI-HOST-ADAPTER-RATE-QUARANTINE-936b5392',
    ]) {
      assert.ok(
        refreshedRecords.includes(caseId),
        `refreshed rate-quarantine records missing ${caseId}`,
      );
    }
  }
});

test('Phase F runtime cases remain explicitly not-run', () => {
  assert.match(roadmap, /Phase F host-adapter contract is frozen/);
  // Claim-level anchors only: the persistent-session workstream and the retained
  // target matrix must stay recorded, without pinning exact English sentences.
  assert.match(roadmap, /persistent host session/);
  assert.match(roadmap, /network behavior remain `not-run`/);
  assert.match(roadmap, /Windows 11 x64/);
  assert.match(roadmap, /Ubuntu 24\.04 x64/);
  assert.match(roadmap, /22\.19\.0/);
  assert.match(agents, /tool-call smoke case is not `MI-TOOL-001`/);
  assert.match(agents, /PI-HOST-ADAPTER-ENV-DIAG/);
});
