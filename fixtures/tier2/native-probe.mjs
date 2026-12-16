// Real Tier 2 harness entry: all probe behavior lives in the approved native
// artifact beside this file. The static audit sees only its native-dlopen class.
const moduleRecord = { exports: {} };
process.dlopen(moduleRecord, './native-probe.node');
