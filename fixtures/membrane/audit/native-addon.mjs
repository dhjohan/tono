// Negative fixture: references a native addon artifact and process.dlopen.
// This is the real Tier 2 positive fixture: a Tier 2 declaration with this
// bundle classifies cleanly; any lower declared tier fails matching with
// E_TIER_MISMATCH. The only audit finding is the tier-gated SA-NATIVE-ADDON.
const bindingPath = './build/Release/fast-addon.node';

export function bind() {
  process.dlopen({ exports: {} }, bindingPath);
  return require('bindings')('fast_addon.node');
}
