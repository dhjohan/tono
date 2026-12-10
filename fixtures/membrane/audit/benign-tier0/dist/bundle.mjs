// Benign Tier 0 guest bundle: no Node builtin imports, no dynamic code, no
// native artifacts, no direct network or worker usage. This fixture must pass
// the static audit with zero findings.
export const toolName = 'hello_logic';

export function register(toolbox) {
  toolbox.register({
    name: toolName,
    description: 'return a bounded, constant greeting',
    parameters: { type: 'object', additionalProperties: false, properties: {} },
    handler: async () => {
      const lines = ['ready'];
      return lines.join('\n');
    },
  });
}

export default { register, toolName };