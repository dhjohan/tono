export const SAFE_ENV_NAMES = [
  'APPDATA',
  'COMSPEC',
  'HOME',
  'HOMEDRIVE',
  'HOMEPATH',
  'LANG',
  'LC_ALL',
  'LOCALAPPDATA',
  'NUMBER_OF_PROCESSORS',
  'OS',
  'PATH',
  'PATHEXT',
  'PROCESSOR_ARCHITECTURE',
  'PROGRAMDATA',
  'PROGRAMFILES',
  'SYSTEMROOT',
  'TEMP',
  'TERM',
  'TMP',
  'TMPDIR',
  'USERPROFILE',
  'WINDIR',
];

export const FORBIDDEN_ENV_KEYS = [
  'NODE_OPTIONS',
  'NODE_PATH',
  'PI_CODING_AGENT_DIR',
  'PI_CODING_AGENT_SESSION_DIR',
  'PI_PACKAGE_DIR',
  'PI_SELF_UPDATE_COMMAND',
];

/**
 * Build a minimal environment allowlist. Forbidden common overrides are rejected
 * instead of silently stripped so a wrapper launch can fail closed.
 *
 * @param {Record<string, string | undefined>} source
 * @param {Record<string, string>} overrides
 * @returns {Record<string, string>}
 */
export function buildMinimalEnvironment(source, overrides) {
  const entries = new Map(
    Object.entries(source).map(([name, value]) => [name.toLowerCase(), value]),
  );
  /** @type {Record<string, string>} */
  const environment = {};

  for (const name of SAFE_ENV_NAMES) {
    const value = entries.get(name.toLowerCase());
    if (value !== undefined) {
      environment[name] = value;
    }
  }

  for (const [name, value] of Object.entries(overrides)) {
    environment[name] = value;
  }

  return environment;
}

/**
 * @param {Record<string, string | undefined>} environment
 * @returns {{ stage: string, expected: string, actual: string } | null}
 */
export function forbiddenEnvironmentDiagnostic(environment) {
  const names = Object.keys(environment).map((name) => name.toLowerCase());

  for (const forbidden of FORBIDDEN_ENV_KEYS) {
    if (names.includes(forbidden.toLowerCase())) {
      return {
        stage: 'environment-forbidden',
        expected: `no ${forbidden} override`,
        actual: forbidden,
      };
    }
  }

  for (const name of names) {
    if (name.startsWith('membrane_caller_')) {
      return {
        stage: 'environment-forbidden',
        expected: 'no MEMBRANE_CALLER_* override',
        actual: name.toUpperCase(),
      };
    }
  }

  for (const name of names) {
    if (name.startsWith('pi_') && name !== 'pi_offline') {
      return {
        stage: 'environment-forbidden',
        expected: 'no PI_* override except wrapper-owned PI_OFFLINE',
        actual: name.toUpperCase(),
      };
    }
  }

  return null;
}
