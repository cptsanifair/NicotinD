import { readFileSync } from 'node:fs';

type Env = Record<string, string | undefined>;

function withoutEmpty(values: Record<string, unknown>): Record<string, unknown> {
  return Object.fromEntries(Object.entries(values).filter(([, v]) => v !== undefined && v !== ''));
}

/**
 * The `ldap:` block of the config file, overridden by NICOTIND_LDAP_* vars.
 * Undefined when neither says anything, which keeps directory sign-in off.
 */
export function ldapConfigFrom(env: Env, fileLdap: unknown): Record<string, unknown> | undefined {
  const file = (fileLdap ?? {}) as Record<string, unknown>;
  const passwordFile = env.NICOTIND_LDAP_BIND_PASSWORD_FILE;
  const overrides = withoutEmpty({
    url: env.NICOTIND_LDAP_URL,
    startTls: env.NICOTIND_LDAP_START_TLS
      ? /^(true|1|yes|on)$/i.test(env.NICOTIND_LDAP_START_TLS)
      : undefined,
    caFile: env.NICOTIND_LDAP_CA_FILE,
    bindDn: env.NICOTIND_LDAP_BIND_DN,
    bindPassword: passwordFile
      ? readFileSync(passwordFile, 'utf-8').replace(/\r?\n$/, '')
      : env.NICOTIND_LDAP_BIND_PASSWORD,
    userBaseDn: env.NICOTIND_LDAP_USER_BASE_DN,
    userFilter: env.NICOTIND_LDAP_USER_FILTER,
    usernameAttribute: env.NICOTIND_LDAP_USERNAME_ATTRIBUTE,
    groupBaseDn: env.NICOTIND_LDAP_GROUP_BASE_DN,
    groupFilter: env.NICOTIND_LDAP_GROUP_FILTER,
    groupNameAttribute: env.NICOTIND_LDAP_GROUP_NAME_ATTRIBUTE,
    defaultRole: env.NICOTIND_LDAP_DEFAULT_ROLE,
  });
  const roleGroups = withoutEmpty({
    admin: env.NICOTIND_LDAP_ADMIN_GROUP,
    refiner: env.NICOTIND_LDAP_REFINER_GROUP,
    user: env.NICOTIND_LDAP_USER_GROUP,
    listener: env.NICOTIND_LDAP_LISTENER_GROUP,
  });
  const merged = {
    ...file,
    ...overrides,
    roleGroups: { ...(file.roleGroups as Record<string, unknown>), ...roleGroups },
  };
  // Compose passes unset variables through as empty strings; no URL means off.
  return 'url' in merged ? merged : undefined;
}
