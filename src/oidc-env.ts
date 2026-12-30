import { readFileSync } from 'node:fs';

type Env = Record<string, string | undefined>;

function withoutEmpty(values: Record<string, unknown>): Record<string, unknown> {
  return Object.fromEntries(Object.entries(values).filter(([, v]) => v !== undefined && v !== ''));
}

/**
 * The `oidc:` block of the config file, overridden by NICOTIND_OIDC_* vars.
 * Undefined when neither names an issuer, which keeps OIDC sign-in off.
 */
export function oidcConfigFrom(env: Env, fileOidc: unknown): Record<string, unknown> | undefined {
  const file = (fileOidc ?? {}) as Record<string, unknown>;
  const secretFile = env.NICOTIND_OIDC_CLIENT_SECRET_FILE;
  const overrides = withoutEmpty({
    issuer: env.NICOTIND_OIDC_ISSUER,
    clientId: env.NICOTIND_OIDC_CLIENT_ID,
    clientSecret: secretFile
      ? readFileSync(secretFile, 'utf-8').replace(/\r?\n$/, '')
      : env.NICOTIND_OIDC_CLIENT_SECRET,
    redirectUrl: env.NICOTIND_OIDC_REDIRECT_URL,
    scopes: env.NICOTIND_OIDC_SCOPES,
    usernameClaim: env.NICOTIND_OIDC_USERNAME_CLAIM,
    groupsClaim: env.NICOTIND_OIDC_GROUPS_CLAIM,
    label: env.NICOTIND_OIDC_LABEL,
    caFile: env.NICOTIND_OIDC_CA_FILE,
    defaultRole: env.NICOTIND_OIDC_DEFAULT_ROLE,
  });
  const roleGroups = withoutEmpty({
    admin: env.NICOTIND_OIDC_ADMIN_GROUP,
    refiner: env.NICOTIND_OIDC_REFINER_GROUP,
    user: env.NICOTIND_OIDC_USER_GROUP,
    listener: env.NICOTIND_OIDC_LISTENER_GROUP,
  });
  const merged = {
    ...file,
    ...overrides,
    roleGroups: { ...(file.roleGroups as Record<string, unknown>), ...roleGroups },
  };
  return 'issuer' in merged ? merged : undefined;
}
