import { describe, expect, it } from 'bun:test';
import { OidcConfigSchema } from '@nicotind/core';
import { oidcConfigFrom } from './oidc-env.js';

const env = {
  NICOTIND_OIDC_ISSUER: 'https://sso.example.com',
  NICOTIND_OIDC_CLIENT_ID: 'nicotind',
  NICOTIND_OIDC_CLIENT_SECRET: 'example-secret',
  NICOTIND_OIDC_REDIRECT_URL: 'https://music.example.com/api/auth/oidc/callback',
  NICOTIND_OIDC_ADMIN_GROUP: 'music-admins',
};

describe('oidcConfigFrom', () => {
  it('is off without an issuer', () => {
    expect(oidcConfigFrom({ NICOTIND_OIDC_ISSUER: '' }, undefined)).toBeUndefined();
  });

  it('builds a valid config from the environment', () => {
    expect(OidcConfigSchema.parse(oidcConfigFrom(env, undefined))).toMatchObject({
      usernameClaim: 'preferred_username',
      roleGroups: { admin: 'music-admins' },
    });
  });

  it('refuses a redirect URL that is not the callback', () => {
    const wrong = { ...env, NICOTIND_OIDC_REDIRECT_URL: 'https://music.example.com/' };

    expect(OidcConfigSchema.safeParse(oidcConfigFrom(wrong, undefined)).success).toBe(false);
  });
});
