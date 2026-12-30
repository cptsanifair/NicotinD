import { z } from 'zod';

/** OpenID Connect sign-in (docs/oidc.md). Absent = off. */
export const OidcConfigSchema = z.object({
  issuer: z.string().regex(/^https:\/\/.+/i, 'OIDC issuer must be an https:// URL'),
  clientId: z.string().min(1),
  clientSecret: z.string().min(1),
  /** As registered at the provider; never derived from the request's Host header. */
  redirectUrl: z
    .string()
    .regex(
      /^https?:\/\/[^?#]+\/api\/auth\/oidc\/callback$/i,
      'OIDC redirect URL must end in /api/auth/oidc/callback',
    ),
  scopes: z.string().default('openid profile groups'),
  usernameClaim: z.string().min(1).default('preferred_username'),
  groupsClaim: z.string().min(1).default('groups'),
  /** Text of the sign-in button; unset = the client's own wording. */
  label: z.string().optional(),
  /** PEM file of the CA that signed the provider's certificate. */
  caFile: z.string().optional(),
  /** Unused when LDAP is configured: the directory then decides the role. */
  roleGroups: z
    .object({
      admin: z.string().optional(),
      refiner: z.string().optional(),
      user: z.string().optional(),
      listener: z.string().optional(),
    })
    .default({}),
  defaultRole: z.enum(['listener', 'user', 'refiner']).optional(),
});

export type OidcConfig = z.infer<typeof OidcConfigSchema>;
