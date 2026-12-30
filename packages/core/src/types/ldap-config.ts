import { z } from 'zod';

/** Directory sign-in (docs/ldap.md). Absent = off, local accounts only. */
export const LdapConfigSchema = z
  .object({
    url: z.string().regex(/^ldaps?:\/\/.+/i, 'LDAP URL must start with ldap:// or ldaps://'),
    startTls: z.boolean().default(false),
    /** PEM file of the CA that signed the server certificate. */
    caFile: z.string().optional(),
    /** Service account for searches; unset = anonymous search. */
    bindDn: z.string().optional(),
    bindPassword: z.string().optional(),
    userBaseDn: z.string().min(1),
    userFilter: z
      .string()
      .refine((f) => f.includes('{username}'), 'LDAP user filter must contain {username}')
      .default('(uid={username})'),
    usernameAttribute: z.string().min(1).default('uid'),
    groupBaseDn: z.string().optional(),
    /** `{dn}` and `{username}` cover groupOfNames, groupOfUniqueNames and posixGroup. */
    groupFilter: z.string().default('(|(member={dn})(uniqueMember={dn})(memberUid={username}))'),
    groupNameAttribute: z.string().min(1).default('cn'),
    roleGroups: z
      .object({
        admin: z.string().optional(),
        refiner: z.string().optional(),
        user: z.string().optional(),
        listener: z.string().optional(),
      })
      .default({}),
    /** Role for directory users in no mapped group. Unset = no access. Never admin. */
    defaultRole: z.enum(['listener', 'user', 'refiner']).optional(),
  })
  .superRefine((cfg, ctx) => {
    const groups = Object.values(cfg.roleGroups).filter(Boolean);
    if (groups.length === 0 && !cfg.defaultRole) {
      ctx.addIssue({ code: 'custom', message: 'LDAP needs a role group or a default role' });
    }
    if (groups.length > 0 && !cfg.groupBaseDn) {
      ctx.addIssue({ code: 'custom', message: 'LDAP role groups need a group base DN' });
    }
    // An empty password turns a bind into an anonymous one (RFC 4513 5.1.2).
    if (cfg.bindDn && !cfg.bindPassword) {
      ctx.addIssue({ code: 'custom', message: 'LDAP bind DN needs a bind password' });
    }
  });

export type LdapConfig = z.infer<typeof LdapConfigSchema>;
