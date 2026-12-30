import { describe, expect, it } from 'bun:test';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { ldapConfigFrom } from './ldap-env.js';

describe('ldapConfigFrom', () => {
  it('stays off when nothing names a server', () => {
    expect(ldapConfigFrom({ NICOTIND_LDAP_URL: '' }, undefined)).toBeUndefined();
  });

  it('lets the environment override the config file', () => {
    const config = ldapConfigFrom(
      { NICOTIND_LDAP_URL: 'ldaps://env.example.test', NICOTIND_LDAP_ADMIN_GROUP: 'admins' },
      { url: 'ldaps://file.example.test', roleGroups: { user: 'members' } },
    );

    expect(config).toEqual({
      url: 'ldaps://env.example.test',
      roleGroups: { user: 'members', admin: 'admins' },
    });
  });

  it('reads the bind password from a secret file, without its newline', () => {
    const file = join(mkdtempSync(join(tmpdir(), 'ldap-')), 'password');
    writeFileSync(file, 'from-file\n');

    const config = ldapConfigFrom(
      {
        NICOTIND_LDAP_URL: 'ldaps://env.example.test',
        NICOTIND_LDAP_BIND_PASSWORD: 'from-env',
        NICOTIND_LDAP_BIND_PASSWORD_FILE: file,
      },
      undefined,
    );

    expect(config?.bindPassword).toBe('from-file');
  });
});
