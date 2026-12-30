import { describe, expect, it } from 'bun:test';
import { LdapConfigSchema } from '@nicotind/core';
import { createLdapDirectory, fillFilter, roleForGroups } from './ldap.js';

const base = {
  url: 'ldaps://ldap.example.test',
  userBaseDn: 'cn=users,dc=example,dc=test',
  groupBaseDn: 'cn=groups,dc=example,dc=test',
  roleGroups: { admin: 'music-admins', listener: 'music-listeners' },
};

describe('fillFilter', () => {
  it('escapes what a person typed, so it cannot widen the search', () => {
    expect(fillFilter('(uid={username})', { username: '*)(uid=*' })).toBe(
      '(uid=\\2a\\29\\28uid=\\2a)',
    );
  });

  it('leaves unknown placeholders alone', () => {
    expect(fillFilter('(member={dn})', {})).toBe('(member={dn})');
  });
});

describe('roleForGroups', () => {
  const config = LdapConfigSchema.parse(base);

  it('takes the highest mapped role, ignoring case', () => {
    expect(roleForGroups(['Music-Listeners', 'MUSIC-ADMINS'], config)).toBe('admin');
  });

  it('grants nothing outside the mapped groups', () => {
    expect(roleForGroups(['printers'], config)).toBeNull();
  });

  it('falls back to the default role when one is set', () => {
    const open = LdapConfigSchema.parse({ ...base, defaultRole: 'listener' });
    expect(roleForGroups(['printers'], open)).toBe('listener');
  });
});

describe('LdapConfigSchema', () => {
  it.each([
    ['admin as the default role', { ...base, defaultRole: 'admin' }],
    ['no role group and no default role', { ...base, roleGroups: {} }],
    ['role groups without a group base', { ...base, groupBaseDn: undefined }],
    ['a bind DN without a password', { ...base, bindDn: 'uid=svc,dc=example,dc=test' }],
    ['a user filter that ignores the name', { ...base, userFilter: '(uid=alice)' }],
    ['another URL scheme', { ...base, url: 'http://ldap.example.test' }],
  ])('rejects %s', (_case, input) => {
    expect(LdapConfigSchema.safeParse(input).success).toBe(false);
  });
});

describe('createLdapDirectory', () => {
  it('rejects an empty password without contacting the server', async () => {
    const directory = createLdapDirectory(LdapConfigSchema.parse(base));

    expect(await directory.authenticate('alice', '')).toBeNull();
  });
});
