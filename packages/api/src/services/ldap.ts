/**
 * LDAP search-and-bind (docs/ldap.md): find the entry with the service account,
 * read its groups, then prove the password by binding as the entry. One
 * connection per call, so a user bind never leaks into another request.
 */
import { readFileSync } from 'node:fs';
import { Client, Filter, ResultCodeError, SizeLimitExceededError, type Entry } from 'ldapts';
import type { LdapConfig, Role } from '@nicotind/core';
import { createLogger } from '@nicotind/core';

const log = createLogger('ldap');

const TIMEOUT_MS = 5000;
const ROLE_PRECEDENCE: readonly Role[] = ['admin', 'refiner', 'user', 'listener'];

export interface DirectoryUser {
  /** The directory's own spelling, not what was typed into the login form. */
  username: string;
  /** Null = the directory knows this person but grants no access here. */
  role: Role | null;
}

export interface Directory {
  /** Null = unknown user or wrong password. */
  authenticate(username: string, password: string): Promise<DirectoryUser | null>;
  /** Lookup without a password, for renewing a session. */
  find(username: string): Promise<DirectoryUser | null>;
}

export class DirectoryUnavailableError extends Error {
  constructor(cause: unknown) {
    super('Directory unavailable', { cause });
    this.name = 'DirectoryUnavailableError';
  }
}

export function fillFilter(template: string, values: Record<string, string>): string {
  return template.replace(/\{(\w+)\}/g, (placeholder, key: string) =>
    Object.hasOwn(values, key) ? Filter.escape(values[key]!) : placeholder,
  );
}

export function roleForGroups(
  groups: string[],
  config: Pick<LdapConfig, 'roleGroups' | 'defaultRole'>,
): Role | null {
  const names = new Set(groups.map((g) => g.toLowerCase()));
  const match = ROLE_PRECEDENCE.find((role) => {
    const group = config.roleGroups[role];
    return !!group && names.has(group.toLowerCase());
  });
  return match ?? config.defaultRole ?? null;
}

function firstString(value: Entry[string] | undefined): string {
  const first = Array.isArray(value) ? value[0] : value;
  return first?.toString() ?? '';
}

export function createLdapDirectory(config: LdapConfig): Directory {
  const tlsOptions = config.caFile ? { ca: [readFileSync(config.caFile)] } : {};
  if (config.url.toLowerCase().startsWith('ldap://') && !config.startTls) {
    log.warn('LDAP runs without TLS: passwords cross the network in clear text');
  }

  async function withClient<T>(run: (client: Client) => Promise<T>): Promise<T> {
    const client = new Client({
      url: config.url,
      timeout: TIMEOUT_MS,
      connectTimeout: TIMEOUT_MS,
      ...(config.url.toLowerCase().startsWith('ldaps://') ? { tlsOptions } : {}),
    });
    try {
      if (config.startTls) await client.startTLS(tlsOptions);
      if (config.bindDn) await client.bind(config.bindDn, config.bindPassword);
      return await run(client);
    } catch (err) {
      log.error({ err: String(err) }, 'LDAP request failed');
      throw new DirectoryUnavailableError(err);
    } finally {
      await client.unbind().catch(() => {});
    }
  }

  async function lookup(
    client: Client,
    typed: string,
  ): Promise<(DirectoryUser & { dn: string }) | null> {
    let entries: Entry[];
    try {
      ({ searchEntries: entries } = await client.search(config.userBaseDn, {
        scope: 'sub',
        filter: fillFilter(config.userFilter, { username: typed }),
        attributes: [config.usernameAttribute],
        sizeLimit: 2,
      }));
    } catch (err) {
      if (err instanceof SizeLimitExceededError) return null;
      throw err;
    }
    // Two matches means the filter cannot tell people apart; refuse both.
    if (entries.length !== 1) return null;
    const entry = entries[0]!;
    const username = firstString(entry[config.usernameAttribute]);
    if (!username) return null;

    let groups: string[] = [];
    if (config.groupBaseDn) {
      const { searchEntries } = await client.search(config.groupBaseDn, {
        scope: 'sub',
        filter: fillFilter(config.groupFilter, { dn: entry.dn, username }),
        attributes: [config.groupNameAttribute],
      });
      groups = searchEntries.map((g) => firstString(g[config.groupNameAttribute]));
    }
    return { dn: entry.dn, username, role: roleForGroups(groups, config) };
  }

  return {
    async authenticate(username, password) {
      // An empty password would bind anonymously and "succeed".
      if (!username || !password) return null;
      return withClient(async (client) => {
        const found = await lookup(client, username);
        if (!found) return null;
        try {
          await client.bind(found.dn, password);
        } catch (err) {
          // Any LDAP result code here is the server refusing this person.
          if (err instanceof ResultCodeError) return null;
          throw err;
        }
        return { username: found.username, role: found.role };
      });
    },

    async find(username) {
      return withClient(async (client) => {
        const found = await lookup(client, username);
        return found && { username: found.username, role: found.role };
      });
    },
  };
}
