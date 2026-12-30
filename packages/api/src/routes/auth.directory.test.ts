import { beforeEach, describe, expect, it, mock } from 'bun:test';
import { Database } from 'bun:sqlite';
import { hashPassword } from '@nicotind/core';
import { applySchema } from '../db.js';
import { DirectoryUnavailableError, type Directory, type DirectoryUser } from '../services/ldap.js';

let db: Database;

mock.module('../db.js', () => ({
  getDatabase: () => db,
  applySchema,
}));

const SECRET = 'test-secret-at-least-32-chars-long-xx';
const PASSWORD = 'directory-password';

const people = new Map<string, DirectoryUser>();
let outage = false;

function lookUp(username: string): DirectoryUser | null {
  if (outage) throw new DirectoryUnavailableError(new Error('down'));
  return people.get(username.toLowerCase()) ?? null;
}

const directory: Directory = {
  authenticate: async (username, password) => (password === PASSWORD ? lookUp(username) : null),
  find: async (username) => lookUp(username),
};

async function app() {
  const { authRoutes } = await import('./auth.js');
  return authRoutes(SECRET, '30d', false, true, directory);
}

async function login(username: string, password = PASSWORD) {
  return (await app()).request('/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, password }),
  });
}

async function refresh(token: string) {
  return (await app()).request('/refresh', {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}` },
  });
}

async function tokenOf(username: string): Promise<string> {
  return ((await (await login(username)).json()) as { token: string }).token;
}

function accounts() {
  return db
    .query<{ username: string; role: string; auth_source: string }, []>(
      'SELECT username, role, auth_source FROM users ORDER BY username',
    )
    .all();
}

beforeEach(() => {
  db = new Database(':memory:');
  applySchema(db);
  people.clear();
  people.set('alice', { username: 'alice', role: 'refiner' });
  outage = false;
});

describe('directory sign-in', () => {
  it('creates the account on the first sign-in, under the directory spelling', async () => {
    const res = await login('Alice');

    expect(res.status).toBe(200);
    expect(accounts()).toEqual([{ username: 'alice', role: 'refiner', auth_source: 'ldap' }]);
  });

  it('reuses the account and takes the role from the directory', async () => {
    await login('alice');
    people.set('alice', { username: 'alice', role: 'listener' });

    await login('alice');

    expect(accounts()).toEqual([{ username: 'alice', role: 'listener', auth_source: 'ldap' }]);
  });

  it('creates nothing for a wrong password', async () => {
    const res = await login('alice', 'wrong');

    expect(res.status).toBe(401);
    expect(accounts()).toEqual([]);
  });

  it('creates nothing for someone the directory does not know', async () => {
    const res = await login('mallory');

    expect(res.status).toBe(401);
    expect(accounts()).toEqual([]);
  });

  it('refuses a directory user without a role', async () => {
    people.set('bob', { username: 'bob', role: null });

    const res = await login('bob');

    expect(res.status).toBe(403);
    expect(accounts()).toEqual([]);
  });

  it('never takes over a local account of the same name', async () => {
    db.run(
      "INSERT INTO users (id, username, password_hash, role) VALUES ('l', 'Alice', ?, 'admin')",
      [await hashPassword('local-password')],
    );

    const res = await login('alice');

    expect(res.status).toBe(403);
    expect(accounts()).toEqual([{ username: 'Alice', role: 'admin', auth_source: 'local' }]);
  });

  it('keeps local accounts working while the directory is down', async () => {
    db.run(
      "INSERT INTO users (id, username, password_hash, role) VALUES ('l', 'root', ?, 'admin')",
      [await hashPassword('local-password')],
    );
    outage = true;

    expect((await login('root', 'local-password')).status).toBe(200);
    expect((await login('alice')).status).toBe(503);
  });

  it('refuses a disabled directory account', async () => {
    await login('alice');
    db.run("UPDATE users SET status = 'disabled'");

    expect((await login('alice')).status).toBe(403);
  });
});

describe('directory session renewal', () => {
  it('renews with the role the directory has now', async () => {
    const token = await tokenOf('alice');
    people.set('alice', { username: 'alice', role: 'user' });

    const res = await refresh(token);

    expect(res.status).toBe(200);
    expect(accounts()[0]!.role).toBe('user');
  });

  it('ends every session of someone removed from the directory', async () => {
    const token = await tokenOf('alice');
    people.clear();

    expect((await refresh(token)).status).toBe(401);
    // The old token is revoked, not merely left to expire.
    people.set('alice', { username: 'alice', role: 'refiner' });
    expect((await refresh(token)).status).toBe(401);
  });

  it('neither extends nor revokes while the directory is down', async () => {
    const token = await tokenOf('alice');
    outage = true;

    expect((await refresh(token)).status).toBe(503);

    outage = false;
    expect((await refresh(token)).status).toBe(200);
  });
});
