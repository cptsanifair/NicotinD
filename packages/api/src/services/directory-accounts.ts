/**
 * The NicotinD account behind a directory user (`users.auth_source = 'ldap'`).
 * The directory owns the password and the role; a local account is never taken
 * over by a directory user of the same name.
 */
import { randomBytes, randomUUID } from 'node:crypto';
import type { Database } from 'bun:sqlite';
import { hashPassword, type Role } from '@nicotind/core';
import { recordAudit } from './audit-log.js';
import { bumpSessionVersion } from './session-version.js';
import { DirectoryUnavailableError, type Directory, type DirectoryUser } from './ldap.js';

export function isDirectoryUser(db: Database, userId: string): boolean {
  const row = db
    .query<{ auth_source: string }, [string]>('SELECT auth_source FROM users WHERE id = ?')
    .get(userId);
  return !!row && row.auth_source !== 'local';
}

export type DirectorySignInCode =
  | 'INVALID_CREDENTIALS'
  | 'NOT_AUTHORIZED'
  | 'ACCOUNT_DISABLED'
  | 'USERNAME_TAKEN'
  | 'DIRECTORY_UNAVAILABLE';

export type DirectorySignIn =
  | { ok: true; user: { id: string; username: string; role: Role } }
  | { ok: false; code: DirectorySignInCode };

interface AccountRow {
  id: string;
  username: string;
  auth_source: string;
  status: string;
}

function findByName(db: Database, username: string): AccountRow[] {
  return db
    .query<AccountRow, [string]>(
      "SELECT id, username, auth_source, COALESCE(status, 'active') AS status FROM users WHERE username = ? COLLATE NOCASE",
    )
    .all(username);
}

export async function signInWithDirectory(
  db: Database,
  directory: Directory,
  username: string,
  password: string,
): Promise<DirectorySignIn> {
  let found: DirectoryUser | null;
  try {
    found = await directory.authenticate(username, password);
  } catch (err) {
    if (err instanceof DirectoryUnavailableError) {
      return { ok: false, code: 'DIRECTORY_UNAVAILABLE' };
    }
    throw err;
  }
  if (!found) return { ok: false, code: 'INVALID_CREDENTIALS' };

  // Hashed before the lookup so that lookup and insert stay in one tick.
  const unusableHash = await hashPassword(randomBytes(32).toString('base64url'));

  const sameName = findByName(db, found.username);
  const account = sameName.find((row) => row.auth_source === 'ldap');
  if (!account && sameName.length > 0) return { ok: false, code: 'USERNAME_TAKEN' };
  if (account?.status === 'disabled') return { ok: false, code: 'ACCOUNT_DISABLED' };
  if (!found.role) {
    if (account) bumpSessionVersion(db, account.id);
    return { ok: false, code: 'NOT_AUTHORIZED' };
  }

  if (account) {
    db.run('UPDATE users SET role = ? WHERE id = ?', [found.role, account.id]);
    return { ok: true, user: { id: account.id, username: account.username, role: found.role } };
  }

  const id = randomUUID();
  db.transaction(() => {
    db.run(
      "INSERT INTO users (id, username, password_hash, role, auth_source) VALUES (?, ?, ?, ?, 'ldap')",
      [id, found.username, unusableHash, found.role],
    );
    db.run('INSERT INTO user_settings (user_id) VALUES (?)', [id]);
  })();
  recordAudit(db, { sub: id, username: found.username }, 'user.directory-create', {
    targetKind: 'user',
    targetId: id,
    detail: found.role,
  });
  return { ok: true, user: { id, username: found.username, role: found.role } };
}

export type DirectoryRenewal =
  { ok: true; role: Role } | { ok: false; code: 'SESSION_REVOKED' | 'DIRECTORY_UNAVAILABLE' };

/**
 * A directory account keeps its session only while the directory still grants
 * it a role. An unreachable directory revokes nothing and extends nothing.
 */
export async function renewDirectorySession(
  db: Database,
  directory: Directory | null,
  account: { id: string; username: string },
): Promise<DirectoryRenewal> {
  let found: DirectoryUser | null = null;
  try {
    found = directory ? await directory.find(account.username) : null;
  } catch (err) {
    if (err instanceof DirectoryUnavailableError) {
      return { ok: false, code: 'DIRECTORY_UNAVAILABLE' };
    }
    throw err;
  }
  if (!found?.role) {
    bumpSessionVersion(db, account.id);
    return { ok: false, code: 'SESSION_REVOKED' };
  }
  db.run('UPDATE users SET role = ? WHERE id = ?', [found.role, account.id]);
  return { ok: true, role: found.role };
}
