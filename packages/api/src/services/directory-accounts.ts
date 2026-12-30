/**
 * The NicotinD account behind an externally proven user (`users.auth_source` is
 * 'ldap' or 'oidc'): one account per username, whichever way the person signs
 * in. The directory or provider owns the password and the role; a local account
 * is never taken over by an external user of the same name.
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
  | 'ACCOUNT_MISMATCH'
  | 'DIRECTORY_UNAVAILABLE';

export type DirectorySignIn =
  | { ok: true; user: { id: string; username: string; role: Role } }
  | { ok: false; code: DirectorySignInCode };

interface AccountRow {
  id: string;
  username: string;
  auth_source: string;
  oidc_subject: string | null;
  status: string;
}

function findByName(db: Database, username: string): AccountRow[] {
  return db
    .query<AccountRow, [string]>(
      "SELECT id, username, auth_source, oidc_subject, COALESCE(status, 'active') AS status FROM users WHERE username = ? COLLATE NOCASE",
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
  return adoptExternalAccount(db, found, { source: 'ldap' });
}

export interface ExternalLink {
  source: 'ldap' | 'oidc';
  /** OpenID sign-ins only: binds the account to this provider identity. */
  subject?: string;
}

/** Finds or creates the account of a person somebody else has already proven. */
export async function adoptExternalAccount(
  db: Database,
  found: DirectoryUser,
  { source, subject }: ExternalLink,
): Promise<DirectorySignIn> {
  // Hashed before the lookup so that lookup and insert stay in one tick.
  const unusableHash = await hashPassword(randomBytes(32).toString('base64url'));

  const sameName = findByName(db, found.username);
  const account = sameName.find((row) => row.auth_source !== 'local');
  if (!account && sameName.length > 0) return { ok: false, code: 'USERNAME_TAKEN' };
  if (account?.status === 'disabled') return { ok: false, code: 'ACCOUNT_DISABLED' };
  // A username can be handed to someone else; a provider subject cannot.
  if (subject && account?.oidc_subject && account.oidc_subject !== subject) {
    return { ok: false, code: 'ACCOUNT_MISMATCH' };
  }
  if (!found.role) {
    if (account) bumpSessionVersion(db, account.id);
    return { ok: false, code: 'NOT_AUTHORIZED' };
  }

  if (account) {
    db.run(
      'UPDATE users SET role = ?, auth_source = ?, oidc_subject = COALESCE(?, oidc_subject) WHERE id = ?',
      [found.role, source, subject ?? null, account.id],
    );
    return { ok: true, user: { id: account.id, username: account.username, role: found.role } };
  }

  const id = randomUUID();
  db.transaction(() => {
    db.run(
      'INSERT INTO users (id, username, password_hash, role, auth_source, oidc_subject) VALUES (?, ?, ?, ?, ?, ?)',
      [id, found.username, unusableHash, found.role, source, subject ?? null],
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
