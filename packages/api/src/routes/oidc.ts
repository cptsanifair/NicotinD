/**
 * `/api/auth/oidc` (docs/oidc.md). The browser leaves for the provider from
 * `/start`, comes back to `/callback`, and trades a one-time ticket for the
 * session token at `/exchange`, so no token ever travels in a URL.
 */
import { Hono, type Context } from 'hono';
import { deleteCookie, getCookie, setCookie } from 'hono/cookie';
import { randomBytes } from 'node:crypto';
import { asRole, createLogger, type OidcConfig } from '@nicotind/core';
import { getDatabase } from '../db.js';
import { signJwt } from '../middleware/auth.js';
import { adoptExternalAccount, type DirectorySignIn } from '../services/directory-accounts.js';
import { DirectoryUnavailableError, roleForGroups, type Directory } from '../services/ldap.js';
import { createOidcProvider, type OidcIdentity, type OidcProvider } from '../services/oidc.js';
import { touchLastSeen } from '../services/user-last-seen.js';

const log = createLogger('oidc');

const COOKIE = 'nicotind_oidc';
const COOKIE_PATH = '/api/auth/oidc';
const SIGN_IN_TTL_MS = 10 * 60_000;
const TICKET_TTL_MS = 60_000;
/** `/start` is public, so what it remembers has to be bounded. */
const MAX_PENDING = 500;

export interface OidcSignIn {
  provider: OidcProvider;
  config: Pick<OidcConfig, 'redirectUrl' | 'label' | 'roleGroups' | 'defaultRole'>;
}

export function oidcSignInFrom(config: OidcConfig, directory: Directory | null): OidcSignIn {
  const mapped = Object.values(config.roleGroups).some(Boolean);
  if (!directory && !mapped && !config.defaultRole) {
    throw new Error('OIDC without LDAP needs a role group or a default role');
  }
  return { provider: createOidcProvider(config), config };
}

/** Values that may be read once, within their lifetime. */
class OneTime<T> {
  private readonly entries = new Map<string, { value: T; expires: number }>();

  constructor(
    private readonly ttlMs: number,
    private readonly now: () => number,
  ) {}

  put(key: string, value: T): void {
    if (this.entries.size >= MAX_PENDING) {
      this.entries.delete(this.entries.keys().next().value!);
    }
    this.entries.set(key, { value, expires: this.now() + this.ttlMs });
  }

  take(key: string): T | null {
    const entry = this.entries.get(key);
    this.entries.delete(key);
    return entry && entry.expires > this.now() ? entry.value : null;
  }
}

const secret = () => randomBytes(32).toString('base64url');

export interface OidcRoutesDeps {
  jwtSecret: string;
  jwtExpiresIn: string;
  directory: Directory | null;
  oidc: OidcSignIn | null;
  now?: () => number;
}

export function oidcRoutes({
  jwtSecret,
  jwtExpiresIn,
  directory,
  oidc,
  now = Date.now,
}: OidcRoutesDeps) {
  const app = new Hono();

  app.get('/status', (c) =>
    c.json({ enabled: !!oidc, ...(oidc?.config.label ? { label: oidc.config.label } : {}) }),
  );
  if (!oidc) return app;

  const { provider, config } = oidc;
  const signIns = new OneTime<{ nonce: string; codeVerifier: string }>(SIGN_IN_TTL_MS, now);
  const tickets = new OneTime<string>(TICKET_TTL_MS, now);

  // Ties each step to the browser that started the sign-in, so nobody can be
  // signed in to an account through a link someone else prepared.
  const bind = (c: Context, value: string) =>
    setCookie(c, COOKIE, value, {
      path: COOKIE_PATH,
      httpOnly: true,
      sameSite: 'Lax',
      secure: config.redirectUrl.startsWith('https:'),
      maxAge: SIGN_IN_TTL_MS / 1000,
    });
  const fail = (c: Context, code: string) => c.redirect(`/login#sso_error=${code}`);

  app.get('/start', async (c) => {
    const state = secret();
    const checks = { state, nonce: secret(), codeVerifier: secret() };
    let url: string;
    try {
      url = await provider.authorizationUrl(checks);
    } catch (err) {
      log.error({ err: String(err) }, 'OIDC provider unreachable');
      return fail(c, 'OIDC_UNAVAILABLE');
    }
    signIns.put(state, checks);
    bind(c, state);
    return c.redirect(url);
  });

  async function accountFor(identity: OidcIdentity): Promise<DirectorySignIn> {
    const db = getDatabase();
    const { subject } = identity;
    if (!directory) {
      const role = roleForGroups(identity.groups, config);
      return adoptExternalAccount(
        db,
        { username: identity.username, role },
        { source: 'oidc', subject },
      );
    }
    // The directory, not the provider's claims, decides who exists and as what.
    try {
      const found = await directory.find(identity.username);
      return await adoptExternalAccount(db, found ?? { username: identity.username, role: null }, {
        source: 'ldap',
        subject,
      });
    } catch (err) {
      if (!(err instanceof DirectoryUnavailableError)) throw err;
      return { ok: false, code: 'DIRECTORY_UNAVAILABLE' };
    }
  }

  app.get('/callback', async (c) => {
    const state = c.req.query('state') ?? '';
    const checks = state && getCookie(c, COOKIE) === state ? signIns.take(state) : null;
    if (!checks) return fail(c, 'OIDC_EXPIRED');

    let identity: OidcIdentity;
    try {
      identity = await provider.redeem(new URL(c.req.url).search, { state, ...checks });
    } catch (err) {
      // The message only: the error object carries the callback's code.
      log.warn({ err: String(err) }, 'OIDC sign-in refused');
      return fail(c, 'OIDC_FAILED');
    }

    const result = await accountFor(identity);
    if (!result.ok) return fail(c, result.code);

    const ticket = secret();
    tickets.put(ticket, result.user.id);
    bind(c, ticket);
    return c.redirect(`/login#sso=${ticket}`);
  });

  app.post('/exchange', async (c) => {
    const body = await c.req.json<{ ticket?: unknown }>().catch(() => ({ ticket: undefined }));
    const ticket = typeof body.ticket === 'string' ? body.ticket : '';
    const userId = ticket && getCookie(c, COOKIE) === ticket ? tickets.take(ticket) : null;
    const db = getDatabase();
    const user = userId
      ? db
          .query<{ id: string; username: string; role: string }, [string]>(
            "SELECT id, username, role FROM users WHERE id = ? AND COALESCE(status, 'active') = 'active'",
          )
          .get(userId)
      : null;
    if (!user) {
      return c.json({ error: 'Sign-in expired — try again', code: 'OIDC_EXPIRED' }, 401);
    }
    deleteCookie(c, COOKIE, { path: COOKIE_PATH });
    touchLastSeen(db, user.id, now(), { force: true });
    const token = await signJwt(
      { sub: user.id, username: user.username, role: asRole(user.role) },
      jwtSecret,
      jwtExpiresIn,
    );
    return c.json({ token, user }, 200);
  });

  return app;
}
