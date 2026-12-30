import { beforeEach, describe, expect, it, mock } from 'bun:test';
import { Database } from 'bun:sqlite';
import { applySchema } from '../db.js';
import { DirectoryUnavailableError, type Directory, type DirectoryUser } from '../services/ldap.js';
import type { OidcIdentity, OidcProvider } from '../services/oidc.js';

let db: Database;

mock.module('../db.js', () => ({
  getDatabase: () => db,
  applySchema,
}));

const SECRET = 'test-secret-at-least-32-chars-long-xx';

let identity: OidcIdentity;
const people = new Map<string, DirectoryUser>();
let outage = false;
let clock = 0;

const provider: OidcProvider = {
  authorizationUrl: async ({ state }) => `https://sso.example.com/authorize?state=${state}`,
  redeem: async () => identity,
};

const directory: Directory = {
  authenticate: async (username) => people.get(username) ?? null,
  find: async (username) => {
    if (outage) throw new DirectoryUnavailableError(new Error('down'));
    return people.get(username) ?? null;
  },
};

const oidc = {
  provider,
  config: {
    redirectUrl: 'https://music.example.com/api/auth/oidc/callback',
    roleGroups: { admin: 'music-admins' },
    defaultRole: undefined,
  },
};

async function makeApp(withDirectory: Directory | null = null) {
  const { authRoutes } = await import('./auth.js');
  return authRoutes(SECRET, '30d', false, true, withDirectory, oidc);
}

type App = Awaited<ReturnType<typeof makeApp>>;

const cookieOf = (res: Response) => res.headers.get('set-cookie')!.split(';')[0]!;

/** `/start` then `/callback`, the way one browser would. */
async function roundTrip(app: App) {
  const start = await app.request('/oidc/start');
  const state = new URL(start.headers.get('location')!).searchParams.get('state')!;
  const callback = await app.request(`/oidc/callback?code=c&state=${state}`, {
    headers: { Cookie: cookieOf(start) },
  });
  const fragment = callback.headers.get('location')!.split('#')[1]!;
  return { start, state, callback, fragment };
}

function exchange(app: App, ticket: string, cookie: string) {
  return app.request('/oidc/exchange', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: cookie },
    body: JSON.stringify({ ticket }),
  });
}

async function signIn(app: App) {
  const { callback, fragment } = await roundTrip(app);
  const res = await exchange(app, fragment.replace('sso=', ''), cookieOf(callback));
  return (await res.json()) as { token: string; user: { username: string; role: string } };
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
  identity = { subject: 'sso|1', username: 'ada', groups: ['music-admins'] };
  people.clear();
  outage = false;
  clock = 0;
});

describe('OpenID Connect sign-in', () => {
  it('reports itself off without a provider', async () => {
    const { authRoutes } = await import('./auth.js');
    const app = authRoutes(SECRET, '30d', false);

    expect(await (await app.request('/oidc/status')).json()).toEqual({ enabled: false });
    expect((await app.request('/oidc/start')).status).toBe(404);
  });

  it('creates an account with the role the groups map to', async () => {
    const session = await signIn(await makeApp());

    expect(session.user).toMatchObject({ username: 'ada', role: 'admin' });
    expect(accounts()).toEqual([{ username: 'ada', role: 'admin', auth_source: 'oidc' }]);
  });

  it('refuses someone in no mapped group', async () => {
    identity.groups = [];

    const { fragment } = await roundTrip(await makeApp());

    expect(fragment).toBe('sso_error=NOT_AUTHORIZED');
    expect(accounts()).toEqual([]);
  });

  it('never takes over a local account', async () => {
    db.run("INSERT INTO users (id, username, password_hash, role) VALUES ('1','ada','x','user')");

    const { fragment } = await roundTrip(await makeApp());

    expect(fragment).toBe('sso_error=USERNAME_TAKEN');
  });

  it('refuses a username that moved to another identity', async () => {
    const app = await makeApp();
    await signIn(app);
    identity.subject = 'sso|2';

    const { fragment } = await roundTrip(app);

    expect(fragment).toBe('sso_error=ACCOUNT_MISMATCH');
  });

  it('refuses a callback from another browser', async () => {
    const app = await makeApp();
    const { state } = await roundTrip(app);

    const res = await app.request(`/oidc/callback?code=c&state=${state}`);

    expect(res.headers.get('location')).toBe('/login#sso_error=OIDC_EXPIRED');
  });

  it('gives a ticket out once, and only to the browser that signed in', async () => {
    const app = await makeApp();
    const { callback, fragment } = await roundTrip(app);
    const ticket = fragment.replace('sso=', '');

    expect((await exchange(app, ticket, 'nicotind_oidc=other')).status).toBe(401);
    expect((await exchange(app, ticket, cookieOf(callback))).status).toBe(200);
    expect((await exchange(app, ticket, cookieOf(callback))).status).toBe(401);
  });

  it('lets a ticket expire', async () => {
    const { oidcRoutes } = await import('./oidc.js');
    const app = oidcRoutes({
      jwtSecret: SECRET,
      jwtExpiresIn: '30d',
      directory: null,
      oidc,
      now: () => clock,
    });
    const start = await app.request('/start');
    const state = new URL(start.headers.get('location')!).searchParams.get('state')!;
    const callback = await app.request(`/callback?code=c&state=${state}`, {
      headers: { Cookie: cookieOf(start) },
    });
    const ticket = callback.headers.get('location')!.split('sso=')[1]!;
    clock = 61_000;

    const res = await app.request('/exchange', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: cookieOf(callback) },
      body: JSON.stringify({ ticket }),
    });

    expect(res.status).toBe(401);
  });

  it('does not extend a session nothing can re-check', async () => {
    const app = await makeApp();
    const { token } = await signIn(app);

    const res = await app.request('/refresh', {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}` },
    });

    expect(await res.json()).toEqual({ token });
  });
});

describe('OpenID Connect with a directory', () => {
  const PASSWORD = 'anything';

  it('takes the role from the directory, not from the claims', async () => {
    people.set('ada', { username: 'ada', role: 'listener' });

    const session = await signIn(await makeApp(directory));

    expect(session.user.role).toBe('listener');
  });

  it('refuses someone the directory does not know', async () => {
    const { fragment } = await roundTrip(await makeApp(directory));

    expect(fragment).toBe('sso_error=NOT_AUTHORIZED');
    expect(accounts()).toEqual([]);
  });

  it('shares one account with password sign-in through the directory', async () => {
    people.set('ada', { username: 'ada', role: 'user' });
    const app = await makeApp(directory);
    await app.request('/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'ada', password: PASSWORD }),
    });

    await signIn(app);

    expect(accounts()).toEqual([{ username: 'ada', role: 'user', auth_source: 'ldap' }]);
  });

  it('reports an unreachable directory', async () => {
    outage = true;

    const { fragment } = await roundTrip(await makeApp(directory));

    expect(fragment).toBe('sso_error=DIRECTORY_UNAVAILABLE');
  });
});
