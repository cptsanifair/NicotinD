# OpenID Connect sign-in

Optional single sign-on through an OpenID Connect provider (Authelia, Authentik, Keycloak and
alike). Off unless `NICOTIND_OIDC_ISSUER` (or an `oidc:` block in the config file) is set. The login
page then gets a second button; username and password sign-in stay as they are.

## How a sign-in works

Authorization code flow with PKCE; state and nonce are checked. The browser returns to
`/api/auth/oidc/callback` and trades a one-time ticket for the session, so no token travels in a
URL. Both steps are bound to the browser that started them.

The first sign-in creates the account. Public self-registration is closed while OIDC is on.

## Accounts and roles

There is one account per username:

- A **local** account is never taken over by someone the provider calls the same.
- With [LDAP](ldap.md) on, both ways of signing in share the account. The provider only proves who
  the person is: the **directory** decides whether they exist and which role they get, and the
  `NICOTIND_OIDC_*_GROUP` variables are ignored.
- Without LDAP, the role comes from the groups claim, mapped like the
  [LDAP role groups](ldap.md#roles): no matching group and no default role means no access, and
  nobody becomes `admin` without the admin group.

An account is bound to the provider's `issuer` and `sub` at its first OIDC sign-in. The same
username arriving with another `sub` is refused; this protects against a name given to a new person.
If the provider loses its subject identifiers (a reset Authelia database, a new issuer URL), clear
`users.oidc_subject` for the affected accounts.

The username claim is how the two sources are matched, so the provider must not let people choose it.

## How long a session lasts

With LDAP on, the session slides as long as the directory grants a role. Without LDAP nothing can
re-check the person, so the session is **not** extended: after 30 days they sign in again. A device
paired from that session gets its own 30 days. Removing
someone at the provider does not end a running session; disable the account in NicotinD for that.
Subsonic API keys and media keys are unaffected either way.

## Not covered

The Android, iOS and TV apps do not offer the button; they keep using username and password, which
with LDAP means the LDAP password. Accounts that only ever signed in through OIDC have no password,
so they cannot set an account email address themselves.

## Settings

| Variable | Default | Meaning |
| --- | --- | --- |
| `NICOTIND_OIDC_ISSUER` | *(unset)* | `https://` issuer URL; discovery is read from it |
| `NICOTIND_OIDC_CLIENT_ID` | — | Client registered at the provider |
| `NICOTIND_OIDC_CLIENT_SECRET_FILE` | — | File holding its secret (preferred) |
| `NICOTIND_OIDC_CLIENT_SECRET` | — | Its secret, if no file is given |
| `NICOTIND_OIDC_REDIRECT_URL` | — | `https://<this server>/api/auth/oidc/callback` |
| `NICOTIND_OIDC_SCOPES` | `openid profile groups` | Requested scopes |
| `NICOTIND_OIDC_USERNAME_CLAIM` | `preferred_username` | Becomes the NicotinD username |
| `NICOTIND_OIDC_GROUPS_CLAIM` | `groups` | Compared with the group variables |
| `NICOTIND_OIDC_ADMIN_GROUP`, `_REFINER_GROUP`, `_USER_GROUP`, `_LISTENER_GROUP` | *(unset)* | Role groups, without LDAP |
| `NICOTIND_OIDC_DEFAULT_ROLE` | *(unset)* | `listener`, `user` or `refiner`, without LDAP |
| `NICOTIND_OIDC_LABEL` | *(translated)* | Text of the sign-in button |
| `NICOTIND_OIDC_CA_FILE` | *(unset)* | PEM of a private CA |

## Example: Authelia

The client in Authelia's configuration (the secret is stored there as a digest):

```yaml
identity_providers:
  oidc:
    clients:
      - client_id: nicotind
        client_name: NicotinD
        client_secret: '<digest from: authelia crypto hash generate pbkdf2>'
        redirect_uris: ['https://music.example.com/api/auth/oidc/callback']
        scopes: [openid, profile, groups]
        authorization_policy: one_factor
        require_pkce: true
        pkce_challenge_method: S256
        token_endpoint_auth_method: client_secret_basic
```

And in NicotinD, next to the LDAP settings:

```bash
NICOTIND_OIDC_ISSUER=https://auth.example.com
NICOTIND_OIDC_CLIENT_ID=nicotind
NICOTIND_OIDC_CLIENT_SECRET_FILE=/run/secrets/oidc_client_secret
NICOTIND_OIDC_REDIRECT_URL=https://music.example.com/api/auth/oidc/callback
```
