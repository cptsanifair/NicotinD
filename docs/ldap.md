# LDAP sign-in

Optional sign-in against a directory server (OpenLDAP, Synology LDAP Server and alike). Off unless
`NICOTIND_LDAP_URL` (or an `ldap:` block in the config file) is set. Local accounts keep working.
Single sign-on in front of the same directory: [oidc.md](oidc.md).

## How a sign-in works

1. A username that belongs to a **local** account is checked against that account only. A directory
   user of the same name can never take it over.
2. Otherwise NicotinD searches the user base with the service account, reads the person's groups and
   binds as the entry to prove the password. An empty password is refused before any bind.
3. The first successful sign-in creates the account, under the directory's spelling of the name. No
   account is created for someone without a role.

Public self-registration is closed while LDAP is on. Invitations and accounts an admin creates stay
local accounts.

## Roles

| Group variable | Role |
| --- | --- |
| `NICOTIND_LDAP_ADMIN_GROUP` | `admin` |
| `NICOTIND_LDAP_REFINER_GROUP` | `refiner` |
| `NICOTIND_LDAP_USER_GROUP` | `user` |
| `NICOTIND_LDAP_LISTENER_GROUP` | `listener` |

The highest matching role wins. Someone in none of them has no access, unless
`NICOTIND_LDAP_DEFAULT_ROLE` is set (`listener`, `user` or `refiner`; never `admin`). The directory
owns the role: it is applied at each sign-in and session renewal, and Admin → User Management cannot
change it. Passwords of directory accounts cannot be changed or reset in NicotinD either.

## Removing someone

When the app next renews its session, NicotinD looks the person up again. Without a role, all their
sessions end. If the directory cannot be reached, the current session keeps its expiry but is not
extended.

Subsonic API keys and the media key in cover and stream URLs are not tied to that renewal. **To cut
off access completely, also disable or delete the account in NicotinD.** A directory account is
matched by username, so a name given to a new person reuses the old account.

## Settings

| Variable | Default | Meaning |
| --- | --- | --- |
| `NICOTIND_LDAP_URL` | *(unset)* | `ldaps://host:636` or `ldap://host:389` |
| `NICOTIND_LDAP_START_TLS` | `false` | Upgrade an `ldap://` connection to TLS |
| `NICOTIND_LDAP_CA_FILE` | *(unset)* | PEM of a private CA. Certificates are always verified |
| `NICOTIND_LDAP_BIND_DN` | *(unset)* | Service account for searches; unset searches anonymously |
| `NICOTIND_LDAP_BIND_PASSWORD_FILE` | *(unset)* | File holding its password (preferred) |
| `NICOTIND_LDAP_BIND_PASSWORD` | *(unset)* | Its password, if no file is given |
| `NICOTIND_LDAP_USER_BASE_DN` | — | Where users are searched |
| `NICOTIND_LDAP_USER_FILTER` | `(uid={username})` | Must contain `{username}` |
| `NICOTIND_LDAP_USERNAME_ATTRIBUTE` | `uid` | Becomes the NicotinD username |
| `NICOTIND_LDAP_GROUP_BASE_DN` | — | Where groups are searched; needed for role groups |
| `NICOTIND_LDAP_GROUP_FILTER` | `(\|(member={dn})(uniqueMember={dn})(memberUid={username}))` | Groups of one person |
| `NICOTIND_LDAP_GROUP_NAME_ATTRIBUTE` | `cn` | Compared with the group variables |
| `NICOTIND_LDAP_DEFAULT_ROLE` | *(unset)* | See [Roles](#roles) |

Without `ldaps://` or StartTLS, passwords cross the network in clear text; the server logs a warning.

## Example: Synology LDAP Server

Replace the base DN with the one shown in the LDAP Server package.

```bash
NICOTIND_LDAP_URL=ldaps://ldap.example.com:636
NICOTIND_LDAP_BIND_DN=uid=nicotind,cn=users,dc=example,dc=com
NICOTIND_LDAP_BIND_PASSWORD_FILE=/run/secrets/ldap_bind_password
NICOTIND_LDAP_USER_BASE_DN=cn=users,dc=example,dc=com
NICOTIND_LDAP_GROUP_BASE_DN=cn=groups,dc=example,dc=com
NICOTIND_LDAP_ADMIN_GROUP=music-admins
NICOTIND_LDAP_LISTENER_GROUP=music-listeners
```
