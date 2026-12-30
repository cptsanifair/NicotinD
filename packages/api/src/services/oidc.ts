/**
 * OpenID Connect authorization code flow with PKCE (docs/oidc.md). Protocol and
 * token checks are openid-client's; this turns its result into claims.
 */
import { readFileSync } from 'node:fs';
import * as oidc from 'openid-client';
import type { OidcConfig } from '@nicotind/core';

const TIMEOUT_S = 10;

export interface OidcChecks {
  state: string;
  nonce: string;
  codeVerifier: string;
}

export interface OidcIdentity {
  /** `issuer|sub`, the only claim pair a provider guarantees to stay unique. */
  subject: string;
  username: string;
  groups: string[];
}

export interface OidcProvider {
  authorizationUrl(checks: OidcChecks): Promise<string>;
  /** `callbackQuery` is the query string the provider sent the browser back with. */
  redeem(callbackQuery: string, checks: OidcChecks): Promise<OidcIdentity>;
}

export function identityFrom(
  claims: Record<string, unknown>,
  issuer: string,
  config: Pick<OidcConfig, 'usernameClaim' | 'groupsClaim'>,
): OidcIdentity {
  const username = claims[config.usernameClaim];
  if (typeof username !== 'string' || !username || typeof claims.sub !== 'string') {
    throw new Error(`The provider sent no usable "${config.usernameClaim}" claim`);
  }
  const raw = claims[config.groupsClaim];
  const groups = (Array.isArray(raw) ? raw : [raw]).filter((g) => typeof g === 'string');
  return { subject: `${issuer}|${claims.sub}`, username, groups };
}

export function createOidcProvider(config: OidcConfig): OidcProvider {
  const ca = config.caFile ? readFileSync(config.caFile, 'utf-8') : null;
  const fetchWithCa: oidc.CustomFetch = (url, options) =>
    fetch(url, {
      ...(options as RequestInit),
      signal: AbortSignal.timeout(TIMEOUT_S * 1000),
      tls: { ca: ca! },
    });

  let discovered: Promise<oidc.Configuration> | null = null;
  // Discovered on first use and retried after a failure, so a provider that is
  // down at boot does not keep the server from starting.
  function discover(): Promise<oidc.Configuration> {
    discovered ??= oidc
      .discovery(
        new URL(config.issuer),
        config.clientId,
        undefined,
        oidc.ClientSecretBasic(config.clientSecret),
        {
          timeout: TIMEOUT_S,
          ...(ca ? { [oidc.customFetch]: fetchWithCa } : {}),
        },
      )
      .catch((err: unknown) => {
        discovered = null;
        throw err;
      });
    return discovered;
  }

  return {
    async authorizationUrl({ state, nonce, codeVerifier }) {
      return oidc.buildAuthorizationUrl(await discover(), {
        redirect_uri: config.redirectUrl,
        scope: config.scopes,
        state,
        nonce,
        code_challenge: await oidc.calculatePKCECodeChallenge(codeVerifier),
        code_challenge_method: 'S256',
      }).href;
    },

    async redeem(callbackQuery, { state, nonce, codeVerifier }) {
      const client = await discover();
      const callback = new URL(config.redirectUrl);
      callback.search = callbackQuery;
      const tokens = await oidc.authorizationCodeGrant(client, callback, {
        expectedState: state,
        expectedNonce: nonce,
        pkceCodeVerifier: codeVerifier,
        idTokenExpected: true,
      });
      const idToken = tokens.claims()!;
      // Providers may leave name and groups out of the ID token (Authelia does).
      const userInfo = client.serverMetadata().userinfo_endpoint
        ? await oidc.fetchUserInfo(client, tokens.access_token, idToken.sub)
        : {};
      return identityFrom({ ...idToken, ...userInfo }, client.serverMetadata().issuer, config);
    },
  };
}
