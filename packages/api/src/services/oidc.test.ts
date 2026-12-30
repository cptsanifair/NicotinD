import { describe, expect, it } from 'bun:test';
import { identityFrom } from './oidc.js';

const names = { usernameClaim: 'preferred_username', groupsClaim: 'groups' };
const issuer = 'https://sso.example.com';

describe('identityFrom', () => {
  it('binds the identity to issuer and subject', () => {
    const claims = { sub: '1', preferred_username: 'ada', groups: ['a', 2, 'b'] };

    expect(identityFrom(claims, issuer, names)).toEqual({
      subject: `${issuer}|1`,
      username: 'ada',
      groups: ['a', 'b'],
    });
  });

  it('refuses claims without a username', () => {
    expect(() => identityFrom({ sub: '1' }, issuer, names)).toThrow('preferred_username');
  });
});
