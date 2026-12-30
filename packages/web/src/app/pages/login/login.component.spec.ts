import { afterEach, describe, expect, it, vi } from 'vitest';
import { TestBed } from '@angular/core/testing';
import { ActivatedRoute, provideRouter, Router } from '@angular/router';
import { signal } from '@angular/core';
import { of, throwError } from 'rxjs';
import BASE_CATALOG from '../../../../public/i18n/en.json';
import { LoginComponent } from './login.component';
import { AuthApiService } from '../../services/api/auth-api.service';
import { AuthService } from '../../services/auth.service';
import { TvProfileService } from '../../services/tv-profile.service';

// The TV panel mints a sign-in request on init; keep it off the network.
vi.mock('../../lib/pairing', () => ({
  requestTvLogin: vi.fn(() => new Promise(() => {})),
  pollTvLoginClaim: vi.fn(),
}));

async function mount(
  over: {
    recovery?: boolean | 'error';
    tv?: boolean;
    sso?: { label?: string };
    fragment?: string;
  } = {},
) {
  document.documentElement.classList.toggle('tv-build', over.tv === true);
  TestBed.resetTestingModule();
  const api = {
    getRegistrationStatus: vi.fn(() => of({ enabled: false })),
    getRecoveryStatus: vi.fn(() =>
      over.recovery === 'error'
        ? throwError(() => new Error('down'))
        : of({ enabled: over.recovery ?? false }),
    ),
    getOidcStatus: vi.fn(() => of({ enabled: !!over.sso, ...over.sso })),
    exchangeOidcTicket: vi.fn(() =>
      of({ token: 't', user: { id: '1', username: 'ada', role: 'user' } }),
    ),
    login: vi.fn(),
    register: vi.fn(),
  };
  const auth = { login: vi.fn() };
  await TestBed.configureTestingModule({
    imports: [LoginComponent],
    providers: [
      provideRouter([]),
      { provide: AuthApiService, useValue: api },
      { provide: AuthService, useValue: auth },
      { provide: TvProfileService, useValue: { profiles: signal([]) } },
    ],
  }).compileComponents();
  const router = TestBed.inject(Router);
  vi.spyOn(router, 'navigate').mockResolvedValue(true);
  const navigateByUrl = vi.spyOn(router, 'navigateByUrl').mockResolvedValue(true);
  TestBed.inject(ActivatedRoute).snapshot.fragment = over.fragment ?? null;
  const fixture = TestBed.createComponent(LoginComponent);
  fixture.detectChanges();
  await fixture.whenStable();
  fixture.detectChanges();
  const el = fixture.nativeElement as HTMLElement;
  const q = (id: string) => el.querySelector(`[data-testid="${id}"]`) as HTMLElement | null;
  return { fixture, el, q, api, auth, navigateByUrl, cmp: fixture.componentInstance };
}

afterEach(() => document.documentElement.classList.remove('tv-build'));

describe('LoginComponent — forgot password (docs/email-invitations.md, increment 5)', () => {
  it('links to /forgot-password when recovery is on', async () => {
    const { q } = await mount({ recovery: true });
    const link = q('login-forgot-link');
    expect(link?.getAttribute('href')).toBe('/forgot-password');
    expect(link?.textContent?.trim()).toBe('login.forgot');
    expect(q('login-forgot-ask-admin')).toBeNull();
    expect(BASE_CATALOG['login.forgot']).toBeTruthy();
  });

  it('says to ask the admin when recovery is off, or its status is unknown', async () => {
    for (const recovery of [false, 'error'] as const) {
      const { q } = await mount({ recovery });
      expect(q('login-forgot-link')).toBeNull();
      expect(q('login-forgot-ask-admin')?.textContent?.trim()).toBe('login.forgotAskAdmin');
    }
    expect(BASE_CATALOG['login.forgotAskAdmin']).toBeTruthy();
  });

  it('is hidden while registering', async () => {
    const { q, cmp, fixture } = await mount({ recovery: true });
    cmp.toggleMode();
    fixture.detectChanges();
    expect(q('login-forgot-link')).toBeNull();
  });

  it('never appears on TV, and the TV never asks', async () => {
    const { q, api } = await mount({ recovery: true, tv: true });
    expect(q('login-forgot-link')).toBeNull();
    expect(q('login-forgot-ask-admin')).toBeNull();
    expect(api.getRecoveryStatus).not.toHaveBeenCalled();
  });
});

describe('LoginComponent — single sign-on (docs/oidc.md)', () => {
  it('links to the provider under the configured label', async () => {
    const { q } = await mount({ sso: { label: 'Home account' } });
    expect(q('login-sso')?.getAttribute('href')).toBe('/api/auth/oidc/start');
    expect(q('login-sso')?.textContent?.trim()).toBe('Home account');
  });

  it('offers nothing when the server has no provider', async () => {
    const { q } = await mount();
    expect(q('login-sso')).toBeNull();
  });

  it('turns the ticket the provider round trip ends with into a session', async () => {
    const { api, auth, navigateByUrl } = await mount({ sso: {}, fragment: 'sso=abc' });
    expect(api.exchangeOidcTicket).toHaveBeenCalledWith('abc');
    expect(auth.login).toHaveBeenCalledWith('t', 'ada', 'user');
    expect(navigateByUrl).toHaveBeenCalledWith('/');
  });

  it('says why the provider round trip was refused', async () => {
    const { q } = await mount({ sso: {}, fragment: 'sso_error=NOT_AUTHORIZED' });
    expect(q('login-error')?.textContent?.trim()).toBe('errors.ssoNotAuthorized');
  });

  it('offers nothing on TV', async () => {
    const { q } = await mount({ tv: true, sso: {} });
    expect(q('login-sso')).toBeNull();
  });
});
