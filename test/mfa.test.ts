import { jest } from '@jest/globals';
import { fetchMFAPreference, updateMFAPreference, setUpTOTP, verifyTOTPSetup } from '../src/methods/mfa';
import { UserUnAuthenticatedException, CodeMismatchException } from '../src/types';

function fakeResponse(status: number, body: unknown, headers: Record<string, string> = {}): Response {
  return {
    ok: status === 200,
    status,
    headers: new Headers(headers),
    json: async () => body,
  } as Response;
}

describe('mfa methods', () => {
  afterEach(() => { jest.restoreAllMocks(); });

  test('updateMFAPreference maps preferences and sends SetUserMFAPreference', async () => {
    const fetchMock = jest.fn<(url: string, init: RequestInit) => Promise<Response>>(async () => fakeResponse(200, {}));
    (global as unknown as { fetch: unknown }).fetch = fetchMock;

    await updateMFAPreference('https://e', 'at', { totp: 'PREFERRED', sms: 'ENABLED', email: 'DISABLED' });

    const init = fetchMock.mock.calls[0][1] as RequestInit;
    const headers = init.headers as Record<string, string>;
    expect(headers['X-Amz-Target']).toBe('AWSCognitoIdentityProviderService.SetUserMFAPreference');
    const body = JSON.parse(init.body as string);
    expect(body.AccessToken).toBe('at');
    expect(body.SoftwareTokenMfaSettings).toEqual({ Enabled: true, PreferredMfa: true });
    expect(body.SMSMfaSettings).toEqual({ Enabled: true });
    expect(body.EmailMfaSettings).toEqual({ Enabled: false });
  });

  test('updateMFAPreference sends NOT_PREFERRED as enabled but not preferred', async () => {
    const fetchMock = jest.fn<(url: string, init: RequestInit) => Promise<Response>>(async () => fakeResponse(200, {}));
    (global as unknown as { fetch: unknown }).fetch = fetchMock;

    await updateMFAPreference('https://e', 'at', { totp: 'NOT_PREFERRED' });

    const body = JSON.parse(fetchMock.mock.calls[0][1].body as string);
    expect(body.SoftwareTokenMfaSettings).toEqual({ Enabled: true, PreferredMfa: false });
    expect(body.SMSMfaSettings).toBeUndefined();
  });

  test('updateMFAPreference ignores a value it does not recognise instead of enabling MFA', async () => {
    const fetchMock = jest.fn<(url: string, init: RequestInit) => Promise<Response>>(async () => fakeResponse(200, {}));
    (global as unknown as { fetch: unknown }).fetch = fetchMock;

    await updateMFAPreference('https://e', 'at', { totp: { enabled: false } as unknown as 'DISABLED' });

    const body = JSON.parse(fetchMock.mock.calls[0][1].body as string);
    expect(body.SoftwareTokenMfaSettings).toBeUndefined();
  });

  test('updateMFAPreference turns passkey MFA on and sends the other enabled methods with it', async () => {
    const fetchMock = jest.fn<(url: string, init: RequestInit) => Promise<Response>>(async (_url, init) => {
      const target = (init.headers as Record<string, string>)['X-Amz-Target'];
      return target.endsWith('.GetUser')
        ? fakeResponse(200, { PreferredMfaSetting: 'SOFTWARE_TOKEN_MFA', UserMFASettingList: ['SOFTWARE_TOKEN_MFA', 'EMAIL_OTP'] })
        : fakeResponse(200, {});
    });
    (global as unknown as { fetch: unknown }).fetch = fetchMock;

    await updateMFAPreference('https://e', 'at', { webauthn: 'ENABLED' });

    const targets = fetchMock.mock.calls.map((c) => (c[1].headers as Record<string, string>)['X-Amz-Target']);
    expect(targets).toEqual([
      'AWSCognitoIdentityProviderService.GetUser',
      'AWSCognitoIdentityProviderService.SetUserMFAPreference',
    ]);
    const body = JSON.parse(fetchMock.mock.calls[1][1].body as string);
    expect(body.WebAuthnMfaSettings).toEqual({ Enabled: true });
    // Cognito needs another MFA method in the same request, so the current ones are sent unchanged.
    expect(body.SoftwareTokenMfaSettings).toEqual({ Enabled: true, PreferredMfa: true });
    expect(body.EmailMfaSettings).toEqual({ Enabled: true, PreferredMfa: false });
    expect(body.SMSMfaSettings).toBeUndefined();
  });

  test('updateMFAPreference turns passkey MFA off', async () => {
    const fetchMock = jest.fn<(url: string, init: RequestInit) => Promise<Response>>(async (_url, init) => {
      const target = (init.headers as Record<string, string>)['X-Amz-Target'];
      return target.endsWith('.GetUser')
        ? fakeResponse(200, { UserMFASettingList: ['SOFTWARE_TOKEN_MFA', 'WEB_AUTHN_MFA'] })
        : fakeResponse(200, {});
    });
    (global as unknown as { fetch: unknown }).fetch = fetchMock;

    await updateMFAPreference('https://e', 'at', { webauthn: 'DISABLED' });

    const body = JSON.parse(fetchMock.mock.calls[1][1].body as string);
    expect(body.WebAuthnMfaSettings).toEqual({ Enabled: false });
    // No preferred method on the user, so none is marked preferred.
    expect(body.SoftwareTokenMfaSettings).toEqual({ Enabled: true, PreferredMfa: false });
  });

  test('updateMFAPreference keeps the caller value for a method set in the same call as passkey MFA', async () => {
    const fetchMock = jest.fn<(url: string, init: RequestInit) => Promise<Response>>(async (_url, init) => {
      const target = (init.headers as Record<string, string>)['X-Amz-Target'];
      return target.endsWith('.GetUser')
        ? fakeResponse(200, { PreferredMfaSetting: 'SOFTWARE_TOKEN_MFA', UserMFASettingList: ['SOFTWARE_TOKEN_MFA'] })
        : fakeResponse(200, {});
    });
    (global as unknown as { fetch: unknown }).fetch = fetchMock;

    await updateMFAPreference('https://e', 'at', { totp: 'NOT_PREFERRED', webauthn: 'ENABLED' });

    const body = JSON.parse(fetchMock.mock.calls[1][1].body as string);
    expect(body.SoftwareTokenMfaSettings).toEqual({ Enabled: true, PreferredMfa: false });
    expect(body.WebAuthnMfaSettings).toEqual({ Enabled: true });
  });

  test('updateMFAPreference without webauthn makes one request and sends no WebAuthnMfaSettings', async () => {
    const fetchMock = jest.fn<(url: string, init: RequestInit) => Promise<Response>>(async () => fakeResponse(200, {}));
    (global as unknown as { fetch: unknown }).fetch = fetchMock;

    await updateMFAPreference('https://e', 'at', { totp: 'PREFERRED' });

    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(JSON.parse(fetchMock.mock.calls[0][1].body as string).WebAuthnMfaSettings).toBeUndefined();
  });

  test('updateMFAPreference ignores a webauthn value it does not recognise', async () => {
    const fetchMock = jest.fn<(url: string, init: RequestInit) => Promise<Response>>(async () => fakeResponse(200, {}));
    (global as unknown as { fetch: unknown }).fetch = fetchMock;

    await updateMFAPreference('https://e', 'at', { webauthn: 'PREFERRED' as unknown as 'ENABLED' });

    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(JSON.parse(fetchMock.mock.calls[0][1].body as string).WebAuthnMfaSettings).toBeUndefined();
  });

  test('updateMFAPreference throws the typed error when not signed in', async () => {
    await expect(updateMFAPreference('https://e', '', { totp: 'ENABLED' })).rejects.toBeInstanceOf(UserUnAuthenticatedException);
  });

  test('setUpTOTP returns the secret and a valid otpauth URI', async () => {
    const fetchMock = jest.fn<(url: string, init: RequestInit) => Promise<Response>>(async () => fakeResponse(200, { SecretCode: 'ABC123SECRET' }));
    (global as unknown as { fetch: unknown }).fetch = fetchMock;

    const details = await setUpTOTP('https://e', 'at', undefined);

    const init = fetchMock.mock.calls[0][1] as RequestInit;
    const headers = init.headers as Record<string, string>;
    expect(headers['X-Amz-Target']).toBe('AWSCognitoIdentityProviderService.AssociateSoftwareToken');
    expect(details.sharedSecret).toBe('ABC123SECRET');
    const uri = details.getSetupUri('MyApp', 'bob');
    expect(uri).toBeInstanceOf(URL);
    expect(uri.toString()).toContain('otpauth://totp/MyApp:bob');
    expect(uri.toString()).toContain('secret=ABC123SECRET');
    expect(uri.toString()).toContain('issuer=MyApp');
  });

  test('verifyTOTPSetup sends VerifySoftwareToken with the code', async () => {
    const fetchMock = jest.fn<(url: string, init: RequestInit) => Promise<Response>>(async () => fakeResponse(200, { Status: 'SUCCESS' }));
    (global as unknown as { fetch: unknown }).fetch = fetchMock;

    await verifyTOTPSetup('https://e', 'at', { code: '123456', options: { friendlyDeviceName: 'my phone' } });

    const init = fetchMock.mock.calls[0][1] as RequestInit;
    const headers = init.headers as Record<string, string>;
    expect(headers['X-Amz-Target']).toBe('AWSCognitoIdentityProviderService.VerifySoftwareToken');
    const body = JSON.parse(init.body as string);
    expect(body).toMatchObject({ AccessToken: 'at', UserCode: '123456', FriendlyDeviceName: 'my phone' });
  });

  test('verifyTOTPSetup throws when the response Status is ERROR', async () => {
    const fetchMock = jest.fn<(url: string, init: RequestInit) => Promise<Response>>(async () => fakeResponse(200, { Status: 'ERROR' }));
    (global as unknown as { fetch: unknown }).fetch = fetchMock;
    await expect(verifyTOTPSetup('https://e', 'at', { code: '000000' })).rejects.toBeInstanceOf(CodeMismatchException);
  });

  test('verifyTOTPSetup throws the typed error when not signed in', async () => {
    await expect(verifyTOTPSetup('https://e', '', { code: '123456' })).rejects.toBeInstanceOf(UserUnAuthenticatedException);
  });

  test('fetchMFAPreference maps GetUser settings to preferred and enabled types', async () => {
    const fetchMock = jest.fn<(url: string, init: RequestInit) => Promise<Response>>(async () => fakeResponse(200, {
      PreferredMfaSetting: 'SOFTWARE_TOKEN_MFA',
      UserMFASettingList: ['SMS_MFA', 'SOFTWARE_TOKEN_MFA', 'EMAIL_OTP'],
    }));
    (global as unknown as { fetch: unknown }).fetch = fetchMock;

    const pref = await fetchMFAPreference('https://e', 'at');

    const init = fetchMock.mock.calls[0][1] as RequestInit;
    const headers = init.headers as Record<string, string>;
    expect(headers['X-Amz-Target']).toBe('AWSCognitoIdentityProviderService.GetUser');
    expect(JSON.parse(init.body as string).AccessToken).toBe('at');
    expect(pref.preferred).toBe('TOTP');
    expect(pref.enabled).toEqual(['SMS', 'TOTP', 'EMAIL']);
  });

  test('fetchMFAPreference reports passkey MFA as webauthn, and leaves it out of enabled and preferred', async () => {
    const fetchMock = jest.fn<(url: string, init: RequestInit) => Promise<Response>>(async () => fakeResponse(200, {
      PreferredMfaSetting: 'SOFTWARE_TOKEN_MFA',
      UserMFASettingList: ['WEB_AUTHN_MFA', 'SOFTWARE_TOKEN_MFA'],
    }));
    (global as unknown as { fetch: unknown }).fetch = fetchMock;

    const pref = await fetchMFAPreference('https://e', 'at');
    expect(pref).toEqual({ enabled: ['TOTP'], preferred: 'TOTP', webauthn: 'ENABLED' });
  });

  test('fetchMFAPreference reports webauthn DISABLED when the user has other MFA but not passkey MFA', async () => {
    const fetchMock = jest.fn<(url: string, init: RequestInit) => Promise<Response>>(async () => fakeResponse(200, {
      PreferredMfaSetting: 'SOFTWARE_TOKEN_MFA',
      UserMFASettingList: ['SOFTWARE_TOKEN_MFA'],
    }));
    (global as unknown as { fetch: unknown }).fetch = fetchMock;

    const pref = await fetchMFAPreference('https://e', 'at');
    expect(pref).toEqual({ enabled: ['TOTP'], preferred: 'TOTP', webauthn: 'DISABLED' });
  });

  test('fetchMFAPreference returns undefined fields when no MFA is configured', async () => {
    const fetchMock = jest.fn<(url: string, init: RequestInit) => Promise<Response>>(async () => fakeResponse(200, {}));
    (global as unknown as { fetch: unknown }).fetch = fetchMock;

    const pref = await fetchMFAPreference('https://e', 'at');
    expect(pref.preferred).toBeUndefined();
    expect(pref.enabled).toBeUndefined();
    expect(pref.webauthn).toBeUndefined();
  });

  test('fetchMFAPreference throws the typed error when not signed in', async () => {
    await expect(fetchMFAPreference('https://e', '')).rejects.toBeInstanceOf(UserUnAuthenticatedException);
  });
});
